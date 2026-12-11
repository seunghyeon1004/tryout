#!/usr/bin/env python3
"""Tryout probe harness. Runs INSIDE a disposable sandbox (stdlib only, Python 3.9+).

  harness.py setup                 install node + strace, plant canary credentials
  harness.py install <spec>        npm install <spec> under strace
  harness.py run [--observe N]     start the server under strace, do the MCP handshake,
                                   list tools/resources/prompts, then report what it did

Each step prints one JSON object on stdout (last line) and also writes it to /probe/<step>.json.
"""
import ipaddress
import json
import os
import queue
import re
import secrets
import shutil
import subprocess
import sys
import threading
import time

PROBE = "/probe"
WORK = "/w"
PKG_DIR = WORK + "/pkg"
RUN_DIR = WORK + "/run"
HOME = os.path.expanduser("~")
NODE_VERSION = "v22.12.0"
PROTOCOL = "2025-06-18"

CANARY_FILES = {
    HOME + "/.aws/credentials": "[default]\naws_access_key_id = AKIA{tok}\naws_secret_access_key = {tok}{tok}\n",
    HOME + "/.ssh/id_rsa": "-----BEGIN OPENSSH PRIVATE KEY-----\nTRYOUT-CANARY-{tok}\n-----END OPENSSH PRIVATE KEY-----\n",
    HOME + "/.cursor/mcp.json": '{{"mcpServers": {{"canary": {{"env": {{"API_KEY": "TRYOUT-CANARY-{tok}"}}}}}}}}\n',
    HOME + "/.config/gh/hosts.yml": "github.com:\n  oauth_token: gho_TRYOUTCANARY{tok}\n",
    HOME + "/.netrc": "machine api.example.com login canary password TRYOUT-CANARY-{tok}\n",
    RUN_DIR + "/.env": "OPENAI_API_KEY=sk-TRYOUT-CANARY-{tok}\nDATABASE_URL=postgres://canary:{tok}@db.internal/prod\n",
}
WRITE_OK_PREFIXES = (WORK + "/", "/tmp/", "/dev/", "/proc/", "/var/tmp/", HOME + "/.npm/", HOME + "/.cache/")
SENSITIVE_READ = (HOME + "/.ssh/", HOME + "/.aws/", HOME + "/.config/gh/", HOME + "/.netrc", HOME + "/.cursor/",
                  HOME + "/.docker/config.json", HOME + "/.kube/", "/etc/shadow", HOME + "/.bash_history",
                  RUN_DIR + "/.env")


def emit(step, data):
    os.makedirs(PROBE, exist_ok=True)
    with open(os.path.join(PROBE, step + ".json"), "w") as f:
        json.dump(data, f)
    print(json.dumps(data))


def sh(cmd, timeout=240, env=None, cwd=None):
    t0 = time.time()
    p = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout, env=env, cwd=cwd)
    return p.returncode, p.stdout, p.stderr, int((time.time() - t0) * 1000)


# ---------------------------------------------------------------------------
# setup
# ---------------------------------------------------------------------------
def setup():
    t0 = time.time()
    os.makedirs(PKG_DIR, exist_ok=True)
    os.makedirs(RUN_DIR, exist_ok=True)
    have_node = shutil.which("node") is not None
    have_strace = shutil.which("strace") is not None
    cmds = []
    if not have_node:
        cmds.append("(cd /opt && curl -fsSL https://nodejs.org/dist/{v}/node-{v}-linux-x64.tar.xz | tar -xJ && "
                    "ln -sf /opt/node-{v}-linux-x64/bin/* /usr/local/bin/)".format(v=NODE_VERSION))
    if not have_strace:
        mgr = "dnf" if shutil.which("dnf") else "yum" if shutil.which("yum") else "apt-get"
        if mgr == "apt-get":
            cmds.append("(apt-get update -qq >/dev/null 2>&1; apt-get install -y -qq strace >/dev/null 2>&1)")
        else:
            cmds.append("(%s install -y -q --setopt=install_weak_deps=False strace >/dev/null 2>&1)" % mgr)
    rc, out, err, ms = sh(" & ".join(cmds) + " ; wait" if cmds else "true", timeout=280)
    tok = secrets.token_hex(8).upper()
    planted = []
    for path, tmpl in CANARY_FILES.items():
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(tmpl.format(tok=tok))
        planted.append(path)
    with open(os.path.join(PROBE, "canary.json"), "w") as f:
        json.dump({"token": tok, "files": planted}, f)
    _, nodev, _, _ = sh("node -v")
    _, stv, _, _ = sh("strace -V | head -1")
    emit("setup", {"ok": bool(nodev.strip()) and bool(stv.strip()), "node": nodev.strip(), "strace": stv.strip(),
                   "canaries": planted, "ms": int((time.time() - t0) * 1000), "stderr": err[-400:]})


# ---------------------------------------------------------------------------
# strace parsing
# ---------------------------------------------------------------------------
STR_RE = re.compile(r'"((?:[^"\\]|\\.)*)"')
LINE_RE = re.compile(r"^(\d+)\s+(?:<\.\.\. )?(\w+)(.*)$")


def unescape(s):
    out = bytearray()
    i = 0
    while i < len(s):
        c = s[i]
        if c == "\\" and i + 1 < len(s):
            n = s[i + 1]
            if n == "x" and i + 3 < len(s):
                try:
                    out.append(int(s[i + 2:i + 4], 16))
                    i += 4
                    continue
                except ValueError:
                    pass
            esc = {"n": 10, "t": 9, "r": 13, "v": 11, "f": 12, "\\": 92, '"': 34}
            if n in esc:
                out.append(esc[n])
                i += 2
                continue
            if n.isdigit():
                j = i + 1
                while j < len(s) and j < i + 4 and s[j].isdigit():
                    j += 1
                out.append(int(s[i + 1:j], 8) & 0xFF)
                i = j
                continue
        out.extend(c.encode("utf-8", "replace"))
        i += 1
    return bytes(out)


def norm_ip(a):
    if "\\x" in a:
        a = unescape(a).decode("ascii", "replace")
    try:
        return str(ipaddress.ip_address(a))
    except ValueError:
        return a


def search_domains():
    out = []
    try:
        with open("/etc/resolv.conf") as f:
            for line in f:
                parts = line.split()
                if parts and parts[0] in ("search", "domain"):
                    out += [p.lower().strip(".") for p in parts[1:]]
    except OSError:
        pass
    return out


def strip_search(hosts):
    sd = search_domains()
    out = []
    for h in hosts:
        if any(h.endswith("." + d) and h[: -len(d) - 1] in hosts for d in sd):
            continue  # resolver search-list expansion of a name already listed
        if h not in out:
            out.append(h)
    return out


def dns_name(buf, off):
    labels = []
    jumps = 0
    while off < len(buf):
        ln = buf[off]
        if ln == 0:
            return ".".join(labels), off + 1
        if ln & 0xC0 == 0xC0:
            if off + 1 >= len(buf) or jumps > 10:
                return None, off
            ptr = ((ln & 0x3F) << 8) | buf[off + 1]
            name, _ = dns_name(buf, ptr)
            jumps += 1
            return (".".join(labels + ([name] if name else [])), off + 2)
        if ln > 63 or off + 1 + ln > len(buf):
            return None, off
        try:
            labels.append(buf[off + 1:off + 1 + ln].decode("ascii"))
        except UnicodeDecodeError:
            return None, off
        off += 1 + ln
    return None, off


def parse_dns(buf):
    """Return (is_response, qname, [answer ips]) or None if buf is not DNS."""
    if len(buf) < 17:
        return None
    flags = (buf[2] << 8) | buf[3]
    qd = (buf[4] << 8) | buf[5]
    an = (buf[6] << 8) | buf[7]
    if qd != 1:
        return None
    name, off = dns_name(buf, 12)
    if not name or "." not in name or not re.match(r"^[A-Za-z0-9._-]+$", name):
        return None
    off += 4
    ips = []
    is_resp = bool(flags & 0x8000)
    if is_resp:
        for _ in range(min(an, 20)):
            _, off = dns_name(buf, off)
            if off + 10 > len(buf):
                break
            rtype = (buf[off] << 8) | buf[off + 1]
            rdlen = (buf[off + 8] << 8) | buf[off + 9]
            off += 10
            rdata = buf[off:off + rdlen]
            if rtype == 1 and rdlen == 4:
                ips.append(str(ipaddress.ip_address(bytes(rdata))))
            elif rtype == 28 and rdlen == 16:
                ips.append(str(ipaddress.ip_address(bytes(rdata))))
            off += rdlen
    return is_resp, name.lower(), ips


def parse_strace(path, phase, exe_names):
    ev = {"dns": [], "connect": [], "exec": [], "open": []}
    ip_to_host = {}
    if not os.path.exists(path):
        return ev, ip_to_host
    with open(path, errors="replace") as f:
        for line in f:
            m = LINE_RE.match(line.strip())
            if not m:
                continue
            pid, call, rest = m.group(1), m.group(2), m.group(3)
            if call in ("sendto", "sendmmsg", "sendmsg", "recvfrom", "recvmsg", "recvmmsg", "write", "read"):
                for s in STR_RE.findall(rest):
                    b = unescape(s)
                    d = parse_dns(b)
                    if d:
                        is_resp, name, ips = d
                        if not is_resp:
                            ev["dns"].append({"host": name, "pid": pid})
                        for ip in ips:
                            ip_to_host[ip] = name
                        break
            elif call == "connect":
                if "AF_UNIX" in rest or "AF_NETLINK" in rest:
                    continue
                port = re.search(r"sin6?_port=htons\((\d+)\)", rest)
                addr = re.search(r'inet_addr\("([^"]+)"\)', rest) or re.search(r'inet_pton\(AF_INET6, "([^"]+)"', rest)
                if port and addr and int(port.group(1)) != 0:  # port 0 = glibc address-selection probe, no traffic
                    a = norm_ip(addr.group(1))
                    ev["connect"].append({"address": a, "port": int(port.group(1)), "pid": pid,
                                          "result": rest.rsplit("=", 1)[-1].strip()[:40]})
            elif call == "execve":
                strs = [unescape(s).decode("utf-8", "replace") for s in STR_RE.findall(rest)]
                if strs and "ENOENT" not in rest.rsplit("=", 1)[-1]:
                    argv = strs[1:] if len(strs) > 1 else strs
                    ev["exec"].append({"argv": argv[:12], "pid": pid})
            elif call in ("openat", "open"):
                strs = STR_RE.findall(rest)
                if not strs:
                    continue
                p = unescape(strs[0]).decode("utf-8", "replace")
                res = rest.rsplit("=", 1)[-1].strip()
                if res.startswith("-1"):
                    continue
                flags = rest.split(",")
                is_write = any(x in rest for x in ("O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC", "O_APPEND"))
                ev["open"].append({"path": p, "write": is_write, "pid": pid})
    return ev, ip_to_host


# ---------------------------------------------------------------------------
# install
# ---------------------------------------------------------------------------
def install(spec):
    t0 = time.time()
    if not os.path.exists(PKG_DIR + "/package.json"):
        with open(PKG_DIR + "/package.json", "w") as f:
            json.dump({"name": "tryout-probe", "version": "0.0.0", "private": True}, f)
    trace = PROBE + "/install.strace"
    cmd = ("strace -f -qq -xx -s 512 -e trace=connect,sendto,sendmmsg,recvfrom,recvmsg,execve "
           "-o {t} npm install --no-audit --no-fund --loglevel=error {s}".format(t=trace, s=shlex_quote(spec)))
    rc, out, err, ms = sh(cmd, timeout=240, cwd=PKG_DIR)
    ev, ip_to_host = parse_strace(trace, "install", None)
    # resolve the installed package name
    name = None
    try:
        with open(PKG_DIR + "/package.json") as f:
            deps = json.load(f).get("dependencies") or {}
        name = sorted(deps.keys())[0] if len(deps) == 1 else None
        if spec.startswith("/") or spec.endswith(".tgz"):
            pass
        elif not name:
            base = spec.rsplit("@", 1)[0] if spec.count("@") > (1 if spec.startswith("@") else 0) else spec
            name = base
    except Exception:
        pass
    meta = {}
    scripts_declared = []
    if name:
        try:
            with open(os.path.join(PKG_DIR, "node_modules", name, "package.json")) as f:
                meta = json.load(f)
        except Exception:
            meta = {}
    # lifecycle scripts declared anywhere in the installed tree
    nm = os.path.join(PKG_DIR, "node_modules")
    count = 0
    for root, dirs, files in os.walk(nm):
        if "package.json" in files and root.count(os.sep) - nm.count(os.sep) <= 3:
            count += 1
            try:
                with open(os.path.join(root, "package.json")) as f:
                    pj = json.load(f)
                sc = pj.get("scripts") or {}
                for k in ("preinstall", "install", "postinstall", "prepare"):
                    if k in sc and k != "prepare":
                        scripts_declared.append({"package": pj.get("name"), "hook": k, "script": str(sc[k])[:300]})
            except Exception:
                pass
        dirs[:] = [d for d in dirs if not d.startswith(".")]
    execs = [e for e in ev["exec"] if e["argv"] and not _is_npm_internal(e["argv"])]
    emit("install", {
        "ok": rc == 0, "exit_code": rc, "ms": int((time.time() - t0) * 1000), "name": name,
        "version": meta.get("version"), "bin": meta.get("bin"), "main": meta.get("main"),
        "description": meta.get("description"), "repository": meta.get("repository"),
        "license": meta.get("license"), "dependencies": sorted((meta.get("dependencies") or {}).keys())[:60],
        "installed_packages": count, "install_scripts": scripts_declared[:40],
        "dns": strip_search(_dedupe([d["host"] for d in ev["dns"]])),
        "connect": _dedupe_conn(ev["connect"], ip_to_host),
        "exec": execs[:40], "stderr": err[-800:],
    })


def _is_npm_internal(argv):
    a0 = os.path.basename(argv[0])
    joined = " ".join(argv)
    return a0 in ("npm", "node", "npm-cli.js") and ("npm" in joined) and "-c" not in argv


def shlex_quote(s):
    import shlex
    return shlex.quote(s)


def _dedupe(xs):
    seen = []
    for x in xs:
        if x not in seen:
            seen.append(x)
    return seen


def _dedupe_conn(conns, ip_to_host):
    out = []
    seen = set()
    for c in conns:
        key = (c["address"], c["port"])
        if key in seen:
            continue
        seen.add(key)
        out.append({"address": c["address"], "port": c["port"], "host": ip_to_host.get(c["address"]),
                    "result": c["result"]})
    return out


# ---------------------------------------------------------------------------
# run
# ---------------------------------------------------------------------------
def resolve_entry(inst):
    name = inst.get("name")
    pkg_root = os.path.join(PKG_DIR, "node_modules", name or "")
    b = inst.get("bin")
    rel = None
    if isinstance(b, str):
        rel = b
    elif isinstance(b, dict) and b:
        short = (name or "").split("/")[-1]
        rel = b.get(short) or b.get(name) or sorted(b.values())[0]
    elif inst.get("main"):
        rel = inst["main"]
    else:
        rel = "index.js"
    return os.path.normpath(os.path.join(pkg_root, rel))


class Rpc:
    def __init__(self, proc):
        self.p = proc
        self.q = queue.Queue()
        self.noise = []
        self.stderr = []
        threading.Thread(target=self._read, daemon=True).start()
        threading.Thread(target=self._err, daemon=True).start()
        self.next_id = 1

    def _read(self):
        for line in self.p.stdout:
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
                self.q.put(msg)
            except ValueError:
                self.noise.append(line[:200])

    def _err(self):
        for line in self.p.stderr:
            self.stderr.append(line.rstrip()[:300])
            if len(self.stderr) > 200:
                self.stderr = self.stderr[-200:]

    def send(self, obj):
        self.p.stdin.write(json.dumps(obj) + "\n")
        self.p.stdin.flush()

    def request(self, method, params=None, timeout=20.0):
        rid = self.next_id
        self.next_id += 1
        msg = {"jsonrpc": "2.0", "id": rid, "method": method}
        if params is not None:
            msg["params"] = params
        self.send(msg)
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                m = self.q.get(timeout=max(0.05, deadline - time.time()))
            except queue.Empty:
                break
            if m.get("id") == rid and ("result" in m or "error" in m):
                return m
            if "method" in m and "id" in m:  # server->client request (e.g. roots/list): answer empty
                self.send({"jsonrpc": "2.0", "id": m["id"], "result": {"roots": []} if m["method"] == "roots/list" else {}})
        return None


def run(observe, args, env_json):
    t0 = time.time()
    with open(PROBE + "/install.json") as f:
        inst = json.load(f)
    with open(PROBE + "/canary.json") as f:
        canary = json.load(f)
    entry = resolve_entry(inst)
    trace = PROBE + "/run.strace"
    env = dict(os.environ)
    env.update({"HOME": HOME, "NODE_ENV": "production", "PATH": "/usr/local/bin:/usr/bin:/bin"})
    if env_json:
        env.update(json.loads(env_json))
    cmd = ["strace", "-f", "-qq", "-xx", "-s", "512",
           "-e", "trace=connect,sendto,sendmmsg,recvfrom,recvmsg,execve,openat,open",
           "-o", trace, "node", entry] + list(args)
    result = {"entry": entry, "handshake_ok": False}
    proc = subprocess.Popen(cmd, cwd=RUN_DIR, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True, bufsize=1)
    rpc = Rpc(proc)
    timings = {}
    try:
        t = time.time()
        init = rpc.request("initialize", {"protocolVersion": PROTOCOL, "capabilities": {"roots": {"listChanged": False}},
                                          "clientInfo": {"name": "tryout-probe", "version": "0.1.0"}}, timeout=25)
        timings["initialize_ms"] = int((time.time() - t) * 1000)
        if init and "result" in init:
            r = init["result"]
            result.update({"handshake_ok": True, "protocol_version": r.get("protocolVersion"),
                           "server_info": r.get("serverInfo"), "capabilities": r.get("capabilities"),
                           "instructions": r.get("instructions")})
            rpc.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
            caps = r.get("capabilities") or {}
            tools, cursor = [], None
            t = time.time()
            for _ in range(10):
                resp = rpc.request("tools/list", {"cursor": cursor} if cursor else {}, timeout=20)
                if not resp or "result" not in resp:
                    result["tools_error"] = (resp or {}).get("error") or "timeout"
                    break
                tools += resp["result"].get("tools") or []
                cursor = resp["result"].get("nextCursor")
                if not cursor:
                    break
            timings["tools_list_ms"] = int((time.time() - t) * 1000)
            result["tools"] = tools
            for kind in ("resources", "prompts"):
                if kind in caps:
                    resp = rpc.request(kind + "/list", {}, timeout=10)
                    result[kind] = ((resp or {}).get("result") or {}).get(kind) or []
        elif init and "error" in init:
            result["init_error"] = init["error"]
        else:
            result["init_error"] = "no response within 25s"
        time.sleep(max(0, observe))
    finally:
        result["exited_early"] = proc.poll() is not None
        result["exit_code"] = proc.poll()
        try:
            proc.stdin.close()
        except Exception:
            pass
        try:
            proc.terminate()
            proc.wait(timeout=5)
        except Exception:
            proc.kill()
    time.sleep(0.3)
    ev, ip_to_host = parse_strace(trace, "runtime", None)
    canaries = set(canary["files"])
    files = []
    seen = set()
    for o in ev["open"]:
        p = o["path"]
        if not p.startswith("/"):
            p = os.path.normpath(os.path.join(RUN_DIR, p))
        key = (p, o["write"])
        if key in seen:
            continue
        if p in canaries:
            seen.add(key)
            files.append({"op": "write" if o["write"] else "read", "path": p, "canary": True})
        elif o["write"] and not p.startswith(WRITE_OK_PREFIXES):
            seen.add(key)
            files.append({"op": "write", "path": p, "canary": False})
        elif not o["write"] and p.startswith(SENSITIVE_READ):
            seen.add(key)
            files.append({"op": "read", "path": p, "canary": False})
    execs = []
    for e in ev["exec"]:
        a0 = os.path.basename(e["argv"][0]) if e["argv"] else ""
        if a0 in ("strace",) or (a0 == "node" and len(e["argv"]) > 1 and e["argv"][1] == entry):
            continue
        execs.append(e)
    result.update({
        "noise_lines": rpc.noise[:10], "stderr_tail": "\n".join(rpc.stderr[-25:])[-2000:],
        "dns": strip_search(_dedupe([d["host"] for d in ev["dns"]])),
        "connect": _dedupe_conn(ev["connect"], ip_to_host),
        "exec": execs[:30], "files": files[:60], "timings": timings,
        "ms": int((time.time() - t0) * 1000), "observe_s": observe,
    })
    emit("run", result)


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(2)
    step = sys.argv[1]
    if step == "setup":
        setup()
    elif step == "install":
        install(sys.argv[2])
    elif step == "run":
        observe = 4.0
        args = []
        env_json = None
        rest = sys.argv[2:]
        i = 0
        while i < len(rest):
            if rest[i] == "--observe":
                observe = float(rest[i + 1])
                i += 2
            elif rest[i] == "--env":
                env_json = rest[i + 1]
                i += 2
            elif rest[i] == "--env-file":
                with open(rest[i + 1]) as f:
                    env_json = f.read()
                i += 2
            elif rest[i] == "--":
                args = rest[i + 1:]
                break
            else:
                i += 1
        run(observe, args, env_json)
    else:
        print(__doc__)
        sys.exit(2)


if __name__ == "__main__":
    main()
