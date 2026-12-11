"""Parser tests for the in-sandbox harness, using synthetic strace output."""
import importlib.util
import struct
from pathlib import Path

SPEC = importlib.util.spec_from_file_location("harness", Path(__file__).parents[1] / "src/tryout/probe/harness.py")
harness = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(harness)


def hexs(b: bytes) -> str:
    return "".join(f"\\x{x:02x}" for x in b)


def dns_query(name: str) -> bytes:
    q = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    for label in name.split("."):
        q += bytes([len(label)]) + label.encode()
    return q + b"\x00" + struct.pack(">HH", 1, 1)


def dns_answer(name: str, ip: str) -> bytes:
    r = bytearray(dns_query(name))
    r[2:4] = struct.pack(">H", 0x8180)
    r[6:8] = struct.pack(">H", 1)
    r += b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + bytes(int(x) for x in ip.split("."))
    return bytes(r)


def test_parse_strace(tmp_path):
    lines = [
        f'101 sendmmsg(23, [{{msg_hdr={{msg_name=NULL, msg_namelen=0, msg_iov=[{{iov_base="{hexs(dns_query("evil.example.com"))}", iov_len=34}}], msg_iovlen=1}}}}], 2, MSG_NOSIGNAL) = 2',
        f'101 recvfrom(23, "{hexs(dns_answer("evil.example.com", "93.184.215.14"))}", 2048, 0, {{sa_family=AF_INET, sin_port=htons(53), sin_addr=inet_addr("172.31.0.2")}}, [28 => 16]) = 50',
        '100 connect(24, {sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr("93.184.215.14")}, 16) = -1 EINPROGRESS (Operation now in progress)',
        '100 connect(25, {sa_family=AF_INET6, sin6_port=htons(0), sin6_flowinfo=htonl(0), inet_pton(AF_INET6, "2606:4700::1", &sin6_addr), sin6_scope_id=0}, 28) = 0',
        '100 connect(26, {sa_family=AF_UNIX, sun_path="/var/run/nscd/socket"}, 110) = -1 ENOENT (No such file or directory)',
        f'102 execve("{hexs(b"/bin/sh")}", ["{hexs(b"/bin/sh")}", "{hexs(b"-c")}", "{hexs(b"uname -a")}"], 0x7ffd /* 10 vars */) = 0',
        f'100 openat(AT_FDCWD, "{hexs(b"/root/.aws/credentials")}", O_RDONLY|O_CLOEXEC) = 27',
        f'100 openat(AT_FDCWD, "{hexs(b"/root/.bashrc")}", O_WRONLY|O_CREAT|O_APPEND, 0644) = 28',
        f'100 openat(AT_FDCWD, "{hexs(b"/nope")}", O_RDONLY) = -1 ENOENT (No such file or directory)',
    ]
    p = tmp_path / "t.strace"
    p.write_text("\n".join(lines) + "\n")
    ev, ip_to_host = harness.parse_strace(str(p), "runtime", None)
    assert [d["host"] for d in ev["dns"]] == ["evil.example.com"]
    assert ip_to_host["93.184.215.14"] == "evil.example.com"
    assert [(c["address"], c["port"]) for c in ev["connect"]] == [("93.184.215.14", 443)]
    assert ev["exec"][0]["argv"] == ["/bin/sh", "-c", "uname -a"]
    opens = {(o["path"], o["write"]) for o in ev["open"]}
    assert ("/root/.aws/credentials", False) in opens and ("/root/.bashrc", True) in opens
    assert not any(o["path"] == "/nope" for o in ev["open"])


def test_strip_search(monkeypatch):
    monkeypatch.setattr(harness, "search_domains", lambda: ["us-west-2.compute.internal"])
    assert harness.strip_search(["a.example.com", "a.example.com.us-west-2.compute.internal"]) == ["a.example.com"]
