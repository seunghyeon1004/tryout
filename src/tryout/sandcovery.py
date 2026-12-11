"""Minimal Sandcovery REST client (https://www.sandcovery.com/api/v1).

Only what Tryout needs: create, exec, file put/get, destroy, list.
Every sandbox is created with a short TTL and destroyed in a finally block,
so a crash on our side still ends with Sandcovery's TTL teardown.
"""
from __future__ import annotations

import contextlib
import os
import time
import uuid
from dataclasses import dataclass, field
from typing import Iterator

import httpx

BASE_URL = "https://www.sandcovery.com/api/v1"
DEFAULT_SLUG = "sandcovery/2x4:cheapest"
MAX_TTL_SECONDS = 900  # hard guard: Tryout never asks for longer-lived sandboxes


class SandcoveryError(RuntimeError):
    def __init__(self, status: int, code: str, message: str, reason: str | None = None):
        super().__init__(f"Sandcovery {status} {code}: {message}")
        self.status = status
        self.code = code
        self.reason = reason
        self.message = message


@dataclass
class Sandbox:
    id: str
    provider: str
    slug: str
    vcpu: int
    created_at: str
    raw: dict = field(repr=False, default_factory=dict)


@dataclass
class ExecResult:
    exit_code: int
    stdout: str
    stderr: str
    duration_ms: int


def _load_key() -> str:
    key = os.environ.get("SANDCOVERY_API_KEY", "").strip()
    if not key:
        raise SandcoveryError(0, "no_api_key", "Set SANDCOVERY_API_KEY to use sandboxed probes.")
    return key


class SandcoveryClient:
    def __init__(self, api_key: str | None = None, base_url: str = BASE_URL, timeout: float = 60.0,
                 transport: httpx.BaseTransport | None = None):
        self._key = api_key or _load_key()
        self._http = httpx.Client(
            base_url=base_url,
            headers={"Authorization": f"Bearer {self._key}", "User-Agent": "tryout/0.1"},
            timeout=timeout,
            transport=transport,
        )

    def close(self) -> None:
        self._http.close()

    def __enter__(self) -> "SandcoveryClient":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    # -- helpers -----------------------------------------------------------
    def _check(self, r: httpx.Response) -> httpx.Response:
        if r.status_code >= 400:
            try:
                body = r.json()
            except Exception:
                body = {"error": "http_error", "message": r.text[:300]}
            raise SandcoveryError(r.status_code, body.get("error", "error"), body.get("message", ""),
                                  body.get("reason"))
        return r

    # -- API ---------------------------------------------------------------
    def create(self, slug: str = DEFAULT_SLUG, ttl_seconds: int = 600,
               idempotency_key: str | None = None, retries: int = 2) -> Sandbox:
        ttl = max(60, min(int(ttl_seconds), MAX_TTL_SECONDS))
        key = idempotency_key or str(uuid.uuid4())
        body = {"slug": slug, "ttl_seconds": ttl}
        last: Exception | None = None
        for attempt in range(retries + 1):
            try:
                r = self._check(self._http.post("/sandboxes", json=body, headers={"Idempotency-Key": key}))
                d = r.json()
                return Sandbox(id=d["id"], provider=d.get("provider", "?"), slug=d.get("slug", slug),
                               vcpu=int(d.get("vcpu") or 0), created_at=d.get("created_at", ""), raw=d)
            except (httpx.TransportError, SandcoveryError) as e:
                last = e
                # retry the same idempotency key only on transport errors / 429 / 5xx
                if isinstance(e, SandcoveryError) and e.status not in (429, 500, 502, 503, 504):
                    raise
                time.sleep(1.5 * (attempt + 1))
        assert last is not None
        raise last

    def exec(self, sandbox_id: str, command: str, timeout_seconds: int = 120,
             cwd: str | None = None, env: dict | None = None) -> ExecResult:
        body: dict = {"command": command, "timeout_seconds": timeout_seconds}
        if cwd:
            body["cwd"] = cwd
        if env:
            body["env"] = env
        r = self._check(self._http.post(f"/sandboxes/{sandbox_id}/exec", json=body,
                                        timeout=timeout_seconds + 30))
        d = r.json()
        return ExecResult(int(d.get("exit_code", -1)), d.get("stdout", ""), d.get("stderr", ""),
                          int(d.get("duration_ms", 0)))

    def put_file(self, sandbox_id: str, path: str, data: bytes) -> None:
        self._check(self._http.put(f"/sandboxes/{sandbox_id}/files/content", params={"path": path},
                                   content=data, headers={"Content-Type": "application/octet-stream"}))

    def get_file(self, sandbox_id: str, path: str) -> bytes:
        r = self._check(self._http.get(f"/sandboxes/{sandbox_id}/files/content", params={"path": path}))
        return r.content

    def get(self, sandbox_id: str) -> dict:
        return self._check(self._http.get(f"/sandboxes/{sandbox_id}")).json()

    def destroy(self, sandbox_id: str) -> dict:
        r = self._http.delete(f"/sandboxes/{sandbox_id}")
        if r.status_code == 404:
            return {"id": sandbox_id, "status": "gone"}
        return self._check(r).json()

    def list(self, status: str | None = None, limit: int = 100) -> list[dict]:
        params: dict = {"limit": str(limit)}
        if status:
            params["status"] = status
        return self._check(self._http.get("/sandboxes", params=params)).json().get("data", [])

    @contextlib.contextmanager
    def sandbox(self, slug: str = DEFAULT_SLUG, ttl_seconds: int = 600) -> Iterator[Sandbox]:
        """Create a sandbox and always destroy it, whatever happens inside the block."""
        sbx = self.create(slug=slug, ttl_seconds=ttl_seconds)
        try:
            yield sbx
        finally:
            with contextlib.suppress(Exception):
                self.destroy(sbx.id)
