"""Load KEY=VALUE lines from a local env file without printing anything.

Looks at $TRYOUT_ENV_FILE, then ./.env. Existing environment variables win.
"""
from __future__ import annotations

import os
from pathlib import Path


def load_env() -> None:
    candidates = [os.environ.get("TRYOUT_ENV_FILE"), ".env"]
    for c in candidates:
        if not c:
            continue
        p = Path(c).expanduser()
        if not p.is_file():
            continue
        for line in p.read_text().splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            k = k.strip().removeprefix("export ").strip()
            os.environ.setdefault(k, v.strip().strip('"').strip("'"))
