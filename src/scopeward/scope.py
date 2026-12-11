"""Authorized-scope checks and the audit log shared by every Scopeward entry point."""

import fnmatch
import ipaddress
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

import yaml


def workspace() -> Path:
    """Directory holding scope.yaml, logs/ and results/ (SCOPEWARD_HOME, else the cwd)."""
    return Path(os.environ.get("SCOPEWARD_HOME", Path.cwd())).resolve()


def load_scope(path: Path | None = None) -> dict:
    path = path or workspace() / "scope.yaml"
    if not path.exists():
        return {}
    return yaml.safe_load(path.read_text()) or {}


def host_of(target: str) -> str:
    parsed = urlparse(target if "://" in target else f"//{target}")
    if not parsed.hostname:
        raise ValueError(f"cannot parse host from {target!r}")
    return parsed.hostname.lower()


def in_scope(target: str, scope: dict | None = None) -> bool:
    scope = load_scope() if scope is None else scope
    host = host_of(target)
    if any(fnmatch.fnmatch(host, pattern.lower()) for pattern in scope.get("hosts", [])):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return any(ip in ipaddress.ip_network(cidr) for cidr in scope.get("cidrs", []))


def audit(tool: str, event: str, **fields) -> None:
    log = workspace() / "logs" / "audit.jsonl"
    log.parent.mkdir(exist_ok=True)
    record = {"ts": datetime.now(timezone.utc).isoformat(), "tool": tool, "event": event, **fields}
    with log.open("a") as f:
        f.write(json.dumps(record) + "\n")
