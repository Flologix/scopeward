"""Run scanners (or pull their results) into the workspace's results/ directory."""

import json
import os
import shutil
import subprocess
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

from .findings import SEVERITY_ORDER, parse_nuclei
from .scope import audit, host_of, in_scope, workspace


def _results_file(prefix: str, label: str, ext: str = "json") -> Path:
    out = workspace() / "results"
    out.mkdir(exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    safe = "".join(c if c.isalnum() or c in ".-" else "_" for c in label)[:60]
    return out / f"{prefix}-{safe}-{stamp}.{ext}"


def _dotenv() -> dict:
    """KEY=value pairs from the workspace .env (MCP clients don't pass the shell environment)."""
    env_file = workspace() / ".env"
    if not env_file.exists():
        return {}
    pairs = (line.split("=", 1) for line in env_file.read_text().splitlines()
             if "=" in line and not line.lstrip().startswith("#"))
    return {k.strip(): v.strip().strip("'\"") for k, v in pairs}


class OutOfScope(Exception):
    pass


def require_scope(tool: str, target: str) -> None:
    if not in_scope(target):
        audit(tool, "refused", target=target)
        raise OutOfScope(f"{target} is not in scope.yaml; add it only if you are authorized to test it.")


def nuclei(target: str, severity: str = "low,medium,high,critical", tags: str = "", templates: str = "",
           rate_limit: int = 50, timeout_minutes: int = 20) -> dict:
    require_scope("nuclei", target)
    sev = [s.strip() for s in severity.split(",") if s.strip()]
    if not set(sev) <= set(SEVERITY_ORDER):
        raise ValueError(f"severity must be from {SEVERITY_ORDER}")

    out_file = _results_file("nuclei", host_of(target), "jsonl")
    # -ni: no interactsh, so no client data is sent to third-party OOB servers.
    cmd = [shutil.which("nuclei") or "nuclei", "-u", target, "-severity", ",".join(sev),
           "-rate-limit", str(rate_limit), "-ni", "-silent", "-no-color", "-jsonl", "-o", str(out_file)]
    if tags:
        cmd += ["-tags", tags]
    if templates:
        cmd += ["-t", templates]

    audit("nuclei", "start", target=target, cmd=cmd[1:])
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_minutes * 60)
    except subprocess.TimeoutExpired:
        audit("nuclei", "timeout", target=target)
        return {"error": "scan timed out", "partial_results": str(out_file)}

    findings = parse_nuclei(out_file) if out_file.exists() else []
    audit("nuclei", "done", target=target, findings=len(findings), exit_code=proc.returncode)
    return {
        "target": target,
        "count": len(findings),
        "findings": [{"severity": f.severity, "title": f.title, "matched_at": f.locations[0]} for f in findings],
        "results_file": str(out_file),
        "stderr_tail": proc.stderr[-1000:],
    }


def zap_export(target: str, zap_url: str = "http://127.0.0.1:8090", api_key: str | None = None) -> dict:
    """Save the alerts ZAP has recorded for an in-scope target to results/."""
    require_scope("zap", target)
    api_key = api_key or os.environ.get("ZAP_API_KEY") or _dotenv().get("ZAP_API_KEY", "")
    query = urllib.parse.urlencode({"baseurl": target, "apikey": api_key})
    with urllib.request.urlopen(f"{zap_url}/JSON/alert/view/alerts/?{query}", timeout=60) as resp:
        data = json.load(resp)
    out_file = _results_file("zap", host_of(target))
    out_file.write_text(json.dumps(data, indent=1))
    audit("zap", "export", target=target, alerts=len(data.get("alerts", [])))
    return {"target": target, "alerts": len(data.get("alerts", [])), "results_file": str(out_file)}


def code_scan(path: str, semgrep_config: str = "p/default", timeout_minutes: int = 30) -> dict:
    """Run Semgrep (SAST) and Trivy (dependency CVEs + secrets) on a local source tree."""
    src = Path(path).expanduser().resolve()
    if not src.is_dir():
        raise ValueError(f"{src} is not a directory")
    label = src.name
    out: dict = {"path": str(src)}
    audit("code", "start", path=str(src))

    if shutil.which("semgrep"):
        f = _results_file("semgrep", label)
        subprocess.run(["semgrep", "scan", "--config", semgrep_config, "--json", "--quiet", "--metrics=off",
                        "--output", str(f), str(src)], capture_output=True, timeout=timeout_minutes * 60)
        out["semgrep"] = str(f) if f.exists() else "semgrep produced no output"
    else:
        out["semgrep"] = "semgrep not installed"

    if shutil.which("trivy"):
        f = _results_file("trivy", label)
        subprocess.run(["trivy", "fs", "--scanners", "vuln,secret", "--format", "json", "--quiet",
                        "--output", str(f), str(src)], capture_output=True, timeout=timeout_minutes * 60)
        out["trivy"] = str(f) if f.exists() else "trivy produced no output"
    else:
        out["trivy"] = "trivy not installed"

    audit("code", "done", path=str(src))
    return out
