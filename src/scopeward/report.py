"""Build client-ready reports (HTML, Markdown, JSON) from scanner results."""

import json
import os
import shutil
import signal
import subprocess
import tempfile
from collections import Counter
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

from jinja2 import Environment, PackageLoader, select_autoescape

from . import __version__
from .findings import SEVERITY_ORDER, Finding, load, merge
from .scope import in_scope, load_scope

CATEGORY_LABELS = {"web": "Web application", "code": "Source code",
                   "dependency": "Dependencies", "secret": "Secrets"}


def apply_scope(findings: list[Finding], scope: dict) -> tuple[list[Finding], int]:
    """Drop web locations on hosts outside the authorized scope. Returns kept findings and dropped location count."""
    if not scope.get("hosts") and not scope.get("cidrs"):
        return findings, 0
    kept, dropped = [], 0
    for f in findings:
        if f.category != "web":
            kept.append(f)
            continue
        inside = []
        for loc in f.locations:
            try:
                ok = in_scope(loc.split(" ")[0], scope)
            except ValueError:
                ok = True
            if ok:
                inside.append(loc)
            else:
                dropped += 1
        if inside:
            f.locations = inside
            kept.append(f)
    return kept, dropped


def build(paths: list[Path], min_severity: str = "info", scope_file: Path | None = None) -> dict:
    scope = load_scope(scope_file)
    raw, skipped = load(paths)
    findings = merge(raw)
    findings, out_of_scope = apply_scope(findings, scope)
    cutoff = SEVERITY_ORDER.index(min_severity)
    findings = [f for f in findings if f.rank <= cutoff]

    sev_counts = Counter(f.severity for f in findings)
    return {
        "version": __version__,
        "generated": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "engagement": scope.get("engagement", "Security assessment"),
        "client": scope.get("client", ""),
        "scope": scope,
        "findings": findings,
        "severity_counts": {s: sev_counts.get(s, 0) for s in SEVERITY_ORDER},
        "category_counts": Counter(f.category for f in findings),
        "source_counts": Counter(f.source for f in findings),
        "raw_count": len(raw),
        "out_of_scope": out_of_scope,
        "sources": sorted({str(p) for p in paths} - set(skipped)),
        "skipped": skipped,
        "min_severity": min_severity,
    }


def _env() -> Environment:
    env = Environment(loader=PackageLoader("scopeward", "templates"),
                      autoescape=select_autoescape(["html", "html.j2"]), trim_blocks=True, lstrip_blocks=True)
    env.globals["CATEGORY_LABELS"] = CATEGORY_LABELS
    env.globals["SEVERITY_ORDER"] = SEVERITY_ORDER
    return env


def render_html(data: dict) -> str:
    logo = (Path(__file__).parent / "assets" / "logo.svg").read_text()
    return _env().get_template("report.html.j2").render(**data, logo=logo)


def render_markdown(data: dict) -> str:
    return _env().get_template("report.md.j2").render(**data)


def render_json(data: dict) -> str:
    out = {k: v for k, v in data.items() if k != "findings"}
    out["findings"] = [asdict(f) | {"id": f.id} for f in data["findings"]]
    return json.dumps(out, indent=2, default=dict)


def to_pdf(html_path: Path, pdf_path: Path) -> bool:
    browser = next((shutil.which(b) for b in ("chromium", "google-chrome-stable", "google-chrome", "chrome")
                    if shutil.which(b)), None)
    if not browser:
        return False
    # A throwaway profile keeps headless Chrome from attaching to the user's running browser.
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as profile:
        proc = subprocess.Popen([browser, "--headless=new", "--disable-gpu", "--no-pdf-header-footer",
                                 f"--user-data-dir={profile}", f"--print-to-pdf={pdf_path.resolve()}",
                                 html_path.resolve().as_uri()],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        try:
            proc.wait(timeout=120)
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, signal.SIGKILL)  # don't leave orphaned renderer processes behind
            raise RuntimeError("PDF export timed out; the HTML report was written instead.")
    return pdf_path.exists()


def write(paths: list[Path], output: Path, fmt: str = "html", min_severity: str = "info",
          scope_file: Path | None = None) -> dict:
    """Render a report to `output`. fmt: html | md | json | pdf. Returns a short summary."""
    data = build(paths, min_severity, scope_file)
    output.parent.mkdir(parents=True, exist_ok=True)
    if fmt == "pdf":
        html_path = output.with_suffix(".html")
        html_path.write_text(render_html(data))
        if not to_pdf(html_path, output):
            raise RuntimeError("PDF export needs Chromium or Chrome installed; the HTML report was written instead.")
    else:
        render = {"html": render_html, "md": render_markdown, "json": render_json}[fmt]
        output.write_text(render(data))
    return {
        "report": str(output),
        "findings": len(data["findings"]),
        "severity_counts": data["severity_counts"],
        "out_of_scope_locations_dropped": data["out_of_scope"],
        "skipped_files": data["skipped"],
    }
