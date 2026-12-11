"""Scopeward MCP server: scope-enforced scanning and report generation for Claude and other MCP clients."""

from pathlib import Path

from mcp.server.fastmcp import FastMCP

from . import report, runners
from .scope import load_scope, workspace

mcp = FastMCP("scopeward")


def _guard(fn, *args, **kwargs) -> dict:
    try:
        return fn(*args, **kwargs)
    except (runners.OutOfScope, ValueError, RuntimeError, OSError) as e:
        return {"error": str(e)}


@mcp.tool()
def show_scope() -> dict:
    """Return the authorized scope (engagement, hosts, CIDRs) from scope.yaml."""
    return load_scope()


@mcp.tool()
def nuclei_scan(target: str, severity: str = "low,medium,high,critical", tags: str = "",
                templates: str = "", rate_limit: int = 50, timeout_minutes: int = 20) -> dict:
    """Run a Nuclei scan against an in-scope target URL or host. Refuses targets not in scope.yaml.

    severity: comma list of info,low,medium,high,critical
    tags: optional comma list of template tags (e.g. "cve,exposure,misconfig")
    templates: optional template path relative to ~/nuclei-templates
    """
    return _guard(runners.nuclei, target, severity, tags, templates, rate_limit, timeout_minutes)


@mcp.tool()
def zap_export(target: str) -> dict:
    """Save the alerts ZAP has collected for an in-scope target into results/ so they appear in the report.
    Run ZAP's spider/active scan first (via the zap MCP server)."""
    return _guard(runners.zap_export, target)


@mcp.tool()
def code_scan(path: str, semgrep_config: str = "p/default") -> dict:
    """Run Semgrep (static analysis) and Trivy (dependency CVEs and hardcoded secrets) on a local source directory."""
    return _guard(runners.code_scan, path, semgrep_config)


@mcp.tool()
def generate_report(output: str = "reports/report.html", fmt: str = "html", min_severity: str = "info") -> dict:
    """Merge every scanner result in results/ into one client-ready report.

    fmt: html | md | json | pdf. min_severity: info | low | medium | high | critical.
    Web findings on hosts outside scope.yaml are excluded automatically.
    """
    paths = sorted((workspace() / "results").glob("*.json*"))
    if not paths:
        return {"error": "no results yet; run a scan first"}
    out = Path(output)
    out = out if out.is_absolute() else workspace() / out
    return _guard(report.write, paths, out, fmt, min_severity)


def main() -> None:
    mcp.run()


if __name__ == "__main__":
    main()
