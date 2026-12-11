"""Command-line interface: `scopeward report|scan|zap-export|scope`."""

import argparse
import json
import sys
from pathlib import Path

from . import __version__, report, runners
from .findings import SEVERITY_ORDER
from .scope import load_scope, workspace


def _print(data: dict) -> None:
    print(json.dumps(data, indent=2))


def cmd_report(args) -> int:
    inputs = [Path(p) for p in args.inputs] or [workspace() / "results"]
    paths = []
    for p in inputs:
        paths += sorted(p.glob("*.json*")) if p.is_dir() else [p]
    if not paths:
        print("No results files found. Run a scan first or pass result files.", file=sys.stderr)
        return 1
    fmt = args.format or {".md": "md", ".json": "json", ".pdf": "pdf"}.get(Path(args.output).suffix, "html")
    _print(report.write(paths, Path(args.output), fmt, args.min_severity,
                        Path(args.scope) if args.scope else None))
    return 0


def cmd_scan_web(args) -> int:
    _print(runners.nuclei(args.target, args.severity, args.tags, rate_limit=args.rate_limit))
    return 0


def cmd_scan_code(args) -> int:
    _print(runners.code_scan(args.path, args.semgrep_config))
    return 0


def cmd_zap_export(args) -> int:
    _print(runners.zap_export(args.target, args.zap_url))
    return 0


def cmd_scope(args) -> int:
    _print(load_scope())
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="scopeward", description="Scope-first security auditing.")
    p.add_argument("--version", action="version", version=f"scopeward {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    r = sub.add_parser("report", help="build a report from scanner results")
    r.add_argument("inputs", nargs="*", help="result files or directories (default: ./results)")
    r.add_argument("-o", "--output", default="reports/report.html")
    r.add_argument("-f", "--format", choices=["html", "md", "json", "pdf"], help="default: from output extension")
    r.add_argument("--min-severity", choices=SEVERITY_ORDER, default="info")
    r.add_argument("--scope", help="scope file (default: ./scope.yaml)")
    r.set_defaults(func=cmd_report)

    s = sub.add_parser("scan", help="run scanners")
    ss = s.add_subparsers(dest="kind", required=True)
    w = ss.add_parser("web", help="Nuclei scan of an in-scope URL")
    w.add_argument("target")
    w.add_argument("--severity", default="low,medium,high,critical")
    w.add_argument("--tags", default="")
    w.add_argument("--rate-limit", type=int, default=50)
    w.set_defaults(func=cmd_scan_web)
    c = ss.add_parser("code", help="Semgrep + Trivy scan of a local source directory")
    c.add_argument("path")
    c.add_argument("--semgrep-config", default="p/default")
    c.set_defaults(func=cmd_scan_code)

    z = sub.add_parser("zap-export", help="save ZAP's alerts for an in-scope target to results/")
    z.add_argument("target")
    z.add_argument("--zap-url", default="http://127.0.0.1:8090")
    z.set_defaults(func=cmd_zap_export)

    sc = sub.add_parser("scope", help="show the authorized scope")
    sc.set_defaults(func=cmd_scope)

    args = p.parse_args(argv)
    try:
        return args.func(args)
    except runners.OutOfScope as e:
        print(f"refused: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
