import json
from pathlib import Path

import pytest

from scopeward import report, runners
from scopeward.findings import detect, load, merge
from scopeward.scope import in_scope

FIX = Path(__file__).parent / "fixtures"
SCOPE = {"hosts": ["127.0.0.1", "*.example.com"], "cidrs": ["10.0.0.0/8"]}


@pytest.mark.parametrize("target, expected", [
    ("http://127.0.0.1:3001/api", True),
    ("https://app.example.com/login", True),
    ("https://example.com", False),           # wildcard covers subdomains only
    ("https://evil-example.com", False),
    ("10.1.2.3", True),
    ("http://192.168.1.1", False),
    ("https://app.example.com.attacker.io", False),
])
def test_in_scope(target, expected):
    assert in_scope(target, SCOPE) is expected


def test_detects_each_scanner():
    assert {p.name: detect(p) for p in FIX.iterdir()} == {
        "nuclei.jsonl": "nuclei", "zap.json": "zap", "semgrep.json": "semgrep", "trivy.json": "trivy"}


def test_parse_and_merge():
    raw, skipped = load(sorted(FIX.iterdir()))
    assert not skipped
    findings = merge(raw)
    assert len(findings) < len(raw)  # repeats were merged
    assert {f.source for f in findings} == {"nuclei", "zap", "semgrep", "trivy"}
    assert [f.rank for f in findings] == sorted(f.rank for f in findings)
    assert len({f.id for f in findings}) == len(findings)
    assert any(f.category == "secret" for f in findings)
    assert any(f.cvss for f in findings if f.source == "trivy")


def test_report_drops_out_of_scope_web_locations(tmp_path):
    scope_file = tmp_path / "scope.yaml"
    scope_file.write_text("hosts: [nothing.invalid]\n")
    data = report.build(sorted(FIX.iterdir()), scope_file=scope_file)
    assert not [f for f in data["findings"] if f.category == "web"]
    assert data["out_of_scope"] > 0
    assert any(f.category == "dependency" for f in data["findings"])  # non-web kept


@pytest.mark.parametrize("fmt", ["html", "md", "json"])
def test_report_renders(tmp_path, fmt):
    out = tmp_path / f"r.{fmt}"
    summary = report.write(sorted(FIX.iterdir()), out, fmt)
    assert summary["findings"] > 0 and out.stat().st_size > 1000
    if fmt == "json":
        assert json.loads(out.read_text())["findings"][0]["id"].startswith("SW-")


def test_html_report_escapes_scanner_content(tmp_path):
    # Scanner output is attacker-influenced (CVE text, page content, evidence) and must never run in the report.
    payload = "<svg/onload=alert(1)><script>alert(2)</script>"
    zap = tmp_path / "zap.json"
    zap.write_text(json.dumps({"alerts": [{"alert": payload, "risk": "High", "url": "http://127.0.0.1/",
                                           "evidence": payload, "description": payload, "pluginId": "1"}]}))
    html = report.render_html(report.build([zap]))
    assert "<svg/onload" not in html and "<script>alert" not in html
    assert "&lt;script&gt;" in html


def test_scan_refuses_out_of_scope(tmp_path, monkeypatch):
    monkeypatch.setenv("SCOPEWARD_HOME", str(tmp_path))
    (tmp_path / "scope.yaml").write_text("hosts: [localhost]\n")
    with pytest.raises(runners.OutOfScope):
        runners.nuclei("https://example.com")
    log = (tmp_path / "logs" / "audit.jsonl").read_text()
    assert '"refused"' in log
