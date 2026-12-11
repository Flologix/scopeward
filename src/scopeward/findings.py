"""Normalized finding model and parsers for each supported scanner's output."""

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]


@dataclass
class Finding:
    source: str  # zap | nuclei | semgrep | trivy
    rule: str  # scanner rule / template / CVE id
    title: str
    severity: str  # one of SEVERITY_ORDER
    category: str  # web | code | dependency | secret
    description: str = ""
    remediation: str = ""
    cwe: list[str] = field(default_factory=list)
    owasp: list[str] = field(default_factory=list)  # OWASP Top 10 2021 categories, e.g. "A03:2021"
    cvss: float | None = None
    references: list[str] = field(default_factory=list)
    locations: list[str] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)

    @property
    def id(self) -> str:
        digest = hashlib.sha1(f"{self.source}:{self.rule}:{self.title}".encode()).hexdigest()
        return f"SW-{digest[:8].upper()}"

    @property
    def rank(self) -> int:
        return SEVERITY_ORDER.index(self.severity)


def _sev(value: str | None, mapping: dict[str, str]) -> str:
    return mapping.get((value or "").strip().lower(), "info")


def _cwe(values) -> list[str]:
    out = []
    for v in values if isinstance(values, list) else [values]:
        if v in (None, "", "-1", -1, 0, "0"):
            continue
        s = str(v).upper()
        # semgrep style: "CWE-79: Improper Neutralization ..."
        s = s.split(":")[0].strip()
        out.append(s if s.startswith("CWE-") else f"CWE-{s}")
    return out


# ---------------------------------------------------------------- nuclei

def parse_nuclei(path: Path) -> list[Finding]:
    findings = []
    for line in path.read_text().splitlines():
        if not line.strip():
            continue
        r = json.loads(line)
        info = r.get("info", {})
        matcher = r.get("matcher-name")
        title = info.get("name") or r.get("template-id")
        if matcher:
            title = f"{title}: {matcher}"
        refs = info.get("reference") or []
        findings.append(Finding(
            source="nuclei",
            rule=r.get("template-id", ""),
            title=title,
            severity=_sev(info.get("severity"), {s: s for s in SEVERITY_ORDER} | {"unknown": "info"}),
            category="web",
            description=info.get("description") or "",
            remediation=info.get("remediation") or "",
            cwe=_cwe(info.get("classification", {}).get("cwe-id") or []),
            references=refs if isinstance(refs, list) else [refs],
            locations=[r.get("matched-at") or r.get("host", "")],
            evidence=[", ".join(r["extracted-results"])] if r.get("extracted-results") else [],
        ))
    return findings


# ---------------------------------------------------------------- zap

ZAP_RISK = {"high": "high", "medium": "medium", "low": "low", "informational": "info"}


def _zap_alerts(data) -> list[dict]:
    # API format: {"alerts": [...]}; traditional JSON report: {"site": [{"alerts": [...]}]}
    if isinstance(data, dict) and "alerts" in data:
        return data["alerts"]
    if isinstance(data, dict) and "site" in data:
        alerts = []
        for site in data["site"]:
            for a in site.get("alerts", []):
                for inst in a.get("instances") or [{}]:
                    alerts.append(a | {"url": inst.get("uri"), "param": inst.get("param"),
                                       "evidence": inst.get("evidence"),
                                       "risk": a.get("riskdesc", "").split(" ")[0],
                                       "solution": a.get("solution"), "description": a.get("desc")})
        return alerts
    return []


def parse_zap(path: Path) -> list[Finding]:
    findings = []
    for a in _zap_alerts(json.loads(path.read_text())):
        if (a.get("confidence") or "").lower() == "false positive":
            continue
        loc = a.get("url", "")
        if a.get("param"):
            loc += f" (param: {a['param']})"
        findings.append(Finding(
            source="zap",
            rule=str(a.get("pluginId") or a.get("pluginid") or ""),
            title=a.get("alert") or a.get("name", ""),
            severity=_sev(a.get("risk"), ZAP_RISK),
            category="web",
            description=_strip_html(a.get("description", "")),
            remediation=_strip_html(a.get("solution", "")),
            cwe=_cwe(a.get("cweid")),
            owasp=sorted({f"{k.split('_')[2]}:2021" for k in (a.get("tags") or {}) if k.startswith("OWASP_2021_")}),
            references=[u for u in _strip_html(a.get("reference", "")).split() if u.startswith("http")],
            locations=[loc],
            evidence=[a["evidence"]] if a.get("evidence") else [],
        ))
    return findings


def _strip_html(text: str) -> str:
    import re
    return re.sub(r"<[^>]+>", "\n", text or "").strip()


# ---------------------------------------------------------------- semgrep

SEMGREP_SEV = {"critical": "critical", "error": "high", "high": "high",
               "warning": "medium", "medium": "medium", "info": "low", "low": "low"}


def parse_semgrep(path: Path) -> list[Finding]:
    findings = []
    for r in json.loads(path.read_text()).get("results", []):
        extra = r.get("extra", {})
        meta = extra.get("metadata", {})
        refs = meta.get("references") or []
        findings.append(Finding(
            source="semgrep",
            rule=r.get("check_id", ""),
            title=r.get("check_id", "").rsplit(".", 1)[-1].replace("-", " ").capitalize(),
            severity=_sev(extra.get("severity"), SEMGREP_SEV),
            category="code",
            description=extra.get("message", ""),
            remediation=extra.get("fix") or "",
            cwe=_cwe(meta.get("cwe") or []),
            owasp=[o.split(" ")[0] for o in meta.get("owasp") or [] if ":2021" in o],
            references=refs if isinstance(refs, list) else [refs],
            locations=[f"{r.get('path')}:{r.get('start', {}).get('line')}"],
        ))
    return findings


# ---------------------------------------------------------------- trivy

TRIVY_SEV = {"critical": "critical", "high": "high", "medium": "medium", "low": "low", "unknown": "info"}


def parse_trivy(path: Path) -> list[Finding]:
    findings = []
    for result in json.loads(path.read_text()).get("Results", []) or []:
        target = result.get("Target", "")
        for v in result.get("Vulnerabilities") or []:
            fixed = v.get("FixedVersion")
            pkg = f"{v.get('PkgName')}@{v.get('InstalledVersion')}"
            # Trivy titles often repeat the package name as a prefix
            # ("qs: qs: Denial ...", "lodash: nodejs-lodash: prototype ..."), so drop those prefixes.
            vtitle = v.get("Title") or ""
            name = (v.get("PkgName") or "").lower().rsplit("/", 1)[-1]
            while ": " in vtitle and name and name in vtitle.split(": ", 1)[0].lower():
                vtitle = vtitle.split(": ", 1)[1]
            findings.append(Finding(
                source="trivy",
                rule=v.get("VulnerabilityID", ""),
                title=f"{v.get('VulnerabilityID')} in {v.get('PkgName')}" + (f": {vtitle}" if vtitle else ""),
                severity=_sev(v.get("Severity"), TRIVY_SEV),
                category="dependency",
                description=v.get("Description", ""),
                remediation=f"Upgrade {v.get('PkgName')} to {fixed}." if fixed else "No fixed version published yet; assess exposure or replace the package.",
                cwe=_cwe(v.get("CweIDs") or []),
                cvss=max((c.get("V3Score") or 0 for c in (v.get("CVSS") or {}).values()), default=None) or None,
                references=[v["PrimaryURL"]] if v.get("PrimaryURL") else [],
                locations=[f"{target} ({pkg})"],
            ))
        for s in result.get("Secrets") or []:
            findings.append(Finding(
                source="trivy",
                rule=s.get("RuleID", ""),
                title=f"Hardcoded secret: {s.get('Title')}",
                severity=_sev(s.get("Severity"), TRIVY_SEV),
                category="secret",
                description=f"{s.get('Category', 'Secret')} found in source. Anyone with access to the code or build artifacts can use it.",
                remediation="Revoke and rotate the credential, remove it from the code and history, and load it from a secret store or environment variable.",
                cwe=["CWE-798"],
                locations=[f"{target}:{s.get('StartLine')}"],
                evidence=[s["Match"]] if s.get("Match") else [],
            ))
    return findings


# ---------------------------------------------------------------- loading

def detect(path: Path) -> str | None:
    text = path.read_text(errors="replace").lstrip()
    if not text:
        return None
    if path.suffix == ".jsonl" or (text.startswith("{") and '"template-id"' in text.split("\n", 1)[0]):
        return "nuclei"
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return None
    if isinstance(data, dict):
        if "alerts" in data or ("site" in data and "@version" in data):
            return "zap"
        if "results" in data and ("paths" in data or "errors" in data):
            return "semgrep"
        if "Results" in data or "SchemaVersion" in data:
            return "trivy"
    return None


PARSERS = {"nuclei": parse_nuclei, "zap": parse_zap, "semgrep": parse_semgrep, "trivy": parse_trivy}


def load(paths: list[Path]) -> tuple[list[Finding], list[str]]:
    """Parse every recognized results file; return findings and the files that were skipped."""
    findings, skipped = [], []
    for p in paths:
        kind = detect(p)
        if kind is None:
            skipped.append(str(p))
            continue
        findings.extend(PARSERS[kind](p))
    return findings, skipped


def merge(findings: list[Finding]) -> list[Finding]:
    """Collapse repeats of the same issue into one finding with all its locations."""
    merged: dict[tuple, Finding] = {}
    for f in findings:
        key = (f.source, f.rule, f.title)
        if key not in merged:
            merged[key] = f
            continue
        m = merged[key]
        m.locations += [loc for loc in f.locations if loc not in m.locations]
        m.evidence += [e for e in f.evidence if e not in m.evidence]
    return sorted(merged.values(), key=lambda f: (f.rank, -len(f.locations), f.title))
