<p align="center">
  <img src="assets/banner.svg" alt="Scopeward: scope-first security auditing for web and desktop apps" width="100%">
</p>

<p align="center">
  <a href="LICENSE"><img alt="License: Apache 2.0" src="https://img.shields.io/badge/license-Apache%202.0-0e7490"></a>
  <img alt="Python 3.11+" src="https://img.shields.io/badge/python-3.11%2B-0e7490">
  <img alt="Status: alpha" src="https://img.shields.io/badge/status-alpha-f59e0b">
</p>

**Scopeward** connects the best open-source security scanners to AI agents like Claude Code over
[MCP](https://modelcontextprotocol.io), enforces an authorized scope before anything is scanned,
and turns the scanners' output into a single report you can hand to a client.

It does not try to replace ZAP, Nuclei, Semgrep or Trivy. It is the layer around them that
security audits actually need: **scope, audit trail, de-duplication and reporting.**

## Features

- **Scope first.** Every scan target is checked against `scope.yaml`. Out-of-scope targets are
  refused, and web findings on third-party hosts the scanner wandered into are dropped from reports.
- **Audit trail.** Every scan, export and refusal is appended to `logs/audit.jsonl` with a timestamp.
- **One report from four scanners.** ZAP, Nuclei, Semgrep and Trivy results are normalized,
  merged (one finding, many locations) and ranked, with CWE, OWASP Top 10 and CVSS where available.
- **Client-ready output.** Self-contained HTML (prints cleanly to PDF), PDF, Markdown or JSON.
- **Safe with hostile input.** Scanner output is treated as untrusted: reports are escaped and
  locked down with a script-blocking Content Security Policy.
- **Agent-native.** Ships an MCP server, so Claude Code (or any MCP client) can scan, export and
  report through tools that cannot step outside scope.
- **No data leaves your machine by default.** Nuclei runs without interactsh, and everything binds to localhost.

## Quick start

Requirements: Python 3.11+, [uv](https://docs.astral.sh/uv/), Docker, and the scanners you want to use:
[Nuclei](https://github.com/projectdiscovery/nuclei), [Semgrep](https://semgrep.dev),
[Trivy](https://trivy.dev).

```sh
git clone https://github.com/FlologixAI/scopeward && cd scopeward
uv sync

# lab: OWASP ZAP (with its MCP add-on) + OWASP Juice Shop as a practice target
printf 'ZAP_MCP_KEY=%s\nZAP_API_KEY=%s\n' "$(openssl rand -hex 24)" "$(openssl rand -hex 24)" > .env
docker compose up -d
```

Scan the practice target and build a report:

```sh
uv run scopeward scope                                  # what you're authorized to test
uv run scopeward scan web http://127.0.0.1:3001         # Nuclei
uv run scopeward scan code ./path/to/source             # Semgrep + Trivy
uv run scopeward zap-export http://127.0.0.1:3001       # save ZAP's alerts (after a ZAP scan)
uv run scopeward report -o reports/report.html          # or .pdf / .md / .json
```

## Using it from Claude Code

`.mcp.json` registers three servers for this folder: `scopeward`, `semgrep` and `trivy`.
Add ZAP's official MCP add-on with your key (kept out of the repo):

```sh
source .env
claude mcp add -s local --transport http zap http://127.0.0.1:8282/mcp --header "Authorization: $ZAP_MCP_KEY"
```

Then ask, for example:

> Spider and scan http://127.0.0.1:3001 with ZAP, run Nuclei against it, export the ZAP alerts,
> and generate a PDF report.

| MCP server | Tools | Source |
|---|---|---|
| `scopeward` | `show_scope`, `nuclei_scan`, `zap_export`, `code_scan`, `generate_report` | this repo |
| `zap` | spider, active scan, alerts, … | [ZAP MCP add-on](https://www.zaproxy.org/docs/desktop/addons/mcp-integration/) (official, alpha) |
| `semgrep` | static analysis | [Semgrep MCP](https://semgrep.dev/docs/mcp) (official, beta) |
| `trivy` | dependency, secret and misconfiguration scanning | [trivy-mcp](https://github.com/aquasecurity/trivy-mcp) (official, experimental) |

The `zap`, `semgrep` and `trivy` servers do not read `scope.yaml`. Scopeward's own tools do, and
the report drops out-of-scope web findings regardless of which scanner produced them.

## Scope file

```yaml
engagement: Acme Corp external web assessment
client: Acme Corp
hosts:
  - app.acme.example
  - "*.staging.acme.example"   # subdomains only, not the apex
cidrs:
  - 203.0.113.0/28
```

## Roadmap

- [ ] Desktop app checks: binary hardening (ASLR/DEP/signing), Electron `asar` secrets, update-channel security
- [ ] Scope enforcement for third-party MCP servers via a proxy
- [ ] Re-test mode: diff two reports and show what was fixed
- [ ] Optional LLM triage of false positives

## Responsible use

Scopeward is for testing systems **you own or are explicitly authorized in writing to test.**
Scanning systems without permission is illegal in most countries. The scope file is a safety
net, not a legal authorization. Keep signed rules of engagement for every target you add.

## Contributing

Issues and pull requests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md), and report
vulnerabilities in Scopeward itself privately as described in [SECURITY.md](SECURITY.md).

## License

[Apache License 2.0](LICENSE). Scopeward orchestrates third-party scanners that keep their own
licenses; Semgrep's registry rules in particular are under the
[Semgrep Rules License](https://semgrep.dev/legal/rules-license).
