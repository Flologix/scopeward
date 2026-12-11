# Security policy

## Reporting a vulnerability in Scopeward

Please **do not open a public issue** for security problems in Scopeward itself.

Use GitHub's private vulnerability reporting (the **Security** tab → **Report a vulnerability**)
on this repository. Include steps to reproduce, the affected version, and the impact you expect.

We aim to acknowledge reports within 3 business days and to ship a fix or mitigation for
confirmed issues within 30 days, and we'll credit you in the release notes unless you prefer otherwise.

## What counts

Especially interesting for this project:

- Ways to scan a target that is not in `scope.yaml`, or to bypass the scope check
  (parsing tricks, redirects, DNS, encoded hosts)
- Script or HTML injection into generated reports from scanner output
- Leaking secrets (API keys, findings, client data) to third parties
- Gaps or tampering in the audit log

Vulnerabilities found *by* Scopeward in someone else's software should be reported to that
software's maintainers, not here.
