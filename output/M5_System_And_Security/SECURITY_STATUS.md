# Security checklist — proposal section 3.8
| Control | Status |
|---|---|
| Loopback binding | Implemented in `python -m api.main`; deployment must preserve this |
| Token comparison and fail-closed | Implemented; integration test |
| Request size and field limits | Implemented; tested |
| No URL fetch or DNS resolution in API | Implemented in mock path; SSRF test |
| Rate limit | In-process 60/min; tested; not multi-worker safe |
| Safe errors | Implemented |
| Origin allowlist | Pending extension ID decision |
| Timeout | Pending end-to-end budget and worker design |
| OWASP ASVS L1 / ZAP | Pending |
| Bandit / Semgrep / pip-audit | Pending scans |
| Nonroot read-only CPU/RAM container | Pending deployment |
| Deep HTML / oversized image DoS | Only size limit implemented; deep HTML fuzz pending |
| Chrome CSP/no eval/minimal permissions | Pending extension |
| minisign KB/model verification | Pending |
| Full SSRF sandbox network isolation | Pending sandbox team |
