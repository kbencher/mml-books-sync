# Security policy

This codebase is a private internal-use tool serving fractional-CFO clients
of Moon Mountain Labs. It is not listed on the QuickBooks App Store. The
following commitments were made during Intuit's production-access review
and are enforced by code and process.

## Data flow

- **Read**: Intuit QBO API → agent (GitHub Actions runner or local Python).
- **Write**: agent → engaged client's own Google Sheets workbook.
- **Display**: Streamlit Cloud dashboard reads from the client's workbook
  and renders to authorized viewers only (client + operator).

QBO data never reaches a third party other than:
- Intuit (the source)
- Google (the client-chosen Sheets storage)

No aggregation across clients. No marketing or analytics use. No resale.

## Credential storage

| Credential | Where it lives | Encryption |
|---|---|---|
| Intuit Client ID / Client Secret | GitHub Secrets, Streamlit Cloud Secrets | At-rest by platform |
| Per-client OAuth refresh token | GitHub Secrets, Streamlit Cloud Secrets | At-rest by platform |
| Realm ID | Per-client config (non-secret identifier) | n/a |

- No secrets committed to the repository.
- No tokens logged or printed.
- No tokens stored in plain text outside platform-managed secret stores.
- Pre-commit hook scans for accidentally-staged secrets before any push.

## OAuth implementation

- Endpoints fetched from Intuit's discovery document
  (`/.well-known/openid_configuration`) — not hardcoded.
- CSRF protection via the OAuth 2.0 `state` parameter on authorize requests.
- Access tokens refreshed only when they expire (or within 60s of expiry).
- Refresh-token rotation: a new refresh token is persisted on every refresh.
- 401 responses trigger one refresh + retry; persistent 401s surface a clear
  `RefreshTokenExpiredError` requiring an operator-driven reconnect.
- Exponential backoff on 5xx and network errors (up to 3 retries).
- `intuit_tid` response header captured on every API call for support traceability.

## Logging

- Structured logs at the application level; redaction filter masks anything
  matching token patterns (`refresh_token`, `access_token`, `Bearer …`, the
  Client Secret value, etc.) before output.
- GitHub Actions automatically masks any registered secret value if it would
  appear in workflow logs.
- 90-day GitHub Actions log retention.

## MFA

The following accounts are protected by multi-factor authentication. Any
change to this policy is a code-of-conduct violation.

- Intuit Developer account
- GitHub account (also required by GitHub for repo contributors)
- Google account (owns the Sheets and Streamlit Cloud SSO)
- Streamlit Cloud (inherited via Google + GitHub SSO)

## Dependency & vulnerability management

- GitHub Dependabot alerts enabled on this repository.
- `pip-audit` and `Bandit` scans run on each release; outputs committed under
  `security/scans/YYYY-MM-DD/`.
- Dependencies pinned to minimum versions known to resolve at scan time.

## Incident response

- Operator: Keith Bencher (`keith@moonmountainlabs.com`).
- Refresh token compromise: revoke via Intuit dashboard → re-run OAuth flow
  for the affected client.
- Client Secret compromise: rotate via Intuit Production tab → update
  GitHub Secrets + Streamlit Cloud Secrets → invalidate any cached tokens.
- Notify Intuit's security team within 72 hours of any incident touching
  client QBO data.

## Customer revocation

Any client may revoke access at any time:

- **From QuickBooks Online**: gear icon → Apps → Manage Connections → revoke.
- Revocation invalidates the refresh token immediately; the agent surfaces a
  `RefreshTokenExpiredError` on next run and stops.

## Compliance

US-only operation. No GDPR-scoped (EU) data subjects. No CCPA reporting
threshold reached at current client count.

---

Last reviewed: 2026-06-12
