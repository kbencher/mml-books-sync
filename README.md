# CFO Dashboard

Internal fractional-CFO agent that pulls QuickBooks Online (QBO) data into
client-specific Google Sheets dashboards. Read-only on QBO; writes only to
each engaging client's own Sheets workbook.

Operated by **Moon Mountain Labs**.

## Architecture

```
QuickBooks Online           (data source, read via Intuit OAuth 2.0)
        │
        ▼
GitHub Actions              (scheduled daily pull)
        │
        ▼
Google Sheets               (per-client workbook owned by client)
        │
        ▼
Streamlit Cloud dashboard   (auth-gated; client + operator only)
```

## Data flow

QBO → agent → client's own Google Sheet only. **No third-party resale, no
aggregation across clients, no analytics retention.**

## Local development

```bash
# 1. install deps
pip install -r requirements.txt

# 2. create .env (never committed; see .env.example for shape)
cp .env.example .env  # then fill in real values

# 3. import the refresh token obtained from Intuit OAuth Playground
nano .tokens/<client>.import.txt   # line 1: refresh token, line 2: realm ID
python3 qbo_auth.py import <client>

# 4. verify the connection
python3 qbo_auth.py check <client>
```

## Security

See [SECURITY.md](./SECURITY.md) for the full data-handling and credential
policy this codebase commits to.

## Contact

Support: `keith@moonmountainlabs.com`
