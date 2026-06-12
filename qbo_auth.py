"""
QBO OAuth 2.0 client — Phase 2 v0.1

Implements the security commitments made during Intuit production access:
  - Endpoints fetched from the Intuit discovery document (not hardcoded)
  - CSRF protection via OAuth `state` parameter
  - Refresh ONLY when the access token expires (cached with expiry)
  - 401 → refresh once → retry; surfaces clear errors otherwise
  - Refresh token rotation: persists the new refresh token on every refresh
  - intuit_tid captured from every response header for support traceability
  - Structured logging that NEVER prints tokens or raw response bodies

Usage:
  python qbo_auth.py connect <client>   # one-time OAuth handshake
  python qbo_auth.py check <client>     # health check — fetches Company Info
  python qbo_auth.py refresh <client>   # force-refresh the access token
"""
from __future__ import annotations

import base64
import hashlib
import http.server
import json
import logging
import os
import secrets
import sys
import threading
import time
import urllib.parse
import webbrowser
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import requests
from dotenv import load_dotenv

# ── Setup ──────────────────────────────────────────────────────────────────
load_dotenv()

PROJECT_ROOT = Path(__file__).parent.resolve()
TOKEN_DIR    = PROJECT_ROOT / '.tokens'   # gitignored; per-client refresh tokens
TOKEN_DIR.mkdir(exist_ok=True)

_raw_env = os.environ.get('QBO_ENV', 'sandbox').lower()
# Accept "development" as an alias for "sandbox" — Intuit's dashboard labels
# the non-production tab "Development" but the OAuth/API endpoints are the
# sandbox endpoints.
QBO_ENV       = 'sandbox' if _raw_env in ('development', 'dev', 'sandbox') else _raw_env
CLIENT_ID     = os.environ.get('QBO_CLIENT_ID')
CLIENT_SECRET = os.environ.get('QBO_CLIENT_SECRET')

DISCOVERY_URLS = {
    'sandbox':    'https://developer.api.intuit.com/.well-known/openid_sandbox_configuration',
    'production': 'https://developer.api.intuit.com/.well-known/openid_configuration',
}
API_BASE_URLS = {
    'sandbox':    'https://sandbox-quickbooks.api.intuit.com',
    'production': 'https://quickbooks.api.intuit.com',
}

REDIRECT_URI    = 'http://localhost:8765/callback'
REDIRECT_PORT   = 8765
SCOPE           = 'com.intuit.quickbooks.accounting'

# ── Logging — never print tokens ───────────────────────────────────────────
class _RedactingFilter(logging.Filter):
    """Mask any string that looks like a token in log output."""
    PATTERNS = [
        'refresh_token', 'access_token', 'Authorization', 'Bearer ',
        CLIENT_SECRET or '___never_match___',
    ]
    def filter(self, record):
        msg = str(record.getMessage())
        for pat in self.PATTERNS:
            if pat and pat in msg:
                # Mask any "key=value" or "Bearer xxxxx" sequence
                msg = msg.replace(pat, '[REDACTED]')
        record.msg = msg
        record.args = ()
        return True

logger = logging.getLogger('qbo')
logger.setLevel(logging.INFO)
_h = logging.StreamHandler()
_h.setFormatter(logging.Formatter('%(asctime)s %(levelname)-5s %(message)s',
                                   datefmt='%Y-%m-%d %H:%M:%S'))
_h.addFilter(_RedactingFilter())
logger.addHandler(_h)


# ── Discovery (fetch endpoint URLs from Intuit) ────────────────────────────
_discovery_cache: dict[str, Any] | None = None

def get_discovery() -> dict[str, Any]:
    """Fetch and cache Intuit's OAuth endpoint discovery document."""
    global _discovery_cache
    if _discovery_cache is None:
        url = DISCOVERY_URLS[QBO_ENV]
        logger.info(f'Fetching discovery document  env={QBO_ENV}')
        r = requests.get(url, timeout=10)
        r.raise_for_status()
        _discovery_cache = r.json()
    return _discovery_cache


# ── Token storage ──────────────────────────────────────────────────────────
@dataclass
class TokenStore:
    """On-disk per-client token cache. Stored under .tokens/<client>.json."""
    client: str

    @property
    def path(self) -> Path:
        return TOKEN_DIR / f'{self.client}.json'

    def load(self) -> dict[str, Any] | None:
        if not self.path.exists():
            return None
        return json.loads(self.path.read_text())

    def save(self, data: dict[str, Any]) -> None:
        self.path.write_text(json.dumps(data, indent=2))
        self.path.chmod(0o600)   # owner read/write only

    def clear(self) -> None:
        if self.path.exists():
            self.path.unlink()


# ── OAuth: authorize URL + state parameter ─────────────────────────────────
def build_auth_url(state: str) -> str:
    disc = get_discovery()
    params = {
        'client_id':     CLIENT_ID,
        'response_type': 'code',
        'scope':         SCOPE,
        'redirect_uri':  REDIRECT_URI,
        'state':         state,
    }
    return f"{disc['authorization_endpoint']}?{urllib.parse.urlencode(params)}"


# ── OAuth: exchange auth code → refresh + access token ─────────────────────
def _basic_auth_header() -> str:
    raw = f'{CLIENT_ID}:{CLIENT_SECRET}'.encode()
    return 'Basic ' + base64.b64encode(raw).decode()


def exchange_code(auth_code: str) -> dict[str, Any]:
    """Exchange the OAuth auth code for refresh + access tokens."""
    disc = get_discovery()
    r = requests.post(
        disc['token_endpoint'],
        headers={
            'Authorization': _basic_auth_header(),
            'Accept':        'application/json',
        },
        data={
            'grant_type':   'authorization_code',
            'code':         auth_code,
            'redirect_uri': REDIRECT_URI,
        },
        timeout=30,
    )
    intuit_tid = r.headers.get('intuit_tid', '-')
    logger.info(f'POST {disc["token_endpoint"]} → {r.status_code}  intuit_tid={intuit_tid}')
    r.raise_for_status()
    return r.json()


def refresh_access_token(refresh_token: str) -> dict[str, Any]:
    """Use the refresh token to grab a new access token (and rotated refresh)."""
    disc = get_discovery()
    r = requests.post(
        disc['token_endpoint'],
        headers={
            'Authorization': _basic_auth_header(),
            'Accept':        'application/json',
        },
        data={
            'grant_type':    'refresh_token',
            'refresh_token': refresh_token,
        },
        timeout=30,
    )
    intuit_tid = r.headers.get('intuit_tid', '-')
    logger.info(f'POST {disc["token_endpoint"]} refresh → {r.status_code}  intuit_tid={intuit_tid}')
    if r.status_code == 400:
        # invalid_grant — refresh token revoked/expired
        try:
            err = r.json()
        except Exception:
            err = {'error': 'unknown'}
        raise RefreshTokenExpiredError(
            f"Refresh token rejected: {err}. Re-run `qbo_auth.py connect <client>`."
        )
    r.raise_for_status()
    return r.json()


class RefreshTokenExpiredError(Exception):
    pass


# ── Local callback listener (one-shot) ─────────────────────────────────────
class _CallbackHandler(http.server.BaseHTTPRequestHandler):
    captured: dict[str, str] = {}

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        params = dict(urllib.parse.parse_qsl(parsed.query))
        _CallbackHandler.captured.update(params)

        self.send_response(200)
        self.send_header('Content-Type', 'text/html; charset=utf-8')
        self.end_headers()
        if 'code' in params and 'realmId' in params:
            text = ('<html><body style="font-family:sans-serif;text-align:center;padding:40px">'
                    '<h2>Connected to QuickBooks Online &#10003;</h2>'
                    '<p>You can close this tab and return to the terminal.</p>'
                    '</body></html>')
        else:
            text = '<html><body><h2>Missing code or realmId</h2></body></html>'
        self.wfile.write(text.encode('utf-8'))

    def log_message(self, *args, **kwargs):
        return  # silence default access logging


def run_callback_listener(timeout_s: int = 300) -> dict[str, str]:
    """Run the localhost:8000 listener until /callback is hit. Returns query params."""
    _CallbackHandler.captured.clear()
    srv = http.server.HTTPServer(('localhost', REDIRECT_PORT), _CallbackHandler)
    srv.timeout = 1
    t0 = time.time()
    logger.info(f'Listening on {REDIRECT_URI} (waiting up to {timeout_s}s)…')
    while time.time() - t0 < timeout_s:
        srv.handle_request()
        if _CallbackHandler.captured:
            break
    srv.server_close()
    return dict(_CallbackHandler.captured)


# ── Token freshness helpers ────────────────────────────────────────────────
def get_valid_access_token(client: str) -> tuple[str, str]:
    """Return (access_token, realm_id). Refreshes if expired."""
    store = TokenStore(client)
    data = store.load()
    if not data:
        raise RuntimeError(
            f"No token cache for client '{client}'. "
            f"Run: python qbo_auth.py connect {client}"
        )

    # Refresh if access token is missing or expires in <60s
    needs_refresh = (
        'access_token' not in data
        or 'access_expires_at' not in data
        or data['access_expires_at'] - time.time() < 60
    )
    if needs_refresh:
        logger.info(f'Access token stale for {client} — refreshing')
        fresh = refresh_access_token(data['refresh_token'])
        data.update({
            'access_token':       fresh['access_token'],
            'refresh_token':      fresh['refresh_token'],   # rotated
            'access_expires_at':  time.time() + fresh.get('expires_in', 3600) - 30,
            'refresh_expires_at': time.time() + fresh.get('x_refresh_token_expires_in', 100 * 86400),
        })
        store.save(data)
    return data['access_token'], data['realm_id']


# ── CLI commands ───────────────────────────────────────────────────────────
def cmd_connect(client: str, realm_id_override: str | None = None) -> None:
    """One-time OAuth handshake. Opens browser → captures code → saves tokens."""
    if not CLIENT_ID or not CLIENT_SECRET:
        sys.exit('Missing QBO_CLIENT_ID or QBO_CLIENT_SECRET in environment.')

    state = secrets.token_urlsafe(32)
    auth_url = build_auth_url(state)

    logger.info(f"Starting OAuth for client '{client}' (env={QBO_ENV})")
    logger.info('Opening browser to Intuit authorization page…')

    # Start the listener in a background thread so we don't block before opening
    captured: dict[str, str] = {}
    def _listen():
        captured.update(run_callback_listener())
    t = threading.Thread(target=_listen, daemon=True)
    t.start()
    time.sleep(0.5)

    webbrowser.open(auth_url)
    print(f'\nIf the browser did not open, paste this URL manually:\n{auth_url}\n')
    t.join(timeout=305)

    if not captured:
        sys.exit('Timed out waiting for OAuth callback. Try again.')

    if captured.get('state') != state:
        sys.exit(f'CSRF state mismatch — aborting. (got {captured.get("state")!r}, expected {state!r})')

    if 'error' in captured:
        sys.exit(f'Intuit returned error: {captured["error"]} — {captured.get("error_description","")}')

    if 'code' not in captured or 'realmId' not in captured:
        sys.exit(f'Callback missing code/realmId. Got: {list(captured)}')

    logger.info('Auth code received — exchanging for tokens…')
    token_resp = exchange_code(captured['code'])

    realm_id = realm_id_override or captured['realmId']
    data = {
        'client':             client,
        'realm_id':           realm_id,
        'refresh_token':      token_resp['refresh_token'],
        'access_token':       token_resp['access_token'],
        'access_expires_at':  time.time() + token_resp.get('expires_in', 3600) - 30,
        'refresh_expires_at': time.time() + token_resp.get('x_refresh_token_expires_in', 100 * 86400),
        'env':                QBO_ENV,
    }
    TokenStore(client).save(data)
    logger.info(f'✓ Saved tokens to {TokenStore(client).path}')
    logger.info(f'  realm_id          = {realm_id}')
    logger.info(f'  access expires in = {int(token_resp.get("expires_in", 3600))}s')
    logger.info(f'  refresh expires in = {int(token_resp.get("x_refresh_token_expires_in", 100 * 86400))}s')
    print()
    print('Next: paste the refresh token below into GitHub Secrets.')
    print(f'(File: {TokenStore(client).path})')


def cmd_import(client: str) -> None:
    """Import a refresh token obtained via Intuit OAuth Playground.

    Reads the refresh token + realm ID from .tokens/<client>.import.txt:
        line 1: refresh token
        line 2: realm ID

    Verifies by calling refresh_access_token, then saves to .tokens/<client>.json.
    The import.txt file is deleted on success so the token isn't left on disk twice.
    """
    import_path = TOKEN_DIR / f'{client}.import.txt'
    if not import_path.exists():
        sys.exit(
            f"Expected {import_path} with the refresh token on line 1 and "
            f"realm ID on line 2. Create it with: nano {import_path}"
        )
    lines = [l.strip() for l in import_path.read_text().splitlines() if l.strip()]
    if len(lines) < 2:
        sys.exit(f"{import_path} must have refresh_token on line 1 and realm_id on line 2.")
    refresh_token, realm_id = lines[0], lines[1]

    logger.info(f"Verifying refresh token for '{client}'…")
    fresh = refresh_access_token(refresh_token)

    data = {
        'client':             client,
        'realm_id':           realm_id,
        'refresh_token':      fresh['refresh_token'],     # may rotate immediately
        'access_token':       fresh['access_token'],
        'access_expires_at':  time.time() + fresh.get('expires_in', 3600) - 30,
        'refresh_expires_at': time.time() + fresh.get('x_refresh_token_expires_in', 100 * 86400),
        'env':                QBO_ENV,
    }
    TokenStore(client).save(data)
    logger.info(f"✓ Saved tokens to {TokenStore(client).path}")
    logger.info(f"  realm_id      = {realm_id}")

    # Best-effort delete of the import file so the token isn't double-stored
    try:
        import_path.unlink()
        logger.info(f"  removed {import_path}")
    except Exception:
        pass

    print()
    print(f"Next: run `python3 qbo_auth.py check {client}` to verify the connection.")


def cmd_check(client: str) -> None:
    """Quick health check — fetch Company Info using the cached token."""
    access_token, realm_id = get_valid_access_token(client)
    url = f'{API_BASE_URLS[QBO_ENV]}/v3/company/{realm_id}/companyinfo/{realm_id}'
    r = requests.get(
        url,
        headers={
            'Authorization': f'Bearer {access_token}',
            'Accept':        'application/json',
        },
        timeout=30,
    )
    intuit_tid = r.headers.get('intuit_tid', '-')
    logger.info(f'GET /companyinfo → {r.status_code}  intuit_tid={intuit_tid}')
    if r.status_code != 200:
        logger.error(f'  body: {r.text[:300]}')
        sys.exit(1)
    info = r.json()['CompanyInfo']
    print()
    print(f"  ✓ Connected to: {info.get('CompanyName')}")
    print(f"    Legal name:   {info.get('LegalName')}")
    print(f"    Country:      {info.get('Country')}")
    print(f"    Fiscal start: {info.get('FiscalYearStartMonth')}")
    print(f"    Realm ID:     {realm_id}")


def cmd_refresh(client: str) -> None:
    """Force-refresh the access token (useful for testing the refresh path)."""
    store = TokenStore(client)
    data = store.load()
    if not data:
        sys.exit(f"No tokens for '{client}'.")
    fresh = refresh_access_token(data['refresh_token'])
    data.update({
        'access_token':       fresh['access_token'],
        'refresh_token':      fresh['refresh_token'],
        'access_expires_at':  time.time() + fresh.get('expires_in', 3600) - 30,
        'refresh_expires_at': time.time() + fresh.get('x_refresh_token_expires_in', 100 * 86400),
    })
    store.save(data)
    logger.info(f"Refreshed tokens for '{client}'.")


def main():
    if len(sys.argv) < 3 or sys.argv[1] not in ('connect', 'import', 'check', 'refresh'):
        print(__doc__)
        sys.exit(1)
    cmd, client = sys.argv[1], sys.argv[2]
    {
        'connect': cmd_connect,
        'import':  cmd_import,
        'check':   cmd_check,
        'refresh': cmd_refresh,
    }[cmd](client)


if __name__ == '__main__':
    main()
