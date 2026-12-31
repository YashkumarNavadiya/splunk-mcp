import json
import os
import stat
import threading
import time
import urllib.request
from pathlib import Path
from unittest.mock import patch

from splunk_mcp.oauth_pkce import TokenStore, generate_pkce_pair, is_token_expired, login_with_pkce, refresh_access_token
from splunk_mcp.server import _get_config, handle_rpc_request


def test_pkce_pair_and_token_store_permissions(tmp_path: Path):
    verifier, challenge = generate_pkce_pair()
    assert 43 <= len(verifier) <= 128
    assert "=" not in challenge
    assert verifier != challenge

    tok_file = tmp_path / "oauth_token.json"
    store = TokenStore(tok_file)
    store.save({"access_token": "tok-123", "expires_in": 3600})
    mode = stat.S_IMODE(tok_file.stat().st_mode)
    assert mode == 0o600
    loaded = store.load()
    assert loaded is not None
    assert loaded["access_token"] == "tok-123"
    assert not is_token_expired(loaded)


def test_token_refresh_and_dual_auth_priority(tmp_path: Path):
    tok_file = tmp_path / "oauth_token.json"
    store = TokenStore(tok_file)
    store.save({"access_token": "old", "refresh_token": "ref-1", "expires_at": time.time() - 10})

    with patch("splunk_mcp.oauth_pkce._post_token_form", return_value={"access_token": "fresh-oauth", "expires_in": 3600}):
        refreshed = refresh_access_token(store, "https://sso.example.com/token", "cid-1")
    assert refreshed is not None
    assert refreshed["access_token"] == "fresh-oauth"

    with patch.dict(
        os.environ,
        {
            "SPLUNK_OAUTH_TOKEN_FILE": str(tok_file),
            "SPLUNK_OAUTH_CLIENT_ID": "cid-1",
            "SPLUNK_OAUTH_TOKEN_URL": "https://sso.example.com/token",
            "SPLUNK_TOKEN": "",
            "SPLUNK_USER": "",
        },
        clear=False,
    ):
        _, headers, _ = _get_config()
    assert headers["Authorization"] == "Bearer fresh-oauth"


def test_pkce_state_mismatch_rejected(tmp_path: Path):
    tok_file = tmp_path / "oauth_token.json"
    store = TokenStore(tok_file)

    def fake_open(url: str) -> bool:
        import urllib.parse

        qs = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
        cb = qs["redirect_uri"][0] + "?code=abc&state=wrong-state"
        threading.Thread(target=lambda: urllib.request.urlopen(cb, timeout=5).read(), daemon=True).start()
        return True

    with patch("splunk_mcp.oauth_pkce.webbrowser.open", side_effect=fake_open):
        try:
            login_with_pkce(
                auth_url="https://sso.example.com/auth",
                token_url="https://sso.example.com/token",
                client_id="cid-1",
                store=store,
                timeout_sec=5,
            )
            assert False, "Expected PermissionError"
        except PermissionError:
            pass


def test_splunk_oauth_status_tool(tmp_path: Path):
    tok_file = tmp_path / "oauth_token.json"
    TokenStore(tok_file).save({"access_token": "abc", "expires_in": 3600})
    with patch.dict(os.environ, {"SPLUNK_OAUTH_TOKEN_FILE": str(tok_file)}, clear=False):
        resp = handle_rpc_request(
            {
                "jsonrpc": "2.0",
                "id": 99,
                "method": "tools/call",
                "params": {"name": "splunk_oauth", "arguments": {"action": "status"}},
            }
        )
    data = json.loads(resp["result"]["content"][0]["text"])
    assert data["has_cached_token"] is True
    assert data["expired"] is False
