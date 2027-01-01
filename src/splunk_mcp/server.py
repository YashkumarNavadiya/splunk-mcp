from __future__ import annotations

import base64
import argparse
import json
import logging
import os
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from splunk_mcp.http_transport import serve_http

from splunk_mcp.oauth_pkce import TokenStore, is_token_expired, login_with_pkce, refresh_access_token

logger = logging.getLogger("splunk_mcp")


TOOLS: list[dict[str, Any]] = [
    {
        "name": "splunk_status",
        "description": "Check Splunk REST API connectivity and server info",
        "inputSchema": {
            "type": "object",
            "properties": {}
        }
    },
    {
        "name": "splunk_search",
        "description": "Run SPL queries & manage jobs: oneshot, create_job, job_status, job_results, cancel_job, list_jobs, list_sourcetypes",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": [
                        "oneshot",
                        "create_job",
                        "job_status",
                        "job_results",
                        "cancel_job",
                        "list_jobs",
                        "list_sourcetypes"
                    ]
                },
                "params": {
                    "type": "object",
                    "default": {}
                }
            },
            "required": [
                "action"
            ]
        }
    },
    {
        "name": "splunk_admin",
        "description": "Admin, alerts, dashboards & HEC: list_indexes, list_saved_searches, run_saved_search, list_apps, list_fired_alerts, list_dashboards, list_lookups, list_users, send_hec_event",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": [
                        "list_indexes",
                        "list_saved_searches",
                        "run_saved_search",
                        "list_apps",
                        "list_fired_alerts",
                        "list_dashboards",
                        "list_lookups",
                        "list_users",
                        "send_hec_event"
                    ]
                },
                "params": {
                    "type": "object",
                    "default": {}
                }
            },
            "required": [
                "action"
            ]
        }
    },
    {
        "name": "splunk_batch",
        "description": "Execute multiple splunk_search or splunk_admin steps in one MCP call",
        "inputSchema": {
            "type": "object",
            "properties": {
                "steps": {
                    "type": "array",
                    "items": {
                        "type": "object"
                    }
                }
            },
            "required": [
                "steps"
            ]
        }
    },
    {
        "name": "splunk_oauth",
        "description": "Manage OAuth 2.1 + PKCE SSO authentication for Splunk (status, login, logout)",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["status", "login", "logout"],
                    "description": "OAuth action to perform"
                },
                "scope": {
                    "type": "string",
                    "description": "Optional OAuth scopes (defaults to openid profile email)"
                }
            },
            "required": ["action"]
        }
    }
]


def _oauth_token_store() -> TokenStore:
    custom = os.environ.get("SPLUNK_OAUTH_TOKEN_FILE", "").strip()
    path = Path(custom).expanduser() if custom else Path.home() / ".config" / "splunk-mcp" / "oauth_token.json"
    return TokenStore(path)


def _get_config() -> tuple[str, dict[str, str], ssl.SSLContext]:
    base_url = os.environ.get("SPLUNK_URL", "https://127.0.0.1:8089").strip().rstrip("/")
    if not (base_url.startswith("https://") or base_url.startswith("http://")):
        raise ValueError("SPLUNK_URL must start with https:// or http://")
    headers = {"Accept": "application/json"}
    verify = os.environ.get("SPLUNK_VERIFY_SSL", "true").strip().lower() not in ("0", "false", "no")
    ctx = ssl.create_default_context()
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

    oauth_direct = os.environ.get("SPLUNK_OAUTH_TOKEN", "").strip()
    token = os.environ.get("SPLUNK_TOKEN", "").strip()
    user = os.environ.get("SPLUNK_USER", "").strip()
    pw = os.environ.get("SPLUNK_PASSWORD", "")

    if oauth_direct:
        headers["Authorization"] = f"Bearer {oauth_direct}"
    elif token:
        headers["Authorization"] = f"Bearer {token}"
    elif user:
        creds = base64.b64encode(f"{user}:{pw}".encode("utf-8")).decode("ascii")
        headers["Authorization"] = f"Basic {creds}"
    else:
        store = _oauth_token_store()
        cached = store.load()
        if cached and cached.get("access_token"):
            if is_token_expired(cached):
                cid = os.environ.get("SPLUNK_OAUTH_CLIENT_ID", "").strip()
                turl = os.environ.get("SPLUNK_OAUTH_TOKEN_URL", "").strip()
                cached = refresh_access_token(store, turl, cid, ctx=ctx) if (cid and turl) else None
            if cached and cached.get("access_token"):
                headers["Authorization"] = f"Bearer {cached['access_token']}"

    if "Authorization" not in headers:
        raise RuntimeError("Set SPLUNK_TOKEN / SPLUNK_USER + SPLUNK_PASSWORD, or SPLUNK_OAUTH_TOKEN / run splunk_oauth login")
    return base_url, headers, ctx


def _splunk_request(path: str, method: str = "GET", form: dict[str, Any] | None = None) -> dict[str, Any]:
    base_url, headers, ctx = _get_config()
    sep = "&" if "?" in path else "?"
    url = f"{base_url}{path}{sep}output_mode=json"
    data = urllib.parse.urlencode(form).encode("utf-8") if form is not None else None
    req = urllib.request.Request(url, data=data, headers=headers, method=method)  # nosec B310 - validated http/https scheme
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=60) as resp:  # nosec B310
            raw = resp.read().decode("utf-8").strip()
            return json.loads(raw) if raw else {}
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")[:500]
        raise RuntimeError(f"Splunk HTTP {exc.code}: {body}") from exc


def _send_hec_event(params: dict[str, Any]) -> dict[str, Any]:
    hec_url = os.environ.get("SPLUNK_HEC_URL", "").strip().rstrip("/")
    hec_token = os.environ.get("SPLUNK_HEC_TOKEN", "").strip()
    if not hec_url or not hec_token:
        raise RuntimeError("SPLUNK_HEC_URL and SPLUNK_HEC_TOKEN must be set for send_hec_event")
    if not (hec_url.startswith("https://") or hec_url.startswith("http://")):
        raise ValueError("SPLUNK_HEC_URL must start with https:// or http://")
    verify = os.environ.get("SPLUNK_VERIFY_SSL", "true").strip().lower() not in ("0", "false", "no")
    ctx = ssl.create_default_context()
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    payload: dict[str, Any] = {"event": params["event"]}
    for k in ("index", "sourcetype", "source", "host"):
        if k in params:
            payload[k] = params[k]
    req = urllib.request.Request(  # nosec B310 - validated http/https scheme
        f"{hec_url}/services/collector/event",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Authorization": f"Splunk {hec_token}", "Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, context=ctx, timeout=30) as resp:  # nosec B310
        return json.loads(resp.read().decode("utf-8"))


def _dispatch_tool(name: str, args: dict[str, Any]) -> Any:
    if name == "splunk_status":
        data = _splunk_request("/services/server/info")
        entry = (data.get("entry") or [{}])[0].get("content", {})
        return {
            "serverName": entry.get("serverName"),
            "version": entry.get("version"),
            "os_name": entry.get("os_name"),
            "licenseState": entry.get("licenseState"),
        }

    if name == "splunk_search":
        act = args["action"]
        p = args.get("params", {})
        if act == "oneshot":
            query = str(p["spl"])
            if not query.lstrip().startswith(("search ", "|")):
                query = f"search {query}"
            form = {"search": query, "exec_mode": "oneshot", "count": int(p.get("count", 50))}
            if "earliest_time" in p:
                form["earliest_time"] = str(p["earliest_time"])
            if "latest_time" in p:
                form["latest_time"] = str(p["latest_time"])
            data = _splunk_request("/services/search/jobs", method="POST", form=form)
            results = data.get("results", [])
            return {"count": len(results), "results": results}
        if act == "create_job":
            query = str(p["spl"])
            if not query.lstrip().startswith(("search ", "|")):
                query = f"search {query}"
            form = {"search": query}
            if "earliest_time" in p:
                form["earliest_time"] = str(p["earliest_time"])
            if "latest_time" in p:
                form["latest_time"] = str(p["latest_time"])
            data = _splunk_request("/services/search/jobs", method="POST", form=form)
            return {"sid": data.get("sid")}
        if act == "job_status":
            sid = urllib.parse.quote(str(p["sid"]), safe="")
            data = _splunk_request(f"/services/search/jobs/{sid}")
            content = (data.get("entry") or [{}])[0].get("content", {})
            return {
                "sid": p["sid"],
                "dispatchState": content.get("dispatchState"),
                "isDone": content.get("isDone"),
                "resultCount": content.get("resultCount"),
                "scanCount": content.get("scanCount"),
            }
        if act == "job_results":
            sid = urllib.parse.quote(str(p["sid"]), safe="")
            count = int(p.get("count", 50))
            offset = int(p.get("offset", 0))
            data = _splunk_request(f"/services/search/jobs/{sid}/results?count={count}&offset={offset}")
            results = data.get("results", [])
            return {"sid": p["sid"], "count": len(results), "results": results}
        if act == "cancel_job":
            sid = urllib.parse.quote(str(p["sid"]), safe="")
            return _splunk_request(f"/services/search/jobs/{sid}/control", method="POST", form={"action": "cancel"})
        if act == "list_jobs":
            data = _splunk_request(f"/services/search/jobs?count={int(p.get('count', 30))}")
            return {"jobs": [{"sid": e.get("name"), "state": e.get("content", {}).get("dispatchState")} for e in data.get("entry", [])]}
        if act == "list_sourcetypes":
            data = _splunk_request("/services/saved/sourcetypes?count=100")
            return {"sourcetypes": [e.get("name") for e in data.get("entry", [])]}
        raise ValueError(f"Unknown search action: {act}")

    if name == "splunk_admin":
        act = args["action"]
        p = args.get("params", {})
        if act == "list_indexes":
            data = _splunk_request("/services/data/indexes?count=100")
            return {"indexes": [e.get("name") for e in data.get("entry", [])]}
        if act == "list_saved_searches":
            data = _splunk_request("/services/saved/searches?count=100")
            return {"saved_searches": [e.get("name") for e in data.get("entry", [])]}
        if act == "run_saved_search":
            sname = urllib.parse.quote(str(p["name"]), safe="")
            data = _splunk_request(f"/services/saved/searches/{sname}/dispatch", method="POST", form={})
            return {"sid": data.get("sid"), "saved_search": p["name"]}
        if act == "list_apps":
            data = _splunk_request("/services/apps/local?count=100")
            return {"apps": [e.get("name") for e in data.get("entry", [])]}
        if act == "list_fired_alerts":
            data = _splunk_request("/services/alerts/fired_alerts?count=50")
            return {"alerts": [{"name": e.get("name"), "content": e.get("content")} for e in data.get("entry", [])]}
        if act == "list_dashboards":
            data = _splunk_request("/services/data/ui/views?count=100")
            return {"dashboards": [e.get("name") for e in data.get("entry", [])]}
        if act == "list_lookups":
            data = _splunk_request("/services/data/lookup-table-files?count=100")
            return {"lookups": [e.get("name") for e in data.get("entry", [])]}
        if act == "list_users":
            data = _splunk_request("/services/authentication/users?count=100")
            return {"users": [e.get("name") for e in data.get("entry", [])]}
        if act == "send_hec_event":
            return _send_hec_event(p)
        raise ValueError(f"Unknown admin action: {act}")

    if name == "splunk_oauth":
        act = args["action"]
        store = _oauth_token_store()
        if act == "status":
            tok = store.load()
            return {
                "has_cached_token": bool(tok and tok.get("access_token")),
                "expired": is_token_expired(tok) if tok else True,
                "oauth_configured": bool(os.environ.get("SPLUNK_OAUTH_CLIENT_ID") and os.environ.get("SPLUNK_OAUTH_AUTH_URL") and os.environ.get("SPLUNK_OAUTH_TOKEN_URL")),
                "token_file": str(store.path),
            }
        if act == "logout":
            store.clear()
            return {"logged_out": True}
        if act == "login":
            cid = os.environ.get("SPLUNK_OAUTH_CLIENT_ID", "").strip()
            aurl = os.environ.get("SPLUNK_OAUTH_AUTH_URL", "").strip()
            turl = os.environ.get("SPLUNK_OAUTH_TOKEN_URL", "").strip()
            if not (cid and aurl and turl):
                raise RuntimeError("Set SPLUNK_OAUTH_CLIENT_ID, SPLUNK_OAUTH_AUTH_URL, and SPLUNK_OAUTH_TOKEN_URL")
            scope = str(args.get("scope") or os.environ.get("SPLUNK_OAUTH_SCOPE") or "openid profile email")
            tok = login_with_pkce(auth_url=aurl, token_url=turl, client_id=cid, scope=scope, store=store)
            return {"logged_in": True, "has_refresh_token": bool(tok.get("refresh_token")), "expires_in": tok.get("expires_in")}
        raise ValueError(f"Unknown oauth action: {act}")

    if name == "splunk_batch":
        results = []
        for idx, step in enumerate(args.get("steps", [])):
            tname = step.get("tool", "")
            if tname == "splunk_batch":
                raise ValueError("Nested splunk_batch not allowed")
            results.append({"step": idx, "tool": tname, "result": _dispatch_tool(tname, step.get("args", {}))})
        return {"completed": len(results), "results": results}

    raise ValueError(f"Unknown tool: {name}")


def handle_rpc_request(req: dict[str, Any]) -> dict[str, Any] | None:
    req_id = req.get("id")
    method = req.get("method")
    if method == "notifications/initialized":
        return None
    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}
    if method == "initialize":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}, "prompts": {}, "resources": {}}, "serverInfo": {"name": "splunk-mcp", "version": "0.3.0"}}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
    if method == "prompts/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"prompts": [{"name": "triage_errors", "description": "Search recent error events and fired alerts in Splunk", "arguments": []}]}}
    if method == "resources/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"resources": [{"uri": "splunk://capabilities", "name": "Splunk MCP Capabilities", "mimeType": "application/json"}]}}
    if method == "resources/read":
        uri = str((req.get("params") or {}).get("uri") or "")
        if uri == "splunk://capabilities":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"contents": [{"uri": uri, "mimeType": "application/json", "text": json.dumps({"tools": [t["name"] for t in TOOLS]})}]}}
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": f"Unknown resource: {uri}"}}
    if method == "tools/call":
        params = req.get("params", {})
        try:
            res = _dispatch_tool(params.get("name", ""), params.get("arguments", {}))
            return {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": json.dumps(res, indent=2)}]}}
        except Exception as exc:
            logger.exception("Tool failed")
            return {"jsonrpc": "2.0", "id": req_id, "result": {"isError": True, "content": [{"type": "text", "text": f"{type(exc).__name__}: {exc}"}]}}
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}


def main() -> None:
    parser = argparse.ArgumentParser(add_help=True)
    parser.add_argument("--http", action="store_true", help="Run Streamable HTTP transport instead of stdio")
    parser.add_argument("--host", default=os.environ.get("MCP_HTTP_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("MCP_HTTP_PORT", "8000")))
    args, _ = parser.parse_known_args()
    if args.http or os.environ.get("MCP_TRANSPORT", "").strip().lower() == "http":
        serve_http(server_name="splunk-mcp", tools_count=len(TOOLS), rpc_handler=handle_rpc_request, host=args.host, port=args.port)
        return
    logging.basicConfig(stream=sys.stderr, level=getattr(logging, os.environ.get("LOG_LEVEL", "WARNING").upper(), logging.WARNING))
    for line in sys.stdin:
        raw = line.strip()
        if not raw:
            continue
        try:
            req = json.loads(raw)
        except json.JSONDecodeError as exc:
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}}) + "\n")
            sys.stdout.flush()
            continue
        resp = handle_rpc_request(req)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
