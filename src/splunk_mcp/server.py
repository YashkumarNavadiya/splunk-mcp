from __future__ import annotations

import base64
import json
import logging
import os
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

logger = logging.getLogger("splunk_mcp")


def _tool(name: str, description: str, properties: dict[str, Any], required: list[str] | None = None) -> dict[str, Any]:
    schema: dict[str, Any] = {"type": "object", "properties": properties}
    if required:
        schema["required"] = required
    return {"name": name, "description": description, "inputSchema": schema}


TOOLS: list[dict[str, Any]] = [
    _tool("splunk_status", "Check Splunk REST API connectivity and server info", {}),
    _tool(
        "splunk_search",
        "Run SPL queries: oneshot, create_job, job_status, job_results",
        {
            "action": {"type": "string", "enum": ["oneshot", "create_job", "job_status", "job_results"]},
            "params": {"type": "object", "default": {}},
        },
        ["action"],
    ),
    _tool(
        "splunk_admin",
        "Splunk admin & alerts: list_indexes, list_saved_searches, run_saved_search, list_apps, list_fired_alerts",
        {
            "action": {
                "type": "string",
                "enum": ["list_indexes", "list_saved_searches", "run_saved_search", "list_apps", "list_fired_alerts"],
            },
            "params": {"type": "object", "default": {}},
        },
        ["action"],
    ),
    _tool(
        "splunk_batch",
        "Execute multiple splunk_search or splunk_admin steps in one MCP call",
        {"steps": {"type": "array", "items": {"type": "object"}}},
        ["steps"],
    ),
]


def _get_config() -> tuple[str, dict[str, str], ssl.SSLContext]:
    base_url = os.environ.get("SPLUNK_URL", "https://127.0.0.1:8089").strip().rstrip("/")
    if not (base_url.startswith("https://") or base_url.startswith("http://")):
        raise ValueError("SPLUNK_URL must start with https:// or http://")
    headers = {"Accept": "application/json"}
    token = os.environ.get("SPLUNK_TOKEN", "").strip()
    user = os.environ.get("SPLUNK_USER", "").strip()
    pw = os.environ.get("SPLUNK_PASSWORD", "")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    elif user:
        creds = base64.b64encode(f"{user}:{pw}".encode("utf-8")).decode("ascii")
        headers["Authorization"] = f"Basic {creds}"
    else:
        raise RuntimeError("Set SPLUNK_TOKEN or SPLUNK_USER + SPLUNK_PASSWORD")

    verify = os.environ.get("SPLUNK_VERIFY_SSL", "true").strip().lower() not in ("0", "false", "no")
    ctx = ssl.create_default_context()
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return base_url, headers, ctx


def _splunk_request(path: str, method: str = "GET", form: dict[str, Any] | None = None) -> dict[str, Any]:
    base_url, headers, ctx = _get_config()
    sep = "&" if "?" in path else "?"
    url = f"{base_url}{path}{sep}output_mode=json"
    data = urllib.parse.urlencode(form).encode("utf-8") if form is not None else None
    req = urllib.request.Request(url, data=data, headers=headers, method=method)  # nosec B310 - validated http/https scheme
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=60) as resp:  # nosec B310
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")[:500]
        raise RuntimeError(f"Splunk HTTP {exc.code}: {body}") from exc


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
        raise ValueError(f"Unknown admin action: {act}")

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
    if method == "initialize":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}, "prompts": {}, "resources": {}}, "serverInfo": {"name": "splunk-mcp", "version": "0.1.0"}}}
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
