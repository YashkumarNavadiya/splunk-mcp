# splunk-mcp

[![Splunk MCP server](https://mcprush.com/badge/yashkumarnavadiya-splunk-mcp/card.svg)](https://mcprush.com/to/yashkumarnavadiya-splunk-mcp?ref=badge)

[![PyPI](https://img.shields.io/pypi/v/splunk-mcp.svg)](https://pypi.org/project/splunk-mcp/) [![CI](https://github.com/YashkumarNavadiya/splunk-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/YashkumarNavadiya/splunk-mcp/actions/workflows/ci.yml) [![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE) [![MCP Registry](https://img.shields.io/badge/MCP_Registry-Published-38bdf8.svg)](https://registry.modelcontextprotocol.io/)

Token-efficient, zero-dependency Model Context Protocol (MCP) server for Splunk Enterprise & Splunk Cloud REST API

## Highlights

- **Zero runtime dependencies** — pure Python standard library (`urllib`, `json`, `subprocess`, `ssl`), minimal supply-chain footprint.
- **Token-efficient output** — compact structured JSON responses designed to conserve LLM context.
- **Dual transport** — `stdio` (default for desktop clients) and `--http` (Streamable HTTP on `127.0.0.1:8000/mcp`).
- **Token-first + optional Enterprise SSO** — works immediately with static API tokens, with optional OAuth 2.1 + PKCE (`0600` local token cache).

## Quickstart & Client Configuration

### Claude Desktop / Cursor / VS Code (`uvx`)

```json
{
  "mcpServers": {
    "splunk": {
      "command": "uvx",
      "args": [
        "splunk-mcp"
      ],
      "env": {
        "SPLUNK_TOKEN": "your-splunk-token",
        "SPLUNK_URL": "your-splunk-url"
      }
    }
  }
}
```

### CLI Usage (`pip` / `pipx`)

```bash
pip install splunk-mcp
splunk-mcp           # stdio (default)
splunk-mcp --http    # Streamable HTTP on 127.0.0.1:8000/mcp
```

## Tools (5)

| Tool | Description | Parameters |
|---|---|---|
| `splunk_status` | Check Splunk REST API connectivity and server info | — |
| `splunk_search` | Run SPL queries & manage jobs: oneshot, create_job, job_status, job_results, cancel_job, list_jobs, list_sourcetypes | `action`*, `params` |
| `splunk_admin` | Admin, alerts, dashboards & HEC: list_indexes, list_saved_searches, run_saved_search, list_apps, list_fired_alerts, list_dashboards, list_lookups, list_users, send_hec_event | `action`*, `params` |
| `splunk_batch` | Execute multiple splunk_search or splunk_admin steps in one MCP call | `steps`* |
| `splunk_oauth` | Manage OAuth 2.1 + PKCE SSO authentication for Splunk (status, login, logout) | `action`*, `scope` |

*Parameters marked with `*` are required.*

## Environment Variables

| Variable | Required | Secret | Description |
|---|---|---|---|
| `SPLUNK_HEC_TOKEN` | No | Yes | Configuration value for SPLUNK_HEC_TOKEN |
| `SPLUNK_HEC_URL` | No | No | Configuration value for SPLUNK_HEC_URL |
| `SPLUNK_PASSWORD` | No | Yes | Configuration value for SPLUNK_PASSWORD |
| `SPLUNK_TOKEN` | No | Yes | Configuration value for SPLUNK_TOKEN |
| `SPLUNK_URL` | No | No | Configuration value for SPLUNK_URL |
| `SPLUNK_USER` | No | No | Configuration value for SPLUNK_USER |
| `SPLUNK_VERIFY_SSL` | No | No | Configuration value for SPLUNK_VERIFY_SSL |
| `SPLUNK_OAUTH_CLIENT_ID` | No | No | OAuth 2.1 + PKCE client ID for SSO login |
| `SPLUNK_OAUTH_AUTH_URL` | No | No | OAuth 2.1 authorization endpoint URL |
| `SPLUNK_OAUTH_TOKEN_URL` | No | No | OAuth 2.1 token endpoint URL |
| `SPLUNK_OAUTH_TOKEN` | No | Yes | Direct OAuth Bearer token (optional) |

## Enterprise SSO (OAuth 2.1 + PKCE) — Optional

Static API key / token auth remains the **default** — if you configure your standard API token env var, no OAuth setup is required.

For enterprise SSO (Okta, Microsoft Entra ID, Google Workspace, Ping, or native OIDC), configure:

```bash
export SPLUNK_OAUTH_CLIENT_ID="your-public-client-id"
export SPLUNK_OAUTH_AUTH_URL="https://sso.example.com/oauth2/authorize"
export SPLUNK_OAUTH_TOKEN_URL="https://sso.example.com/oauth2/token"
export SPLUNK_OAUTH_SCOPE="openid profile email"  # optional
```

Then invoke the `splunk_oauth` tool with `{"action": "login"}` to complete browser PKCE login (tokens are cached locally with `0600` permissions and auto-refreshed), or pass a gateway-issued token via `SPLUNK_OAUTH_TOKEN`.

## Security & License

- Scanned with `bandit` and tested with `pytest` on every commit via GitHub Actions CI.
- Dependabot vulnerability alerts and automated security updates enabled.
- **License:** MIT — see [LICENSE](LICENSE).

<!-- mcp-name: io.github.YashkumarNavadiya/splunk-mcp -->
