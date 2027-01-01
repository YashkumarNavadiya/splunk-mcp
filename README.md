# splunk-mcp

[![Splunk MCP server](https://mcprush.com/badge/yashkumarnavadiya-splunk-mcp/card.svg)](https://mcprush.com/to/yashkumarnavadiya-splunk-mcp?ref=badge)

[![CI](https://github.com/YashkumarNavadiya/splunk-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/YashkumarNavadiya/splunk-mcp/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Token-efficient, zero-dependency **MCP server for Splunk Enterprise & Splunk Cloud** — run SPL oneshot/async searches, inspect indexes, trigger saved searches, and triage fired alerts over the Splunk REST API (`:8089`).

## Installation
```json
{
  "mcpServers": {
    "splunk": {
      "command": "uvx",
      "args": ["splunk-mcp"],
      "env": {
        "SPLUNK_URL": "https://your-splunk:8089",
        "SPLUNK_TOKEN": "your-splunk-token"
      }
    }
  }
}
```

## License
MIT — see [LICENSE](LICENSE).

---

*Independent community MCP server; not affiliated with Splunk Inc.*

<!-- mcp-name: io.github.YashkumarNavadiya/splunk-mcp -->

## Enterprise SSO (OAuth 2.1 + PKCE) — Optional

Static API key / token auth remains the **default** — if you already set your standard API token env var, no OAuth setup is required.

For enterprise SSO (Okta, Microsoft Entra ID, Google Workspace, Ping, or native OIDC), configure:

```bash
export SPLUNK_OAUTH_CLIENT_ID="your-public-client-id"
export SPLUNK_OAUTH_AUTH_URL="https://sso.example.com/oauth2/authorize"
export SPLUNK_OAUTH_TOKEN_URL="https://sso.example.com/oauth2/token"
export SPLUNK_OAUTH_SCOPE="openid profile email"  # optional
```

Then run the `splunk_oauth` tool with `{"action": "login"}` to complete browser PKCE login (tokens are stored locally with `0600` permissions and auto-refreshed), or pass a gateway-issued token directly via `SPLUNK_OAUTH_TOKEN`.
