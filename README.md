# splunk-mcp

[![Splunk MCP server](https://mcprush.com/badge/splunk-mcp/card.svg)](https://mcprush.com/to/splunk-mcp?ref=badge)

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
