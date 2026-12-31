import io
import json
import os
from unittest.mock import MagicMock, patch
from splunk_mcp.server import TOOLS, handle_rpc_request


def test_splunk_mocked_rest():
    assert len(TOOLS) == 5
    os.environ["SPLUNK_URL"] = "https://splunk.example.com:8089"
    os.environ["SPLUNK_TOKEN"] = "test-token"

    mock_resp = MagicMock()
    mock_resp.__enter__.return_value = mock_resp
    mock_resp.read.return_value = json.dumps({"results": [{"host": "web1", "status": "500"}]}).encode("utf-8")

    with patch("splunk_mcp.server.urllib.request.urlopen", return_value=mock_resp):
        res = handle_rpc_request({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "splunk_search", "arguments": {"action": "oneshot", "params": {"spl": "index=main status=500"}}}})
        data = json.loads(res["result"]["content"][0]["text"])
        assert data["count"] == 1
        assert data["results"][0]["host"] == "web1"
