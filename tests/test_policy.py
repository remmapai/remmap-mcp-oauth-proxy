"""Unit tests for MCP Streamable HTTP JSON-RPC 2.0 policy engine and list-response filtering."""

from __future__ import annotations

import json
import unittest

from remmap_mcp_oauth_proxy.config import PolicyConfig
from remmap_mcp_oauth_proxy.policy import MCPPolicyEngine


class TestMCPPolicyEngine(unittest.TestCase):
    def setUp(self) -> None:
        self.cfg = PolicyConfig(
            strict_mode=True,
            filter_list_responses=True,
            tool_scopes={
                "db_query": ["mcp:db:read"],
                "deploy_prod": ["mcp:deploy:write"],
            },
            default_tool_scopes=["mcp:tools:call"],
            tool_deny_list=["shell_exec"],
            resource_prefix_scopes={
                "file:///public/": ["mcp:resources:read"],
                "file:///secrets/": ["mcp:secrets:read"],
            },
            prompt_scopes={
                "admin_audit": ["mcp:admin"],
            },
        )
        self.engine = MCPPolicyEngine(self.cfg)

    def test_single_tool_call_allowed_and_denied(self) -> None:
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "db_query"}}).encode()
        dec_ok = self.engine.authorize_jsonrpc_body(body, ["mcp:tools:call", "mcp:db:read"])
        self.assertTrue(dec_ok.allowed)

        dec_no = self.engine.authorize_jsonrpc_body(body, ["mcp:tools:call"])
        self.assertFalse(dec_no.allowed)
        self.assertEqual(dec_no.status_code, 403)
        self.assertEqual(dec_no.error, "insufficient_scope")
        self.assertIn("mcp:db:read", dec_no.required_scopes)

    def test_tool_deny_list_always_blocked(self) -> None:
        body = json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "shell_exec"}}).encode()
        dec = self.engine.authorize_jsonrpc_body(body, ["mcp:tools:call", "mcp:admin"])
        self.assertFalse(dec.allowed)
        self.assertEqual(dec.status_code, 403)
        self.assertEqual(dec.error, "tool_denied")

    def test_jsonrpc_batch_bypass_blocked(self) -> None:
        batch = [
            {"jsonrpc": "2.0", "id": 1, "method": "ping"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "deploy_prod"}},
        ]
        dec = self.engine.authorize_jsonrpc_body(json.dumps(batch).encode(), ["mcp:read", "mcp:tools:call"])
        self.assertFalse(dec.allowed)
        self.assertEqual(dec.status_code, 403)
        self.assertEqual(dec.error, "insufficient_scope")
        self.assertIn("mcp:deploy:write", dec.required_scopes)

    def test_strict_mode_rejects_malformed_and_unknown_methods(self) -> None:
        self.assertEqual(self.engine.authorize_jsonrpc_body(b"not-json", ["mcp:read"]).status_code, 400)
        self.assertEqual(self.engine.authorize_jsonrpc_body(b"[]", ["mcp:read"]).status_code, 400)
        unknown = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "evil/exec"}).encode()
        dec = self.engine.authorize_jsonrpc_body(unknown, ["mcp:read"])
        self.assertFalse(dec.allowed)
        self.assertEqual(dec.status_code, 403)

    def test_list_response_filtering_json_and_sse(self) -> None:
        req = json.dumps({"jsonrpc": "2.0", "id": 10, "method": "tools/list"}).encode()
        dec = self.engine.authorize_jsonrpc_body(req, ["mcp:tools:list", "mcp:db:read"])
        self.assertTrue(dec.allowed)

        upstream_resp = {
            "jsonrpc": "2.0",
            "id": 10,
            "result": {
                "tools": [
                    {"name": "db_query", "description": "Read DB"},
                    {"name": "deploy_prod", "description": "Deploy"},
                    {"name": "shell_exec", "description": "Denied"},
                ]
            },
        }
        filtered = self.engine.filter_response_body(
            "application/json",
            json.dumps(upstream_resp).encode(),
            ["mcp:tools:list", "mcp:db:read"],
            dec.list_request_map,
        )
        names = [t["name"] for t in json.loads(filtered)["result"]["tools"]]
        self.assertEqual(names, ["db_query"])

        # Also test SSE event stream filtering
        sse = ("event: message\ndata: " + json.dumps(upstream_resp) + "\n\n").encode()
        filtered_sse = self.engine.filter_response_body(
            "text/event-stream",
            sse,
            ["mcp:tools:list", "mcp:db:read"],
            dec.list_request_map,
        ).decode()
        self.assertIn("db_query", filtered_sse)
        self.assertNotIn("deploy_prod", filtered_sse)
        self.assertNotIn("shell_exec", filtered_sse)

    def test_resources_and_prompts_filtering(self) -> None:
        batch = [
            {"jsonrpc": "2.0", "id": "r1", "method": "resources/list"},
            {"jsonrpc": "2.0", "id": "p1", "method": "prompts/list"},
        ]
        scopes = ["mcp:resources:list", "mcp:resources:read", "mcp:prompts:list"]
        dec = self.engine.authorize_jsonrpc_body(json.dumps(batch).encode(), scopes)
        self.assertTrue(dec.allowed)

        resp_batch = [
            {
                "jsonrpc": "2.0",
                "id": "r1",
                "result": {
                    "resources": [
                        {"uri": "file:///public/readme.md"},
                        {"uri": "file:///secrets/keys.pem"},
                    ]
                },
            },
            {
                "jsonrpc": "2.0",
                "id": "p1",
                "result": {
                    "prompts": [
                        {"name": "general_help"},
                        {"name": "admin_audit"},
                    ]
                },
            },
        ]
        out = json.loads(
            self.engine.filter_response_body(
                "application/json",
                json.dumps(resp_batch).encode(),
                scopes,
                dec.list_request_map,
            )
        )
        self.assertEqual([r["uri"] for r in out[0]["result"]["resources"]], ["file:///public/readme.md"])
        self.assertEqual([p["name"] for p in out[1]["result"]["prompts"]], ["general_help"])


if __name__ == "__main__":
    unittest.main()
