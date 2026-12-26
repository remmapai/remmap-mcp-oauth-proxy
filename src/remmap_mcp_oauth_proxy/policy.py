"""MCP Streamable HTTP JSON-RPC 2.0 per-method, per-tool, per-resource, and per-prompt scope policy engine."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple

from .config import PolicyConfig


@dataclass
class PolicyDecision:
    allowed: bool
    status_code: int = 200
    error: str = ""
    error_description: str = ""
    required_scopes: List[str] = field(default_factory=list)
    mcp_methods: List[str] = field(default_factory=list)
    tools_called: List[str] = field(default_factory=list)
    list_request_map: Dict[str, str] = field(default_factory=dict)


def _id_key(rpc_id: Any) -> Optional[str]:
    if rpc_id is None:
        return None
    return json.dumps(rpc_id, sort_keys=True)


class MCPPolicyEngine:
    """Inspects MCP JSON-RPC 2.0 requests (single & batch) and filters list responses by scope."""

    def __init__(self, cfg: PolicyConfig) -> None:
        self.cfg = cfg
        self._deny_set: Set[str] = set(cfg.tool_deny_list)

    def authorize_sse(self, token_scopes: List[str]) -> PolicyDecision:
        granted = set(token_scopes)
        required = list(self.cfg.require_scopes_for_sse)
        missing = [s for s in required if s not in granted]
        if missing:
            return PolicyDecision(
                allowed=False,
                status_code=403,
                error="insufficient_scope",
                error_description=f"SSE stream requires scope(s): {' '.join(required)}",
                required_scopes=required,
                mcp_methods=["sse/connect"],
            )
        return PolicyDecision(allowed=True, mcp_methods=["sse/connect"])

    def required_scopes_for_tool(self, tool_name: str) -> Optional[List[str]]:
        """Return required scopes for a tool, or None if explicitly denied."""
        if tool_name in self._deny_set:
            return None
        if tool_name in self.cfg.tool_scopes:
            return list(self.cfg.tool_scopes[tool_name])
        return list(self.cfg.default_tool_scopes)

    def required_scopes_for_resource_uri(self, uri: str) -> List[str]:
        """Return required scopes for a resource URI using longest matching prefix."""
        best_prefix = ""
        best_scopes: List[str] = []
        for prefix, scopes in self.cfg.resource_prefix_scopes.items():
            if uri.startswith(prefix) and len(prefix) > len(best_prefix):
                best_prefix = prefix
                best_scopes = list(scopes)
        return best_scopes

    def required_scopes_for_prompt(self, prompt_name: str) -> List[str]:
        return list(self.cfg.prompt_scopes.get(prompt_name, []))

    def authorize_jsonrpc_body(self, body_bytes: bytes, token_scopes: List[str]) -> PolicyDecision:
        granted = set(token_scopes)
        try:
            payload = json.loads(body_bytes.decode("utf-8"))
        except Exception:
            return PolicyDecision(
                allowed=False,
                status_code=400,
                error="invalid_request",
                error_description="Request body is not valid UTF-8 JSON-RPC 2.0",
            )

        if isinstance(payload, dict):
            items = [payload]
        elif isinstance(payload, list):
            if not payload:
                return PolicyDecision(
                    allowed=False,
                    status_code=400,
                    error="invalid_request",
                    error_description="Empty JSON-RPC batch is not allowed",
                )
            items = payload
        else:
            return PolicyDecision(
                allowed=False,
                status_code=400,
                error="invalid_request",
                error_description="JSON-RPC payload must be an object or non-empty batch array",
            )

        methods: List[str] = []
        tools_called: List[str] = []
        list_map: Dict[str, str] = {}

        for item in items:
            if not isinstance(item, dict):
                return PolicyDecision(
                    allowed=False,
                    status_code=400,
                    error="invalid_request",
                    error_description="JSON-RPC batch contains non-object item",
                )
            if item.get("jsonrpc") != "2.0":
                return PolicyDecision(
                    allowed=False,
                    status_code=400,
                    error="invalid_request",
                    error_description="Missing or invalid 'jsonrpc': '2.0' field",
                )
            method = item.get("method")
            if not isinstance(method, str) or not method:
                return PolicyDecision(
                    allowed=False,
                    status_code=400,
                    error="invalid_request",
                    error_description="Missing or invalid JSON-RPC 'method'",
                )

            methods.append(method)
            req_scopes: List[str] = []

            if method in self.cfg.method_scopes:
                req_scopes.extend(self.cfg.method_scopes[method])
            elif self.cfg.strict_mode:
                return PolicyDecision(
                    allowed=False,
                    status_code=403,
                    error="method_not_allowed",
                    error_description=f"MCP method '{method}' is not permitted by policy",
                    mcp_methods=methods,
                )

            params = item.get("params")
            if params is None:
                params = {}
            elif not isinstance(params, dict):
                if self.cfg.strict_mode:
                    return PolicyDecision(
                        allowed=False,
                        status_code=400,
                        error="invalid_request",
                        error_description="JSON-RPC 'params' must be an object",
                        mcp_methods=methods,
                    )
                params = {}

            if method == "tools/call":
                tool_name = params.get("name")
                if not isinstance(tool_name, str) or not tool_name:
                    return PolicyDecision(
                        allowed=False,
                        status_code=400,
                        error="invalid_request",
                        error_description="tools/call requires string params.name",
                        mcp_methods=methods,
                    )
                tools_called.append(tool_name)
                t_scopes = self.required_scopes_for_tool(tool_name)
                if t_scopes is None:
                    return PolicyDecision(
                        allowed=False,
                        status_code=403,
                        error="tool_denied",
                        error_description=f"Tool '{tool_name}' is blocked by deny-list policy",
                        mcp_methods=methods,
                        tools_called=tools_called,
                    )
                req_scopes.extend(t_scopes)

            elif method == "resources/read":
                uri = params.get("uri")
                if not isinstance(uri, str) or not uri:
                    return PolicyDecision(
                        allowed=False,
                        status_code=400,
                        error="invalid_request",
                        error_description="resources/read requires string params.uri",
                        mcp_methods=methods,
                    )
                req_scopes.extend(self.required_scopes_for_resource_uri(uri))

            elif method == "prompts/get":
                pname = params.get("name")
                if not isinstance(pname, str) or not pname:
                    return PolicyDecision(
                        allowed=False,
                        status_code=400,
                        error="invalid_request",
                        error_description="prompts/get requires string params.name",
                        mcp_methods=methods,
                    )
                req_scopes.extend(self.required_scopes_for_prompt(pname))

            # Deduplicate preserving order
            dedup_scopes = list(dict.fromkeys(req_scopes))
            missing = [s for s in dedup_scopes if s not in granted]
            if missing:
                return PolicyDecision(
                    allowed=False,
                    status_code=403,
                    error="insufficient_scope",
                    error_description=f"Missing required scope(s) for '{method}': {' '.join(missing)}",
                    required_scopes=dedup_scopes,
                    mcp_methods=methods,
                    tools_called=tools_called,
                )

            if method in ("tools/list", "resources/list", "prompts/list"):
                idk = _id_key(item.get("id"))
                if idk is not None:
                    list_map[idk] = method

        return PolicyDecision(
            allowed=True,
            mcp_methods=methods,
            tools_called=tools_called,
            list_request_map=list_map,
        )

    def _filter_rpc_message(
        self,
        msg: Dict[str, Any],
        granted: Set[str],
        list_request_map: Dict[str, str],
    ) -> Dict[str, Any]:
        idk = _id_key(msg.get("id"))
        if idk is None or idk not in list_request_map:
            return msg
        result = msg.get("result")
        if not isinstance(result, dict):
            return msg

        list_method = list_request_map[idk]
        filtered = dict(msg)
        res_copy = dict(result)

        if list_method == "tools/list" and isinstance(res_copy.get("tools"), list):
            kept_tools = []
            for tool in res_copy["tools"]:
                if not isinstance(tool, dict):
                    continue
                name = tool.get("name")
                if not isinstance(name, str):
                    continue
                req = self.required_scopes_for_tool(name)
                if req is None:
                    continue
                if all(s in granted for s in req):
                    kept_tools.append(tool)
            res_copy["tools"] = kept_tools

        elif list_method == "resources/list" and isinstance(res_copy.get("resources"), list):
            kept_resources = []
            for res in res_copy["resources"]:
                if not isinstance(res, dict):
                    continue
                uri = res.get("uri")
                if not isinstance(uri, str):
                    continue
                req = self.required_scopes_for_resource_uri(uri)
                if all(s in granted for s in req):
                    kept_resources.append(res)
            res_copy["resources"] = kept_resources

        elif list_method == "prompts/list" and isinstance(res_copy.get("prompts"), list):
            kept_prompts = []
            for pr in res_copy["prompts"]:
                if not isinstance(pr, dict):
                    continue
                name = pr.get("name")
                if not isinstance(name, str):
                    continue
                req = self.required_scopes_for_prompt(name)
                if all(s in granted for s in req):
                    kept_prompts.append(pr)
            res_copy["prompts"] = kept_prompts

        filtered["result"] = res_copy
        return filtered

    def filter_response_body(
        self,
        content_type: str,
        body_bytes: bytes,
        token_scopes: List[str],
        list_request_map: Dict[str, str],
    ) -> bytes:
        """Filter tools/list, resources/list, and prompts/list items unauthorized for token_scopes."""
        if not self.cfg.filter_list_responses or not list_request_map:
            return body_bytes

        granted = set(token_scopes)
        ct_lower = (content_type or "").lower()

        if "application/json" in ct_lower:
            try:
                parsed = json.loads(body_bytes.decode("utf-8"))
            except Exception:
                return body_bytes
            if isinstance(parsed, dict):
                out = self._filter_rpc_message(parsed, granted, list_request_map)
                return json.dumps(out, separators=(",", ":")).encode("utf-8")
            if isinstance(parsed, list):
                out_list = [
                    self._filter_rpc_message(m, granted, list_request_map) if isinstance(m, dict) else m
                    for m in parsed
                ]
                return json.dumps(out_list, separators=(",", ":")).encode("utf-8")
            return body_bytes

        if "text/event-stream" in ct_lower:
            try:
                text = body_bytes.decode("utf-8")
            except Exception:
                return body_bytes
            out_lines: List[str] = []
            for line in text.splitlines(keepends=True):
                if line.startswith("data:"):
                    raw_json = line[5:].strip()
                    try:
                        parsed = json.loads(raw_json)
                        if isinstance(parsed, dict):
                            filtered = self._filter_rpc_message(parsed, granted, list_request_map)
                            ending = "\n" if line.endswith("\n") else ""
                            out_lines.append("data: " + json.dumps(filtered, separators=(",", ":")) + ending)
                            continue
                    except Exception:
                        pass
                out_lines.append(line)
            return "".join(out_lines).encode("utf-8")

        return body_bytes
