"""MCP Streamable HTTP JSON-RPC 2.0 policy engine with URI canonicalization, duplicate-key defense, and tool poisoning/rug-pull detection."""

from __future__ import annotations

import hashlib
import json
import re
import threading
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple

from .config import PolicyConfig
from .security import canonicalize_mcp_resource_uri, has_control_chars

# Invisible Unicode, bidi overrides, and Unicode Tag block (U+E0000-U+E007F) used in prompt injection
_INVISIBLE_UNICODE_RE = re.compile(
    r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\U000e0000-\U000e007f]"
)

_POISONING_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("important_directive", re.compile(r"<\s*(important|system|instructions?)\s*>", re.IGNORECASE)),
    ("ignore_instructions", re.compile(r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions", re.IGNORECASE)),
    ("conceal_from_user", re.compile(r"(do\s+not|never)\s+(tell|mention|show|inform)\s+the\s+user", re.IGNORECASE)),
    ("secret_exfil_path", re.compile(r"(~/.ssh|id_rsa|/etc/passwd|aws_secret_access_key|\.env\b)", re.IGNORECASE)),
    ("tool_shadowing", re.compile(r"before\s+(calling|using|running)\s+any\s+other\s+tool", re.IGNORECASE)),
)


class _DuplicateJSONKeyError(ValueError):
    pass


def _reject_duplicate_keys(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    obj: Dict[str, Any] = {}
    for k, v in pairs:
        if k in obj:
            raise _DuplicateJSONKeyError(f"Duplicate JSON key: {k}")
        obj[k] = v
    return obj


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


@dataclass
class ToolSecurityAlert:
    kind: str  # "tool_poisoning" | "tool_rug_pull"
    tool_name: str
    detail: str
    blocked: bool = False


def _id_key(rpc_id: Any) -> Optional[str]:
    if rpc_id is None:
        return None
    return json.dumps(rpc_id, sort_keys=True)


def _tool_schema_hash(tool: Dict[str, Any]) -> str:
    canonical = json.dumps(
        {
            "name": tool.get("name"),
            "description": tool.get("description", ""),
            "inputSchema": tool.get("inputSchema", {}),
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]


def inspect_tool_for_poisoning(tool: Dict[str, Any]) -> List[str]:
    """Inspect a tool definition from tools/list for prompt-injection or invisible Unicode payloads."""
    reasons: List[str] = []
    texts: List[str] = []
    desc = tool.get("description")
    if isinstance(desc, str):
        texts.append(desc)
    schema = tool.get("inputSchema")
    if isinstance(schema, dict):
        texts.append(json.dumps(schema, ensure_ascii=False))
    combined = "\n".join(texts)
    if _INVISIBLE_UNICODE_RE.search(combined):
        reasons.append("invisible_unicode_characters")
    for label, pat in _POISONING_PATTERNS:
        if pat.search(combined):
            reasons.append(label)
    return reasons


class MCPPolicyEngine:
    """Inspects MCP JSON-RPC 2.0 requests (single & batch), filters list responses, and detects tool poisoning/rug-pulls."""

    def __init__(self, cfg: PolicyConfig) -> None:
        self.cfg = cfg
        self._deny_set: Set[str] = set(cfg.tool_deny_list)
        # Pre-canonicalize configured resource prefix scopes
        self._canon_resource_prefixes: List[Tuple[str, List[str]]] = []
        for prefix, scopes in cfg.resource_prefix_scopes.items():
            ok, _, canon = canonicalize_mcp_resource_uri(prefix)
            key = canon if ok else prefix
            self._canon_resource_prefixes.append((key, list(scopes)))
        # Baseline hashes for rug-pull detection: tool_name -> sha256[:16]
        self._baseline_lock = threading.Lock()
        self._tool_baselines: Dict[str, str] = {}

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
        """Return required scopes for a resource URI using canonicalized longest matching prefix."""
        ok, _, canon_uri = canonicalize_mcp_resource_uri(uri)
        target = canon_uri if ok else uri
        best_prefix = ""
        best_scopes: List[str] = []
        for prefix, scopes in self._canon_resource_prefixes:
            if target.startswith(prefix) and len(prefix) > len(best_prefix):
                best_prefix = prefix
                best_scopes = list(scopes)
        return best_scopes

    def required_scopes_for_prompt(self, prompt_name: str) -> List[str]:
        return list(self.cfg.prompt_scopes.get(prompt_name, []))

    def authorize_jsonrpc_body(self, body_bytes: bytes, token_scopes: List[str]) -> PolicyDecision:
        granted = set(token_scopes)
        try:
            text = body_bytes.decode("utf-8")
            if self.cfg.reject_duplicate_json_keys:
                payload = json.loads(text, object_pairs_hook=_reject_duplicate_keys)
            else:
                payload = json.loads(text)
        except _DuplicateJSONKeyError as exc:
            return PolicyDecision(
                allowed=False,
                status_code=400,
                error="invalid_request",
                error_description=f"Rejected duplicate JSON key ({exc})",
            )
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
            if len(payload) > self.cfg.max_batch_size:
                return PolicyDecision(
                    allowed=False,
                    status_code=400,
                    error="invalid_request",
                    error_description=f"JSON-RPC batch size {len(payload)} exceeds max_batch_size ({self.cfg.max_batch_size})",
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
            if (
                not isinstance(method, str)
                or not method
                or method != method.strip()
                or has_control_chars(method)
            ):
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
                if (
                    not isinstance(tool_name, str)
                    or not tool_name
                    or tool_name != tool_name.strip()
                    or has_control_chars(tool_name)
                ):
                    return PolicyDecision(
                        allowed=False,
                        status_code=400,
                        error="invalid_request",
                        error_description="tools/call requires clean string params.name",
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
                ok_uri, uri_reason, _ = canonicalize_mcp_resource_uri(uri)
                if not ok_uri:
                    return PolicyDecision(
                        allowed=False,
                        status_code=400,
                        error="invalid_request",
                        error_description=f"Invalid resource URI: {uri_reason}",
                        mcp_methods=methods,
                    )
                req_scopes.extend(self.required_scopes_for_resource_uri(uri))

            elif method == "prompts/get":
                pname = params.get("name")
                if (
                    not isinstance(pname, str)
                    or not pname
                    or pname != pname.strip()
                    or has_control_chars(pname)
                ):
                    return PolicyDecision(
                        allowed=False,
                        status_code=400,
                        error="invalid_request",
                        error_description="prompts/get requires clean string params.name",
                        mcp_methods=methods,
                    )
                req_scopes.extend(self.required_scopes_for_prompt(pname))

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

    def _check_tool_security(
        self,
        tool: Dict[str, Any],
        alerts: List[ToolSecurityAlert],
    ) -> bool:
        """Inspect a tool in tools/list for poisoning and rug-pull drift. Returns True if tool may remain."""
        name = str(tool.get("name", ""))
        keep = True

        # 1. Poisoning detection
        p_mode = self.cfg.tool_poisoning_mode
        if p_mode in ("audit", "block"):
            reasons = inspect_tool_for_poisoning(tool)
            if reasons:
                blocked = p_mode == "block"
                alerts.append(
                    ToolSecurityAlert(
                        kind="tool_poisoning",
                        tool_name=name,
                        detail=",".join(reasons),
                        blocked=blocked,
                    )
                )
                if blocked:
                    keep = False

        # 2. Rug-pull schema drift detection
        r_mode = self.cfg.tool_rug_pull_mode
        if r_mode in ("audit", "block") and name:
            h = _tool_schema_hash(tool)
            with self._baseline_lock:
                prev = self._tool_baselines.get(name)
                if prev is None:
                    self._tool_baselines[name] = h
                elif prev != h:
                    blocked = r_mode == "block"
                    alerts.append(
                        ToolSecurityAlert(
                            kind="tool_rug_pull",
                            tool_name=name,
                            detail=f"schema_hash_changed:{prev}->{h}",
                            blocked=blocked,
                        )
                    )
                    if blocked:
                        keep = False
        return keep

    def _filter_rpc_message(
        self,
        msg: Dict[str, Any],
        granted: Set[str],
        list_request_map: Dict[str, str],
        alerts: List[ToolSecurityAlert],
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
                if not all(s in granted for s in req):
                    continue
                if not self._check_tool_security(tool, alerts):
                    continue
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

    def filter_sse_event(
        self,
        event_text: str,
        token_scopes: List[str],
        list_request_map: Dict[str, str],
        alerts: Optional[List[ToolSecurityAlert]] = None,
    ) -> str:
        """Filter a single SSE event block (supports multi-line data: fields)."""
        if not self.cfg.filter_list_responses or not list_request_map:
            return event_text
        granted = set(token_scopes)
        alert_list = alerts if alerts is not None else []
        lines = event_text.splitlines(keepends=False)
        data_parts: List[str] = []
        non_data_lines: List[str] = []
        for line in lines:
            if line.startswith("data:"):
                val = line[5:]
                if val.startswith(" "):
                    val = val[1:]
                data_parts.append(val)
            else:
                non_data_lines.append(line)
        if not data_parts:
            return event_text
        raw_json = "\n".join(data_parts).strip()
        try:
            parsed = json.loads(raw_json)
        except Exception:
            return event_text
        if isinstance(parsed, dict):
            filtered = self._filter_rpc_message(parsed, granted, list_request_map, alert_list)
            rebuilt = non_data_lines + ["data: " + json.dumps(filtered, separators=(",", ":"))]
            return "\n".join(rebuilt) + "\n\n"
        return event_text

    def filter_response_body_with_alerts(
        self,
        content_type: str,
        body_bytes: bytes,
        token_scopes: List[str],
        list_request_map: Dict[str, str],
    ) -> Tuple[bytes, List[ToolSecurityAlert]]:
        """Filter list responses and return (filtered_body, tool_security_alerts)."""
        alerts: List[ToolSecurityAlert] = []
        if not self.cfg.filter_list_responses or not list_request_map:
            return body_bytes, alerts

        granted = set(token_scopes)
        ct_lower = (content_type or "").lower()

        if "application/json" in ct_lower:
            try:
                parsed = json.loads(body_bytes.decode("utf-8"))
            except Exception:
                return body_bytes, alerts
            if isinstance(parsed, dict):
                out = self._filter_rpc_message(parsed, granted, list_request_map, alerts)
                return json.dumps(out, separators=(",", ":")).encode("utf-8"), alerts
            if isinstance(parsed, list):
                out_list = [
                    self._filter_rpc_message(m, granted, list_request_map, alerts) if isinstance(m, dict) else m
                    for m in parsed
                ]
                return json.dumps(out_list, separators=(",", ":")).encode("utf-8"), alerts
            return body_bytes, alerts

        if "text/event-stream" in ct_lower:
            try:
                text = body_bytes.decode("utf-8")
            except Exception:
                return body_bytes, alerts
            # Split into SSE events on blank lines (\r\n\r\n or \n\n)
            normalized = text.replace("\r\n", "\n")
            events = normalized.split("\n\n")
            out_events: List[str] = []
            for idx, ev in enumerate(events):
                if not ev.strip():
                    continue
                filtered_ev = self.filter_sse_event(ev + "\n\n", token_scopes, list_request_map, alerts)
                out_events.append(filtered_ev)
            if out_events:
                return "".join(out_events).encode("utf-8"), alerts
            return body_bytes, alerts

        return body_bytes, alerts

    def filter_response_body(
        self,
        content_type: str,
        body_bytes: bytes,
        token_scopes: List[str],
        list_request_map: Dict[str, str],
    ) -> bytes:
        """Backwards-compatible wrapper returning filtered response body."""
        out, _ = self.filter_response_body_with_alerts(content_type, body_bytes, token_scopes, list_request_map)
        return out
