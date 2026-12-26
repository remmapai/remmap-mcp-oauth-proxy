"""CLI entry point for remmap-mcp-oauth-proxy: serve, check-config, audit, init-config."""

from __future__ import annotations

import argparse
import json
import signal
import sys
from pathlib import Path
from typing import List, Optional

from . import __version__
from .auditor import audit_mcp_server, build_sarif_report
from .config import check_config_security, generate_starter_config, load_config
from .server import MCPAuthProxyServer

_SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def _cmd_init_config(args: argparse.Namespace) -> int:
    starter = generate_starter_config()
    text = json.dumps(starter, indent=2) + "\n"
    if args.output:
        p = Path(args.output)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
        print(f"Wrote hardened starter config to {p}")
    else:
        sys.stdout.write(text)
    return 0


def _cmd_check_config(args: argparse.Namespace) -> int:
    try:
        cfg = load_config(args.config)
    except Exception as exc:
        print(f"ERROR: Failed to load config '{args.config}': {exc}", file=sys.stderr)
        return 2

    findings = check_config_security(cfg)
    if args.format == "json":
        print(
            json.dumps(
                {
                    "config": str(args.config),
                    "findings": [f.to_dict() for f in findings],
                    "count": len(findings),
                },
                indent=2,
            )
        )
    elif args.format == "sarif":
        sarif = build_sarif_report(
            findings=[f.to_dict() for f in findings],
            target_uri=str(args.config),
            mode="check-config",
        )
        print(json.dumps(sarif, indent=2))
    else:
        if not findings:
            print(f"OK: {args.config} passed all security posture checks (0 findings).")
        else:
            print(f"Config security audit for {args.config} ({len(findings)} finding(s)):")
            for f in findings:
                print(f"  [{f.severity}] {f.rule_id}: {f.message}")
                print(f"           Fix: {f.remediation}")

    fail_rank = _SEVERITY_RANK.get(args.fail_on.upper(), 99) if args.fail_on.lower() != "none" else 99
    if any(_SEVERITY_RANK.get(f.severity.upper(), 0) >= fail_rank for f in findings):
        return 1
    return 0


def _cmd_audit(args: argparse.Namespace) -> int:
    report = audit_mcp_server(
        args.url,
        allow_loopback=args.allow_loopback,
        timeout=args.timeout,
        active_dcr_probe=args.active_dcr_probe,
    )
    if args.format == "json":
        print(json.dumps(report, indent=2))
    elif args.format == "sarif":
        sarif = build_sarif_report(
            findings=report["findings"],
            target_uri=report["target"],
            mode="audit",
        )
        print(json.dumps(sarif, indent=2))
    else:
        s = report["summary"]
        print(f"MCP OAuth 2.1 Audit: {report['target']}")
        print(f"Summary: {s['pass']} passed, {s['warn']} warnings, {s['fail']} failed")
        for f in report["findings"]:
            tag = f["status"].upper()
            print(f"  [{tag:4s}] {f['rule_id']} ({f['severity']}): {f['title']} — {f['detail']}")

    return 1 if report["summary"]["fail"] > 0 else 0


def _cmd_serve(args: argparse.Namespace) -> int:
    try:
        cfg = load_config(args.config)
    except Exception as exc:
        print(f"ERROR: Failed to load config '{args.config}': {exc}", file=sys.stderr)
        return 2

    if args.host:
        cfg.listen_host = args.host
    if args.port is not None:
        cfg.listen_port = args.port

    server = MCPAuthProxyServer(cfg)

    def _shutdown(signum: int, _frame: object) -> None:
        print(f"\nReceived signal {signum}, shutting down...", file=sys.stderr)
        server.shutdown()

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)

    print(
        f"remmap-mcp-oauth-proxy v{__version__} listening on http://{cfg.listen_host}:{server.server_port} "
        f"(mode={cfg.mode}, mcp_path={cfg.mcp_path}, resource={cfg.resource_id})",
        file=sys.stderr,
    )
    try:
        server.serve_forever()
    finally:
        server.server_close()
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="remmap-mcp-oauth-proxy",
        description="Zero-dependency OAuth 2.1 + PKCE + RFC 8707 + per-tool scope reverse proxy for remote MCP servers.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_serve = sub.add_parser("serve", help="Run the OAuth 2.1 MCP reverse proxy server")
    p_serve.add_argument("--config", "-c", required=True, help="Path to JSON configuration file")
    p_serve.add_argument("--host", help="Override listen_host")
    p_serve.add_argument("--port", type=int, help="Override listen_port")
    p_serve.set_defaults(func=_cmd_serve)

    p_check = sub.add_parser("check-config", help="Audit a proxy configuration file for security issues")
    p_check.add_argument("--config", "-c", required=True, help="Path to JSON configuration file")
    p_check.add_argument("--format", choices=["text", "json", "sarif"], default="text")
    p_check.add_argument("--fail-on", choices=["none", "low", "medium", "high", "critical"], default="high")
    p_check.set_defaults(func=_cmd_check_config)

    p_audit = sub.add_parser("audit", help="Probe a remote MCP server for OAuth 2.1 & RFC 9728 compliance")
    p_audit.add_argument("url", help="Target MCP endpoint URL (e.g. https://mcp.example.com/mcp)")
    p_audit.add_argument("--format", choices=["text", "json", "sarif"], default="text")
    p_audit.add_argument("--timeout", type=float, default=10.0, help="HTTP timeout in seconds")
    p_audit.add_argument("--allow-loopback", action="store_true", help="Allow auditing local loopback servers")
    p_audit.add_argument("--active-dcr-probe", action="store_true", help="Send a rejected javascript: DCR probe")
    p_audit.set_defaults(func=_cmd_audit)

    p_init = sub.add_parser("init-config", help="Generate a hardened starter configuration JSON")
    p_init.add_argument("--output", "-o", help="Write config to file path (default: stdout)")
    p_init.set_defaults(func=_cmd_init_config)

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))
