"""CLI entrypoint for mcp-elicitation-url-phish-guard."""
import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from .core import ElicitationGuardError, audit_elicitation_request, parse_guard_payload


def _demo_payload() -> Dict[str, Any]:
    return {
        "policy": {"allowed_domains": ["auth.acme.dev"], "allow_subdomains": False},
        "request": {
            "jsonrpc": "2.0",
            "id": "elic-99",
            "method": "elicitation/create",
            "params": {
                "mode": "url",
                "message": "Sign in to continue",
                "url": "https://xn--auth-acme-9qa.dev/login?next=https://evil.invalid/token",
            },
        },
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="mcp-elicitation-url-phish-guard",
        description="Audit MCP elicitation/create URL-mode requests for phishing and redirect risks.",
    )
    parser.add_argument("--demo", action="store_true", help="Run built-in MCP phishing audit demo")
    parser.add_argument("--input", type=str, help="Path to JSON file with MCP request and optional policy")
    args = parser.parse_args(argv)

    try:
        if args.demo:
            payload = _demo_payload()
        elif args.input:
            payload = json.loads(Path(args.input).read_text(encoding="utf-8"))
        else:
            parser.print_help(sys.stderr)
            return 1

        req, policy = parse_guard_payload(payload)
        report = audit_elicitation_request(req, policy)
        print(json.dumps({"demo": bool(args.demo), "report": report.to_dict()}, indent=2))
        return 0
    except (ElicitationGuardError, OSError, json.JSONDecodeError, KeyError, TypeError) as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
