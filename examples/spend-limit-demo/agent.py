#!/usr/bin/env python3
"""A scripted shopping agent for the spend limit demo (run.sh). No model is involved.

Each run makes one `purchase` call through attenuo's MCP proxy, the way an MCP client would:
`initialize`, `notifications/initialized`, then `tools/call`, all as JSON-RPC over Streamable
HTTP at `<attenuo>/mcp/payments`, with the agent's delegation token as the bearer.

    ATTENUO_TOKEN=<token> python3 agent.py buy --merchant coffee-roaster \
        --item "beans 1kg" --amount 1200 [--currency EUR]

`--amount` is in cents. The agent knows nothing about its budget or the approval rule: it
asks, and prints what attenuo answered. Exit status: 0 the purchase went through, 2 attenuo
refused it or is holding it for an approval (run the identical command again once a person has
granted it), 1 anything else. Standard library only.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.request
from typing import Any

PROTOCOL_VERSION = "2025-06-18"


class Mcp:
    """A minimal MCP Streamable HTTP client for one upstream behind attenuo."""

    def __init__(self, base: str, upstream: str, token: str) -> None:
        self.url = f"{base.rstrip('/')}/mcp/{upstream}"
        self.token = token
        self.session: str | None = None
        self.next_id = 1

    def post(self, message: dict[str, Any]) -> tuple[dict[str, str], dict[str, Any] | None]:
        headers = {
            "Authorization": f"Bearer {self.token}",
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": PROTOCOL_VERSION,
        }
        if self.session:
            headers["Mcp-Session-Id"] = self.session
        req = urllib.request.Request(
            self.url, data=json.dumps(message).encode(), headers=headers, method="POST"
        )
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                status, resp_headers, body = resp.status, dict(resp.headers), resp.read()
        except urllib.error.HTTPError as e:
            # attenuo answers a bad token or a dead lease with HTTP 401 and a JSON-RPC body.
            status, resp_headers, body = e.code, dict(e.headers), e.read()
        if status == 202 or not body:
            return resp_headers, None
        text = body.decode()
        if resp_headers.get("Content-Type", "").startswith("text/event-stream"):
            # One response per request: take the last `data:` line.
            data = [line[5:].strip() for line in text.splitlines() if line.startswith("data:")]
            text = data[-1] if data else "{}"
        return resp_headers, json.loads(text)

    def request(self, method: str, params: dict[str, Any]) -> tuple[dict[str, str], dict[str, Any]]:
        msg_id = self.next_id
        self.next_id += 1
        headers, answer = self.post(
            {"jsonrpc": "2.0", "id": msg_id, "method": method, "params": params}
        )
        if answer is None:
            raise RuntimeError(f"{method}: empty answer")
        return headers, answer

    def initialize(self) -> None:
        headers, answer = self.request(
            "initialize",
            {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "spend-limit-demo-agent", "version": "0"},
            },
        )
        if "error" in answer:
            raise RuntimeError(f"initialize refused: {answer['error']}")
        self.session = headers.get("Mcp-Session-Id") or headers.get("mcp-session-id")
        self.post({"jsonrpc": "2.0", "method": "notifications/initialized"})


def euros(cents: int, currency: str) -> str:
    sign = "-" if cents < 0 else ""
    cents = abs(cents)
    return f"{sign}{cents // 100}.{cents % 100:02d} {currency}"


def buy(args: argparse.Namespace) -> int:
    token = os.environ.get("ATTENUO_TOKEN")
    if not token:
        print("error: set ATTENUO_TOKEN to the agent's delegation token", file=sys.stderr)
        return 1
    mcp = Mcp(os.environ.get("ATTENUO_SERVER", "http://127.0.0.1:8080"), "payments", token)
    mcp.initialize()
    arguments = {
        "merchant": args.merchant,
        "item": args.item,
        "amount": args.amount,
        "currency": args.currency,
    }
    print(f"agent: buy {args.item!r} from {args.merchant} for {euros(args.amount, args.currency)}")
    headers, answer = mcp.request("tools/call", {"name": "purchase", "arguments": arguments})

    if "result" in answer:
        texts = [c.get("text", "") for c in answer["result"].get("content", [])]
        decision = headers.get("X-Attenuo-Decision-Id") or headers.get("x-attenuo-decision-id")
        print("ALLOWED")
        print(f"decision {decision}")
        for text in texts:
            print(f"upstream {text}")
        return 0

    err = answer.get("error") or {}
    data = err.get("data") or {}
    reason = data.get("reason", "?")
    if err.get("code") == -32008:
        print("APPROVAL REQUIRED")
        print(f"approval {data.get('approval_id')}")
        print(f"expires  {data.get('expires_at')}")
        print(f"decision {data.get('decision_id')}")
        print("agent: waiting for a person; run the identical purchase again once it is granted")
        return 2
    print(f"DENIED  {reason}")
    print(f"decision {data.get('decision_id')}")
    if reason == "approval_declined":
        print(f"approval {data.get('approval_id')}")
        print(f"blocked  until {data.get('blocked_until')}")
        print("agent: a person declined this purchase; not asking again before then")
    limit = data.get("limit")
    if limit:
        arg = f" {limit['arg']}" if limit.get("arg") else ""
        print(f"limit    {limit.get('kind')}{arg}: used {limit.get('used')} of {limit.get('max')}")
    return 2


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("buy", help="make one purchase through attenuo")
    p.add_argument("--merchant", required=True)
    p.add_argument("--item", required=True)
    p.add_argument("--amount", type=int, required=True, help="price in cents")
    p.add_argument("--currency", default="EUR")
    args = parser.parse_args()
    try:
        return buy(args)
    except (OSError, RuntimeError, ValueError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
