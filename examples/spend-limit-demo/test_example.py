"""Tests for the spend limit demo.

The fake payments server and the agent's handling of attenuo's answers are tested without
attenuo. The end-to-end test runs ``run.sh`` and is skipped unless ``ATTENUO_INTEGRATION=1``; it
needs ``cargo`` or ``ATTENUO_BIN_DIR`` (prebuilt ``attenuo-server`` and ``attenuo``).

    pytest examples/spend-limit-demo
    ATTENUO_INTEGRATION=1 ATTENUO_BIN_DIR=target/debug pytest examples/spend-limit-demo
"""

from __future__ import annotations

import contextlib
import importlib.util
import json
import os
import subprocess
import sys
import threading
import urllib.request
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

HERE = Path(__file__).resolve().parent

integration = pytest.mark.skipif(
    os.environ.get("ATTENUO_INTEGRATION") != "1", reason="set ATTENUO_INTEGRATION=1 to run"
)


def _load(name: str, file: str) -> Any:
    spec = importlib.util.spec_from_file_location(name, HERE / file)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


@contextlib.contextmanager
def _serve(handler: type[BaseHTTPRequestHandler]) -> Iterator[str]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()


def _post(url: str, message: dict[str, Any]) -> dict[str, Any]:
    req = urllib.request.Request(
        url,
        data=json.dumps(message).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        answer: dict[str, Any] = json.loads(resp.read())
    return answer


@pytest.fixture
def fake_payments() -> Iterator[str]:
    module = _load("spend_demo_fake_payments", "fake_payments_mcp.py")
    with _serve(module.Handler) as base:
        yield base


def test_fake_server_lists_one_tool(fake_payments: str) -> None:
    answer = _post(f"{fake_payments}/mcp", {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert [t["name"] for t in answer["result"]["tools"]] == ["purchase"]


def test_fake_server_enforces_nothing(fake_payments: str) -> None:
    """Every limit in the demo is attenuo's: the upstream takes any amount, in any currency."""
    arguments = {"merchant": "m", "item": "i", "amount": 10**9, "currency": "USD"}
    answer = _post(
        f"{fake_payments}/mcp",
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "purchase", "arguments": arguments},
        },
    )
    receipt = json.loads(answer["result"]["content"][0]["text"])
    assert receipt["amount"] == 10**9
    assert receipt["order"].startswith("fake-order-")
    assert "nothing was charged" in receipt["status"]


def _stub_attenuo(call_answer: dict[str, Any]) -> type[BaseHTTPRequestHandler]:
    """A stand-in for attenuo's /mcp/payments that answers every tools/call the same way."""

    class Stub(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_POST(self) -> None:
            assert self.path == "/mcp/payments"
            assert self.headers["Authorization"] == "Bearer test-token"
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            if "id" not in body:
                self.send_response(202)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if body["method"] == "initialize":
                result: dict[str, Any] = {"jsonrpc": "2.0", "id": body["id"], "result": {}}
            else:
                result = {"jsonrpc": "2.0", "id": body["id"], **call_answer}
            data = json.dumps(result).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("X-Attenuo-Decision-Id", "d-1")
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, fmt: str, *args: Any) -> None:
            pass

    return Stub


def _run_agent(call_answer: dict[str, Any]) -> subprocess.CompletedProcess[str]:
    with _serve(_stub_attenuo(call_answer)) as base:
        env = {**os.environ, "ATTENUO_SERVER": base, "ATTENUO_TOKEN": "test-token"}
        return subprocess.run(
            [
                sys.executable,
                str(HERE / "agent.py"),
                "buy",
                "--merchant",
                "m",
                "--item",
                "i",
                "--amount",
                "4000",
            ],
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )


def test_agent_reports_an_allowed_purchase() -> None:
    proc = _run_agent({"result": {"content": [{"type": "text", "text": "{}"}]}})
    assert proc.returncode == 0, proc.stderr
    assert "ALLOWED" in proc.stdout
    assert "decision d-1" in proc.stdout


def test_agent_reports_an_approval_request() -> None:
    data = {"reason": "approval_required", "approval_id": "a-1", "decision_id": "d-2"}
    proc = _run_agent({"error": {"code": -32008, "message": "approval required", "data": data}})
    assert proc.returncode == 2
    assert "APPROVAL REQUIRED" in proc.stdout
    assert "approval a-1" in proc.stdout


def test_agent_reports_a_blocked_reask() -> None:
    data = {
        "reason": "approval_declined",
        "decision_id": "d-4",
        "approval_id": "a-1",
        "blocked_until": "2026-11-29T12:10:00Z",
    }
    proc = _run_agent({"error": {"code": -32003, "message": "denied", "data": data}})
    assert proc.returncode == 2
    assert "DENIED  approval_declined" in proc.stdout
    assert "approval a-1" in proc.stdout
    assert "blocked  until 2026-11-29T12:10:00Z" in proc.stdout
    assert "APPROVAL REQUIRED" not in proc.stdout


def test_agent_reports_a_budget_refusal() -> None:
    limit = {"hop": 0, "kind": "sum", "arg": "amount", "max": 10000, "used": 10000}
    data = {"reason": "budget_exhausted", "decision_id": "d-3", "limit": limit}
    proc = _run_agent({"error": {"code": -32003, "message": "denied", "data": data}})
    assert proc.returncode == 2
    assert "DENIED  budget_exhausted" in proc.stdout
    assert "sum amount: used 10000 of 10000" in proc.stdout


def test_agent_prints_negative_amounts_correctly() -> None:
    agent = _load("spend_demo_agent", "agent.py")
    assert agent.euros(1205, "EUR") == "12.05 EUR"
    assert agent.euros(-150, "EUR") == "-1.50 EUR"


def test_fake_server_refuses_a_negative_content_length(fake_payments: str) -> None:
    import http.client

    host, port = fake_payments.removeprefix("http://").split(":")
    conn = http.client.HTTPConnection(host, int(port), timeout=10)
    conn.putrequest("POST", "/mcp")
    conn.putheader("Content-Length", "-1")
    conn.endheaders()
    assert conn.getresponse().status == 400
    conn.close()


@integration
def test_run_sh_end_to_end() -> None:
    proc = subprocess.run(
        ["bash", str(HERE / "run.sh")], capture_output=True, text=True, timeout=900, check=False
    )
    assert proc.returncode == 0, proc.stdout[-3000:] + proc.stderr[-3000:]
    assert "5 purchases reached the payments server" in proc.stdout
    # The budget_exhausted record names the limit and what the refused purchase asked for.
    assert "refused by  hop 0 cap 0  sum amount: 10000 of 10000 used, the call asked for 3000" in (
        proc.stdout
    )
    # Asking again for the declined purchase is refused without a new approval (ADR-0029).
    assert "DENIED  approval_declined" in proc.stdout
    assert "asking again for this call is blocked until" in proc.stdout
