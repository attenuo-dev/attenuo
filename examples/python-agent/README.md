# Delegate a GitHub task with the Python SDK

In [agent.py](agent.py), a planner lets a coder read files in one public repository. The coder tries to read a private file, open an issue and use a second public repository. Watch attenuo deny those calls, require approval for the planner's own issue and stop the coder when the planner revokes its lease.

## Run it

You need Rust with Cargo and Python 3.10 or newer with venv and pip. Start each terminal in the repository root. The [demo config](../github-leak-demo/config.toml) uses a fake GitHub service and an in-memory audit log. Keep the demo token local. No GitHub credentials are needed.

1. In the first terminal, build both programs and start the fake GitHub service.

   ```sh
   cargo build --locked -p attenuo-server
   cargo build --locked -p attenuo-proxy --features testing --example fake_mcp
   target/debug/examples/fake_mcp --port 13001
   ```

2. In the second terminal, start attenuo. Wait for it to listen on port 18080.

   ```sh
   target/debug/attenuo-server --config examples/github-leak-demo/config.toml
   ```

3. In the third terminal, install the local SDK and run the agent.

   ```sh
   python3 -m venv .venv
   . .venv/bin/activate
   python -m pip install -e sdk/python
   export ATTENUO_SERVER=http://127.0.0.1:18080
   export ATTENUO_ADMIN_TOKEN=demo-admin-token
   python examples/python-agent/agent.py
   ```

## What to expect

The example grants the approval for you. Here is part of a run on a fresh server. IDs change each time and the audit count grows across runs.

```text
[coder] reads the README it was asked to read
  got 80 characters
...
  [coder] alice/public-site/index.html: not allowed (budget_exhausted, decision ...)
[planner] opens an issue itself: the policy asks a person first
  approval_required (-32008), approval ...
  [operator] approval ...: granted
  retried once with the grant: allowed (decision ...)
...
[coder] stopping: lease_revoked
[audit] chain ok=True, 16 entries
```

## Try the official MCP client

[mcp_client_example.py](mcp_client_example.py) shows how to pass the proxy URL and delegation token to `mcp`. It lists the available tools, reads a public file and shows how a denial reaches the client. In the same third terminal, run

```sh
python -m pip install mcp
python examples/python-agent/mcp_client_example.py
```

Press Ctrl+C in the first two terminals when you finish.
