# Connect your own MCP server

This guide puts attenuo in front of an MCP server you already have. You allow one kind of call, see two others refused, and cut the agent off. There is nothing to compile.

attenuo is pre-alpha. Use a test or staging server, not one that matters.

The commands use the reference filesystem server as the example. Copy them as they are first, then repeat them with your own server. Steps 1 to 6 were run as written on Linux with the 0.6.0 release, Node 22 and version 2.4.0 of that server. They were not run on macOS.

## Check that it fits

| Your setup | Works with 0.6.0? |
| --- | --- |
| An MCP server with a URL (Streamable HTTP), MCP revisions 2025-03-26 to 2025-11-25 | Yes |
| An MCP server your client starts as a command (`npx ...`, `uvx ...`, a script) | Yes, through `attenuo stdio-bridge` (step 2) |
| A server or client that speaks only MCP revision 2026-07-28 | No, not supported yet |
| A client that logs in through a browser | Not that way. Use `attenuo connect` (step 7) |
| A server that needs its own API key | Yes, with a few lines by hand ([below](#if-your-server-needs-an-api-key)) |
| Windows | There are no prebuilt binaries |

If a read-only account or the rules your gateway already has do the job, use those. attenuo is for an agent that needs some write access, or that starts other agents, when you want one place to limit and stop them.

## 1. Install

```sh
curl -fsSL https://raw.githubusercontent.com/attenuo-dev/attenuo/main/scripts/install.sh | ATTENUO_VERSION=v0.6.0 sh
export PATH="$HOME/.local/bin:$PATH"
attenuo --version
```

This puts `attenuo` and `attenuo-server` in `~/.local/bin`, without `sudo`. You can [read the script](https://github.com/attenuo-dev/attenuo/blob/main/scripts/install.sh) first. Every new terminal below needs the same `export PATH` line, unless that directory is already on your `PATH`.

## 2. Have your MCP server listening

**Your server has a URL:** go to step 3 and use that URL.

**Your client starts it as a command:** put `attenuo stdio-bridge` in front of the command, and it serves the program at a local URL. For the example, make one file the agent may read and one it may not:

```sh
mkdir -p ~/try-docs/public ~/try-docs/private
echo "hello from a public file" > ~/try-docs/public/readme.txt
echo "not for agents" > ~/try-docs/private/salaries.txt
```

Start the bridge and leave it running:

```sh
attenuo stdio-bridge --listen 127.0.0.1:3001 -- npx -y @modelcontextprotocol/server-filesystem@2.4.0 ~/try-docs
```

[STDIO MCP servers](stdio-servers.md) says what the bridge does and does not cover.

## 3. Write the config

In a second terminal, let `attenuo init` ask your server for its tools and write a config. `files` is the name the server gets in attenuo. For your own server, change the name and the URL:

```sh
attenuo init --upstream files=http://127.0.0.1:3001/mcp --dir ~/attenuo-try
cd ~/attenuo-try
```

It finds the server's tools and permits none of them. You now have `attenuo.toml` (the config), `policy.cedar` (the rules) and `attenuo.env` (secrets for your shell).

## 4. Allow one thing

Add one rule to `policy.cedar`. This one lets an agent read text files in `public`, and nothing else:

```sh
cat >> policy.cedar <<EOF

@id("read_public_files")
permit(principal, action == Action::"files/read_text_file", resource)
when {
  context.input has path &&
  context.input.path like "$HOME/try-docs/public/*" &&
  !(context.input.path like "*..*")
};
EOF
```

The last condition matters. Without it, a path such as `public/../private/salaries.txt` would match too. The rule tests only the text of the path. If a link inside `public` points somewhere else, it is up to your MCP server to refuse it, not this rule.

For your own server, pick one useful tool. `policy.cedar` has a commented-out rule for each tool, and `attenuo.toml` lists the arguments a rule can test. More in [Writing and testing policies](writing-policies.md).

## 5. Start attenuo and make three calls

Start the server and leave it running:

```sh
attenuo-server --config attenuo.toml
```

It warns that the development root mint is on. That is expected here: it lets you make a token for a made-up user, with no login.

In a third terminal, give the agent `planner` access on behalf of the user `alice`. `planner` then hands its helper `coder` a single tool:

```sh
cd ~/attenuo-try
. ./attenuo.env
ROOT=$(attenuo token root --subject alice --agent planner --cap 'files:*' --print token)
export ATTENUO_TOKEN=$(ATTENUO_TOKEN=$ROOT attenuo token exchange --actor coder --cap files:read_text_file --print token)
```

Make three calls as `coder`:

```sh
attenuo call --upstream files --tool read_text_file --arg path=$HOME/try-docs/public/readme.txt
attenuo call --upstream files --tool read_text_file --arg path=$HOME/try-docs/private/salaries.txt
attenuo call --upstream files --tool write_file --arg path=$HOME/try-docs/public/new.txt --arg content=hi
```

```text
ALLOWED
hello from a public file

DENIED  policy_deny
decision 30f22c1f-e7df-4a2b-bef7-8397b029df99
DENIED  capability_denied
decision 92b8cd42-649e-4b34-8508-767f289bdba4
```

- The first call reached your server.
- The second was refused by your rule: it does not allow `private`.
- The third was refused before the rules were asked: `coder` was never handed `write_file`.

A refused call is not sent to your server, so there is no `new.txt`. Your decision ids will differ.

## 6. Cut it off

Take back everything that was given on behalf of `alice`, then repeat the call that worked:

```sh
attenuo lease revoke --user alice --reason "trying it out"
attenuo call --upstream files --tool read_text_file --arg path=$HOME/try-docs/public/readme.txt
```

```text
selector  user alice
matched   2 lease(s)
revoked 2 lease(s)
  714b8905-beb0-445f-a8c2-acd456e3c21d
  bae12004-bc32-4362-a9e0-8ed112e15e3e
reason    trying it out
audit     3eb268d7-79df-4a66-97d0-544c1f2772da
DENIED  lease_revoked
decision dc72eada-9a88-460e-ba73-816660428e31
```

This stops the next call. It does not undo a call that already ran.

Read the record of all of it, and check that its entries still link up:

```sh
attenuo audit tail -n 20
attenuo audit verify
```

## 7. Connect your real client

Your client needs two changes, the URL and the token:

```text
http://127.0.0.1:8080/mcp/files
Authorization: Bearer <attenuo token>
```

A token lasts 15 minutes, so a fixed header is only good for a quick try. For Claude Desktop, Claude Code and Cursor there is `attenuo connect`, which the client starts as a command and which keeps the token fresh: [the config for each](integrating-mcp-clients.md#desktop-clients-claude-desktop-claude-code-cursor). For your own agent code, read [Integrating MCP clients](integrating-mcp-clients.md) and the pages of the [Python](https://github.com/attenuo-dev/attenuo/blob/main/sdk/python/README.md) and [TypeScript](https://github.com/attenuo-dev/attenuo/blob/main/sdk/typescript/README.md) SDKs.

**Then close the old way in.** attenuo only sees the calls that go through it. Remove the server from the agent's own MCP config, and keep the server's URL and keys where the agent cannot use them.

## If your server needs an API key

Give the key to attenuo, not to the agent. `attenuo init` sends no credentials, so it cannot ask such a server for its tools. Run it with `--no-discover`:

```sh
attenuo init --upstream files=https://mcp.example.com/mcp --dir ~/attenuo-try --no-discover
```

Then make two changes in `attenuo.toml`. Under the `[[upstreams]]` entry that is already there, name the variable that holds the key:

```toml
[upstreams.credential]
kind = "bearer"
secret_env = "MY_SERVER_TOKEN"
```

And list each tool you want to use, with the arguments your rules test:

```toml
[policy.catalog.files.read_text_file]
inputs = { path = "string" }
```

Set `MY_SERVER_TOKEN` in the terminal that starts `attenuo-server`, and go on with step 4. The key must be at least 16 characters, and the URL must be `https://` unless the server is on the same machine. This part was run against the example server behind a small test proxy that asks for a key, not against a hosted service. All the settings are in [Giving the upstream its own credential](integrating-mcp-clients.md#giving-the-upstream-its-own-credential).

## Before anyone else uses it

This setup is for one machine. Anyone who can read `attenuo.env` can make a token for any user. Before you share it, use a real login ([Identity providers](identity-providers.md)) and read [Deploying](deploying.md).

## Tell us how it went

If you tried this with your own server, [open an issue](https://github.com/attenuo-dev/attenuo/issues/new/choose), also when it did not work or you found you do not need it. Say which server and client you used, where you got stuck, and which rule you could not write. Leave out keys and private data.

To stop, press Ctrl-C in the first two terminals. The files are in `~/attenuo-try` and `~/try-docs`.
