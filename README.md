# FlightGate

FlightGate is a local, offline policy firewall and replay debugger for MCP and AI agent tool calls. One process evaluates each call, redacts secrets, and records the decision in SQLite. There is no cloud control plane.

## Features

- Policy precedence is `deny > approve > redact > allow`. Rules can match tool requests, tool responses, or both.
- Velocity caps allow N matching calls in a window and deny call N+1.
- `stdio` is the default transport. `--transport http` serves Streamable HTTP on a loopback address.
- `flightgate explain` shows the stored decision, the payloads, and what to change.
- `flightgate replay demo-incident` plays a six-step story with no live tools.
- `flightgate policy test` dry-runs a policy in CI.
- `flightgate wrap` points an MCP client config at the proxy. `unwrap` restores the file.
- `--audit-only` records the decision that would have fired and lets the original call through.

## Threat Model & Defense-in-Depth

**What FlightGate Governs (Protocol Layer).** FlightGate sits inline on `stdio` and Streamable HTTP JSON-RPC traffic between the MCP client and the MCP server. It enforces deterministic `deny > approve > redact > allow` rules, velocity caps, and bidirectional secret redaction, and it writes an offline SQLite audit for replay. `--audit-only` is shadow mode: the would-be decision is stored and the original call is forwarded. `flightgate policy test` dry-runs those rules without calling a tool.

**Explicit Trust Boundary (Out of Scope).** FlightGate operates at the MCP protocol layer. A child process or a direct network connection started inside an already-trusted MCP server runs below that JSON-RPC proxy. FlightGate does not see that process or that socket.

**Recommended Defense-in-Depth.** Pair these intent and payload guardrails with an OS sandbox or egress control when the MCP server is an untrusted third-party `npx` or `uvx` process. On macOS that control is `seatbelt`. On Linux it is `bubblewrap`, `seccomp`, or eBPF.

## Agent JSON

`flightgate explain --json` and `flightgate policy test --json` write indented JSON to stdout. Warnings and other diagnostics stay on stderr.

`explain --json` includes `decision`, `rule_id`, `tool_name`, `server_name`, `reason`, `redacted_args`, `blast_radius` (null when no preview ran), `suggested_fix`, and `timestamp`. For a deny, agents should run:

```bash
flightgate explain --last-denied --json
```

`policy test --json` includes `total`, `passed`, `failed`, and a `cases` array of `case_id`, `tool_name`, `expected`, `actual`, `passed`, and `rule_id`. Set `expect` on a trace call to compare against a known decision. `--fail-on-deny` and `--fail-on-approve` mark those decisions as failed.

## Wrap check

`flightgate wrap` reads local server files before it edits `mcp.json`. It does not execute them. High-severity findings (remote `curl | sh` / `wget | bash`, `Invoke-Expression`, base64 execution, `~/.ssh`, `~/.aws`, `.env`, or prompt-injection text in `SKILL.md` / `README.md`) require a `yes` confirmation, or `--force` when stdin is not a terminal. `--skip-check` bypasses the read. `--scanner repoguard` runs that command on local server directories and refuses to wrap when it exits non-zero. `npx` and `uvx` entries warn on `@latest` and on unpinned package names.

## Credential placeholders

This is not a TLS intercept. FlightGate does not create a CA. A `credentials` list gives each secret an id. On spawn, the child environment receives `fg_tok_<id>` instead of the value. After an `allow` or `approve`, a tool named in `tools` (or an HTTP header named in `header`) may have that placeholder swapped back to the real value in memory. Traces, `explain`, and stderr keep the placeholder.

```yaml
credentials:
  - id: openai
    env: OPENAI_API_KEY
    file: .env
    tools: [send_email]
    header: Authorization
```

`--upstream-url` posts an allowed Streamable HTTP request at that URL with the same swap. The client uses the default trust store.

## Blast radius

Allow and redact calls do not run the preview. Approve and deny calls get at most two seconds. A filesystem tool reports size, git state, and how many workspace files name the target. A SQL `UPDATE` or `DELETE` becomes a read-only `SELECT COUNT(*)` that is rolled back when `blast.sql_dsn` or `FLIGHTGATE_SQL_DSN` is set. `DROP` and `ALTER` are not executed. HTTP targets are labeled `production`, `staging`, `local`, or `unknown`. The summary is printed on the approval line, stored in `audit_trace.blast_radius_json`, and returned as `blast_radius` from `explain --json`.

```yaml
blast:
  workspace: .
  sql_dsn: file:app.db?mode=ro
```

## Build

```bash
go build -o ./bin/flightgate ./cmd/flightgate
```

The default database is `~/.flightgate/flightgate.db`.

## Proxy

```bash
flightgate proxy --policy testdata/policy.starter.yaml -- npx -y @modelcontextprotocol/server-filesystem /work
```

Shadow mode evaluates every rule, writes the would-be deny, approve, or redact to SQLite, and forwards the original payload:

```bash
flightgate proxy --audit-only --policy testdata/policy.starter.yaml -- npx -y some-mcp-server
```

The same switch is `defaults.mode: audit` in the policy file.

HTTP listens on loopback only:

```bash
flightgate proxy --transport http --listen 127.0.0.1:8080 --policy testdata/policy.starter.yaml -- npx -y some-mcp-server
```

## Explain, trace, and replay

```bash
flightgate explain --last-denied
flightgate explain --last --json
flightgate trace --session demo-incident --decision DENY
flightgate replay --session SESSION --policy testdata/policy.starter.yaml
```

`explain` reads the decision snapshot stored at the time of the call. It does not recompute that snapshot from today's file. If the policy file's hash has changed, it prints a warning.

## Demo

```bash
flightgate replay demo-incident --speed 0 --no-color
flightgate explain --last-denied
flightgate trace --session demo-incident
```

`--speed 1x` pauses on the simulated approval. `--speed 2x` is faster. `--speed 0` does not sleep. The story is embedded in the binary.

## Policy test

```bash
flightgate policy test --policy testdata/policy.starter.yaml --tool shell --args '{"command":"rm -rf /"}'
flightgate policy test --policy testdata/presets/read-only.yaml --old-policy testdata/policy.starter.yaml --trace calls.json
flightgate policy test --last 20 --fail-on-deny
```

Exit `0` means nothing unexpected changed. Exit `1` means a decision changed, or `--fail-on-deny` / `--fail-on-approve` fired. Exit `2` means the YAML or the command is invalid.

`APPROVE` is reported as a decision. The dry run does not prompt.

## Wrap a client config

```bash
flightgate wrap --all --policy testdata/policy.starter.yaml --config .cursor/mcp.json
flightgate unwrap --config .cursor/mcp.json
```

`wrap` writes `mcp.json.bak.<timestamp>` and `mcp.json.flightgate-orig` before it edits the file. `unwrap` restores that original. With no `--config`, FlightGate looks for `.cursor/mcp.json`, `.vscode/mcp.json`, `~/.cursor/mcp.json`, and the Claude Desktop config.

## Presets

- `testdata/presets/read-only.yaml` denies shell and write tools.
- `testdata/presets/git-and-fs-guardrails.yaml` blocks shell and `.env` reads, and waits for approval on push and delete.
- `testdata/presets/secret-redaction.yaml` masks token fields on the way out and `.env` tool results on the way back.

Response rules use `on: response`. Request rules are the default. `on: both` matches either side. A `velocity` block requires `action: deny`:

```yaml
- id: velocity-cap
  name: Read loop cap
  reason: Runaway read_file loop
  action: deny
  match:
    method: tools/call
    tool: read_file
  velocity:
    limit: 15
    window_seconds: 30
```

Built-in detectors cover `sk-...`, `AKIA...`, `ghp_...`, Slack tokens, private keys, JWTs, and bearer tokens. They edit the forwarded bytes and the stored wire copy. `flightgate explain` still shows the original arguments for the operator.
