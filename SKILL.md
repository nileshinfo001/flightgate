---
name: flightgate
description: Route MCP and AI agent tool calls through the FlightGate inline policy firewall, handle human-in-the-loop approval gates, and inspect or replay SQLite audit traces.
---

# FlightGate Skill

Use `flightgate` as an inline policy firewall and trace debugger when running or debugging Model Context Protocol (MCP) tool calls. It is local and offline. Do not add a cloud dependency.

## Core Rules

1. **Wrap MCP / tool traffic through `flightgate proxy`**: Never bypass the policy proxy when a policy file is configured.
2. **Precedence order**: Policy evaluation follows `deny > approve > redact > allow`. An allow rule cannot override a deny.
3. **Never retry a `deny` automatically**: If `flightgate` returns a JSON-RPC error with `action: "deny"` (or an approval timeout / explicit `deny`), stop and surface the reason to the user instead of re-sending the blocked call.
4. **Handle `approve` gates cleanly**: When a call pauses for local operator approval, share the approval id and wait for `flightgate approve <ID>` or `flightgate deny <ID>`. The default gate expires after 120s and then denies.
5. **Inspect before changing policy**: Use `flightgate explain` on the stored call. Do not guess a new rule from memory when the trace has `rule_evaluation`.

## Common Commands

- **Build binary**:
  ```bash
  go build -o ./bin/flightgate ./cmd/flightgate
  ```
- **Proxy**:
  ```bash
  flightgate proxy --policy testdata/policy.starter.yaml -- npx -y @modelcontextprotocol/server-filesystem /work
  ```
- **Shadow mode** (record the would-be decision, forward the original call):
  ```bash
  flightgate proxy --audit-only --policy testdata/policy.starter.yaml -- npx -y some-mcp-server
  ```
- **Explain the last deny**:
  ```bash
  flightgate explain --last-denied
  flightgate explain --last --json
  ```
- **Offline demo**:
  ```bash
  flightgate replay demo-incident --speed 0 --no-color
  flightgate explain --last-denied
  flightgate trace --session demo-incident
```
  `explain --last-denied` after the demo is the `delete_file /prod/users.db` denial. The velocity cap is the step before it.
- **Dry-run a policy**:
  ```bash
  flightgate policy test --policy testdata/policy.starter.yaml --tool shell --args '{"command":"rm -rf /"}'
  flightgate policy test --policy testdata/presets/read-only.yaml --old-policy testdata/policy.starter.yaml --trace calls.json
  ```
  Exit 0 is clean, exit 1 is a decision change or a `--fail-on-deny` / `--fail-on-approve` hit, exit 2 is bad YAML or a bad command.
- **Wrap and restore a client config**:
  ```bash
  flightgate wrap --all --policy testdata/policy.starter.yaml --config .cursor/mcp.json
  flightgate unwrap --config .cursor/mcp.json
  ```

## Response redaction

Use `on: response` when a secret or injected instruction can come back from the tool. `on` defaults to `request`.

```yaml
- id: redact-dotenv-result
  name: Mask .env tool results
  reason: A read of .env is masked before the agent sees the body.
  on: response
  action: redact
  match:
    method: tools/call
    tool: read_file
    arguments:
      path:
        regex: '(^|/)\.env(\..+)?$'
  redact:
    - path: $.result.content
      class: openai_api_key
      replacement: '***'
```

Presets live in `testdata/presets/`: `read-only.yaml`, `git-and-fs-guardrails.yaml`, and `secret-redaction.yaml`.

## Approval and explain

When a call is waiting, `flightgate explain <ID>` prints the full arguments and the command to approve or deny it. The approval id in that output is the one `flightgate approve` accepts. Do not invent a second evaluator. Replay and `policy test` only read or re-evaluate; they do not call the tool again.
