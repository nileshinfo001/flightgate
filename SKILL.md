---
name: flightgate
description: Route MCP and AI agent tool calls through the FlightGate inline policy firewall, handle human-in-the-loop approval gates, and inspect or replay SQLite audit traces.
---

# FlightGate Skill

Use `flightgate` as an inline policy firewall and trace debugger when running or debugging Model Context Protocol (MCP) tool calls.

## Core Rules

1. **Wrap MCP / tool traffic through `flightgate proxy`**: Never bypass the policy proxy when a policy file is configured.
2. **Precedence order**: Policy evaluation follows `deny > approve > redact > allow`.
3. **Never retry a `deny` automatically**: If `flightgate` returns a JSON-RPC error with `action: "deny"` (or an approval timeout / explicit `deny`), stop and surface the reason to the user instead of re-sending the blocked call.
4. **Handle `approve` gates cleanly**: When a call pauses for local operator approval, share the `approval <ID>` details with the user and wait for explicit approval (`flightgate approve <ID>`) or denial (`flightgate deny <ID>`).

## Common Commands

- **Build binary**:
  ```bash
  go build -o ./bin/flightgate ./cmd/flightgate
