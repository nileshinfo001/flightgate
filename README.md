# FlightGate

FlightGate is an inline policy firewall and deterministic replay debugger for MCP and AI agent tool calls. It enforces policy-as-code rules, secret redaction, velocity caps, and human approvals before risky actions run, while recording signed audit traces for safe replay and debugging—giving teams real-time containment without slowing local dev.

## Key Features (v0.1.0)

- **Inline Policy Engine (`deny > approve > redact > allow`)**: Block dangerous commands/paths, gate high-risk actions (`git_push`, `delete_file`, `gh_pr_merge`) on operator approval, redact sensitive arguments/tokens before upstream execution, and allow safe calls through.
- **Dual Transport Support**: Runs over `stdio` (default) and `Streamable HTTP` (`POST`, `GET`/SSE, `DELETE`).
- **SQLite WAL Trace & Replay**: Persists session history, policy decisions, and wire events in SQLite (`~/.flightgate/flightgate.db`) for deterministic inspection and replay.
- **Operator Controls**: Resolve paused approvals from the CLI with `flightgate approve <ID>` or `flightgate deny <ID>`.

## Quick Start

### Build

```bash
go build -o ./bin/flightgate ./cmd/flightgate
