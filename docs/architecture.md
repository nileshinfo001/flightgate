# FlightGate architecture

FlightGate is a local-first MCP policy firewall and replay debugger. One process sits on the client side of an MCP server, decides what may cross, and records the bytes it actually forwarded. There is no cloud control plane and no telemetry service.

This repository implements the free core: a Go static binary, SQLite traces, a YAML policy loader, and a stdio proxy. Pro is a separate module with no features yet. The free binary does not import it.

## Locked decisions

| Topic | Decision |
| --- | --- |
| Runtime | Go. SQLite via `modernc.org/sqlite` (pure Go, no CGO). YAML via `gopkg.in/yaml.v3`. Regex is RE2. |
| Process | One FlightGate process per MCP server, spawned from the client's MCP config. Processes share `~/.flightgate/flightgate.db`. |
| Replay | Playback only. Recorded responses are returned with the live JSON-RPC id rewritten. Live tools are not called again. |
| Unmatched tools | Allow. Malformed JSON-RPC is denied and not forwarded. |
| Precedence | Most severe matching rule wins: deny, then approve, then redact, then allow. Every match is stored. File order is audit order. |
| Secrets | High-precision detectors edit the forwarded payload and the stored copy. The database does not keep the original secret. |
| Exceptions | An allow rule cannot override a deny. The exclusion belongs inside the deny match. |

Severity numbers are allow 10, redact 20, approve 30, deny 40. When the gate forwards, redact operations from every matching rule still edit the payload. A deny forwards nothing. Built-in secret scanning still rewrites the copy that is stored for a denied call, so a token inside a blocked command is not written to disk.

## Layout

```text
flightgate/
  go.mod                         module github.com/nileshmishra/flightgate
  go.work                        root module plus pro/
  cmd/flightgate/                free CLI
  core/
    protocol/                    JSON-RPC parse, canonical fingerprint, error frames
    redact/                      detectors and JSON-path replacement
    policy/                      YAML loader and severity evaluator
    trace/                       SQLite, migrations, append/read
    transport/                   stdio frames and HTTP origin checks
    replay/                      seq playback and id rewrite
    proxy/                       the pipeline
    spi/                         Extension.Tighten, the only Pro import
  testdata/policy.starter.yaml
  wrappers/                      example mcp.json launch lines
  pro/                           separate module github.com/nileshmishra/flightgate-pro
```

Import direction:

- `protocol` imports nothing internal.
- `redact` imports nothing internal.
- `policy` imports `redact`.
- `trace` imports nothing internal.
- `transport` imports nothing internal.
- `replay` imports `protocol` and `trace`.
- `spi` imports `policy`.
- `proxy` wires the rest.
- `cmd/flightgate` imports core packages and does not import `pro`.

`go test` walks `core/` and `cmd/flightgate` and fails if a source file names the Pro module. Pro's `Extensions()` returns nil until a paid feature is added. An extension may raise severity. `spi.Apply` ignores a result that would lower it, and it keeps core redact operations and secret classes.

Unknown policy keys fail at load. A field such as `rate` is rejected instead of being ignored. Velocity caps are a core rule field named `velocity`.

## Pipeline

```text
client stdin
  -> read one newline-delimited JSON frame
  -> parse JSON-RPC
  -> correlate id with an in-flight exchange
  -> evaluate policy, then spi.Tighten
  -> secret-scan and apply path redacts
  -> commit the event to SQLite
  -> forward, wait for approval, or write a local JSON-RPC error
```

The commit happens before the forward. A killed proxy still shows the call that was about to run.

Proxy mode writes protocol frames to stdout and nothing else. Logs go to stderr. Child stderr is passed through a best-effort secret scan and then to FlightGate's stderr. It is not inserted into SQLite. Tool failures already arrive as JSON-RPC.

Streamable HTTP is the other client transport. It is another reader and writer of the same frames, not a second policy engine. The session row's `transport` column is `stdio` or `streamable-http`.

`flightgate proxy --transport http` listens on a loopback address (default `127.0.0.1:8080`) and serves one endpoint (default `/mcp`). The upstream server is still the stdio child after `--`. POST submits one JSON-RPC message. A notification or a client response returns `202 Accepted` with an empty body. A request returns `application/json`, or `text/event-stream` when the client accepts only SSE. GET opens that SSE stream for server-initiated messages. `--sse=false` makes GET return `405`. DELETE ends the MCP session.

A non-loopback bind is rejected. A present `Origin` must be `http` or `https` on `localhost`, `127.0.0.1`, or `::1`; anything else is `403`, which stops a DNS-rebinding page from calling the listener. An absent Origin is accepted so curl and MCP clients keep working. `Mcp-Session-Id` is the trace session id. It is returned on `initialize` and required after that. A missing id is `400`, an unknown id is `404`, and a second `initialize` while a session is open is `409`. Deny, approve, redact, secret scanning, and the SQLite append all run in the same step stdio uses, before any byte is forwarded. Playback reads that log unchanged.

### Correlation

Two maps stay in memory, one for client-originated requests and one for server-originated requests (`sampling/createMessage`, `roots/list`, elicitation). A client id `1` and a server id `1` can both be open. The map holds only outstanding calls, so a reused id is safe after the response. The stored id keeps its JSON form, so numeric `1` and string `"1"` do not collide.

Notifications have no id. `notifications/progress` and `notifications/cancelled` set `parent_exchange_id` when their progress token or `requestId` matches an open call.

A response with no in-flight request is stored and still forwarded. Playback stops with a divergence error when the next client request fingerprint does not match the next recorded client request.

### Local errors

Denied calls and failed approvals are not forwarded. When the request has an id, FlightGate writes a JSON-RPC error to the side that sent it:

| Code | Meaning |
| --- | --- |
| -32001 | Policy deny |
| -32002 | Approval denied or timed out |
| -32003 | Reserved for a policy-engine fault |

The `error.data.flightgate` object carries `action`, `rule_id`, and `reason`. Notifications that are denied are dropped, because a notification has no id to answer.

### Approval

`action: approve` inserts a row in `approvals` and waits. A `hook.command` runs with the redacted subject on stdin: exit 0 approves, any other exit denies, and the timeout becomes `on_timeout`. Without a hook, the proxy polls the row until `flightgate approve ID` or `flightgate deny ID` resolves it, or until `timeout_ms`. The MCP client is not the approval UI. It is blocked on stdio waiting for the tool result.

Several approve rules that match the same call use the shortest timeout. If any of them times out to deny, the timeout action is deny.

### Handshake

`initialize` is forwarded under the defaults before the server name is known. The session row is filled in when the client request and the server result arrive.

## SQLite

The executable schema is `core/trace/migrations/0001_init.sql`. Open applies it once and sets `PRAGMA user_version = 1`. A second open is a no-op. Applied migration files are not edited; a later change is a new file.

Pragmas on the single connection: `journal_mode=WAL`, `synchronous=NORMAL`, `foreign_keys=ON`, `busy_timeout=5000`. The file is created mode `0600` and the directory mode `0700`. Several processes may append to one file. A session is owned by one process, and `seq` is allocated in that process.

Replay order is `(session_id, seq)`. `ts` and `mono_ns` are for humans. `replay_fidelity` is `wire`: the stored payload is the forwarded JSON after redaction. Bodies larger than 256 KiB go to `blobs`, keyed by SHA-256. There is no column for the original secret.

### sessions

One row per proxy run. `policy_hash` is the SHA-256 of the policy file bytes and is pinned for the session. Playback does not re-evaluate today's file. `upstream_args_redacted` is a JSON array of the child argv after secret scanning. Environment values are not stored.

### events

Append-only log.

| Column | Role |
| --- | --- |
| session_id, seq | Playback cursor. seq starts at 1. |
| direction | `c2s`, `s2c`, or `local` for a synthetic error |
| kind | `request`, `response`, `notification`, or `error` |
| jsonrpc_id, jsonrpc_id_type | Id text, plus `number`, `string`, or `null` |
| method, tool_name, resource_uri | Filters without parsing JSON |
| exchange_id, parent_exchange_id | Request, response, and local error share an exchange |
| progress_token | Joins progress notifications to the parent call |
| payload_inline, payload_blob_sha256 | Forwarded JSON, or the secret-scanned body of a denied request |
| payload_sha256, fingerprint | Hash of the stored bytes, and hash of canonical method+params for the original request |
| redaction_count, is_error, error_code, error_message | Inspection without a JSON parse |
| decision, decision_rule_id, decision_reason | Winning gate. The rule id is the first winner in file order. |

`fingerprint` is computed from the request before redaction, so a later playback can match the client's original call. It is a hash, not the secret. The payload itself is redacted.

### decisions, redactions, approvals, blobs

`decisions` has one row per matching rule, plus a default row when a gated method (`tools/call`, `resources/read`, `prompts/get`, `sampling/createMessage`) matches nothing. `is_winner` marks the winning severity. `applies_to_wire` marks redact rules that edited a forwarded payload. Built-in detector hits add a `rule_source=builtin_secret` row.

`redactions` stores the JSON path, detector class, replacement, and source (`rule:<id>` or `builtin:<class>`).

`approvals` is the local gate. `resolution` is null until `approved`, `denied`, or `timeout`.

`blobs` holds large payloads. `schema_migrations` records version 1.

Indexes: unique `(session_id, seq)`; `exchange_id`; `(session_id, method)`; partial indexes on errors and tool names; decisions and redactions by session and seq; sessions by `started_at`.

## Policy

`version: 1` is required. Duplicate rule ids, a missing `reason`, an empty `match`, and unknown keys fail startup. `flightgate policy check` loads the file and prints the hash.

Match fields are AND. One `any` list is OR, and it does not nest. A scalar tool name means `{eq}`. A matcher has exactly one of `eq`, `glob`, `regex`, `in`, `exists`, `contains`, or `not`. Glob is Go `path.Match` (`*` and `?`, no brace expansion). Regex is RE2.

Phases are `request`, `response`, and `both`. Responses are matched with the method and tool name of the in-flight request.

`defaults.on_match_miss` keys are `tools_call`, `resources_read`, `prompts_get`, `sampling`, and `other`. Omitted keys stay allow. `on_invalid_message` is `deny` or `allow` (default deny). `secret_scan.scope` accepts only `trace_and_wire`. Detector classes are `aws_access_key`, `github_pat`, `slack_token`, `private_key`, `jwt`, and `bearer_token`.

JSON paths are `$.a.b`, `$.a[0]`, and `$.a.*`. On a tool call, `$.arguments` and `$.uri` are resolved under `params`, which is where MCP puts them.

`action: redact` requires a non-empty `redact` list. `action: approve` defaults to a 120 second timeout that denies. A `hook` is a direct exec, not a shell.

The starter file is `testdata/policy.starter.yaml`. It blocks shell tools except a command that is exactly `git status`, blocks `.env` reads, waits for approval on `delete_file`, `git_push`, and `gh_pr_merge`, and replaces `arguments.token` on `github_*` tools. Shell regexes are bypassable. The real control is the tool-name deny. The `git status` exception is only the anchored pattern in that rule.

Gated methods that match nothing record a default allow (or whatever `on_match_miss` says). Other methods, including `ping` and progress notifications, are forwarded and secret-scanned without a default decision row unless a rule matches.

## Replay

`replay.Player.ResponseFor` walks events in `seq` order, expects the next client request to carry the same method+params fingerprint, and returns the recorded response or local error with the live id written in. A mismatch returns a divergence error. `flightgate replay --session ID` prints the cassette. It does not re-execute tools.

## CLI

```text
flightgate proxy --policy policy.yaml [--db PATH] [--transport stdio|http] [--listen 127.0.0.1:8080] [--path /mcp] [--sse] -- server-command [args...]
flightgate policy check --policy policy.yaml
flightgate approve [--db PATH] ID
flightgate deny [--db PATH] ID
flightgate trace list [--db PATH]
flightgate trace show --session ID [--db PATH]
flightgate replay --session ID [--db PATH]
```

The default database is `~/.flightgate/flightgate.db`.

Example launch, also under `wrappers/`:

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "flightgate",
      "args": ["proxy", "--policy", "/absolute/path/policy.yaml", "--", "npx", "-y", "@modelcontextprotocol/server-filesystem", "/work"]
    }
  }
}
```

## Pro seam

`pro/` is its own Go module, joined by `go.work` while it lives in this repo, with a `replace` back to the root module. It may import `core/spi` only. Future Pro work (offline ed25519 license check, signed audit export, CI gate) registers through `Tighten` or reads an existing trace. It does not grow a second evaluator. The free binary already enforces local velocity windows.

## Trade-offs

- **Static binary vs CGO SQLite.** `modernc.org/sqlite` keeps `CGO_ENABLED=0` builds reproducible. It is slower than the C library and is enough for human-paced tool calls.
- **Severity vs first-match.** A matching deny always wins, including when an allow rule matches the same call. Exceptions are written as `not` inside the deny. That is harder to read and harder to punch a hole through by accident.
- **Wire redaction vs trace-only redaction.** Detectors change what the tool sees. The class list stays narrow so an ordinary sentence is left alone. A GitHub token in an argument will not arrive at the server, and the stored session can be replayed without the token.
- **Fingerprint vs stored body.** Playback matches the client's original request. The cassette returns the redacted response the client already saw.
- **Commit before forward.** The interesting row survives a crash. A crash after the commit and before the write looks like a call that was not answered.
- **Shared database.** WAL and `busy_timeout` let one file serve many servers. A session id is not shared across processes.
- **Stderr scanning.** Child stderr is scanned per `Write`, so a token split across writes can slip through. JSON-RPC payloads are scanned as whole messages.
- **Approval hook.** The hook sees the redacted subject only. It is a local process, not a cloud callback.
