# CLAUDE.md: solomail

The map for an agent working here. What the tool does, how sync works and what is stored: `README.md`.

| Where | What |
|---|---|
| `src/` | the one binary: `sync.rs` (Gmail API), `imap.rs`, `store.rs` (SQLite), `search.rs`, `inbox.rs` (`inbox/alerts.rs`: production alerts and which are still open), `graph.rs` (people), `auth.rs` (mail authentication), `send.rs`, `act.rs` and `tidy.rs` (archive, trash, undo), `mcp.rs` (read-only tools) |
| `src/tests.rs` | unit tests: sync against a fake Gmail API, the write actions against a fake write API |
| `tests/` | the CLI and the MCP server end to end |
| `examples/clean_eval.rs` | body cleaning measured on real mail, data kept on the machine |
| `skills/solomail/`, `.claude-plugin/` | the Claude Code plugin |

Commands: `make help`; before a commit `make check` (fmt, clippy -D warnings, tests). Sending needs `--yes`;
the MCP tools only read: keep it so. Every file has a named place in `scripts/entropy.toml`;
`python3 scripts/entropy.py --check` runs in pre-commit and in the Stop gate (`.solo-verify`).
