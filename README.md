<p align="center">
  <a href="https://github.com/deeflect/traka">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="assets/logo-lockup-dark.svg">
      <source media="(prefers-color-scheme: light)" srcset="assets/logo-lockup-light.svg">
      <img alt="traka" src="assets/logo-lockup-light.svg" height="44">
    </picture>
  </a>
</p>

<p align="center">
  <strong>Telemetry for coding agents — one Rust binary, every lap logged.</strong><br>
  Single Rust binary · SQLite WAL · &lt;4 ms hooks · APFS compression · Keychain-encrypted prompts · MIT
</p>

<p align="center">
  <img src="assets/og-home.png" alt="traka — Telemetry for coding agents" width="100%">
</p>

**traka** is a single-binary Rust CLI that indexes the transcripts, hooks, OTLP logs, and guardrail decisions already written by Claude Code, Codex CLI, Antigravity, T3 Code, and [`nope`](https://github.com/deeflect/nope) into one local SQLite WAL database. It shows where tokens go, which files get re-read 40 times, what busts your KV cache, and where agents hit guardrail or permission walls. Nothing leaves your machine.

---

## Commands

```sh
traka sync                              # incrementally index transcripts, T3, nope & logs
traka stats --days 7                    # 7d vs prior 7d scorecard (per harness + total)
traka friction --days 7 --limit 10      # nope blocks, failing/slow tools, dup reads, compactions, stalls
traka report --days 30                  # cache hits/busts, prompt tax, tool bloat, worst sessions
traka retro --days 30                   # depth cliff, after-interrupt burn, permission waits
traka prompts --repeats --days 30       # encrypted prompt search & repeated-prompt clustering
traka doctor                            # binary, DB, OTLP listener, LaunchAgents & hook wiring
traka sql "SELECT harness, COUNT(*) FROM sessions GROUP BY 1"
```

| Command | What it covers |
| :--- | :--- |
| `traka stats` | Period-over-period deltas across sessions, turns, cache hit %, cache busts, tool errors, `nope` denies, compactions, and T3 delegations |
| `traka friction` | Ranked friction radar: `nope` guardrail blocks, failing/slow tools, duplicate file reads, project auto-compaction hotspots, turn-depth cliff, permission stalls |
| `traka report` | Cache bust breakdown, static prompt tax, tool bloat, duplicate reads, worst sessions |
| `traka retro` | Prompt & permission friction retrospective, depth cliff, and after-interrupt burn |
| `traka prompts` | ChaCha20-Poly1305 Keychain-encrypted prompt history with secret scrubbing before encryption |
| `traka compress` | Lossless macOS APFS `UF_COMPRESSED` in-place compression for old transcripts & closed provider logs (>14d) — still 100% readable in place |
| `traka hook` | `<4 ms` non-blocking live hook collector (`PreToolUse`, `PostToolUse`, `PermissionRequest`, `Stop`) |
| `traka otel-listen` | Loopback-only (`127.0.0.1:4318`) OTLP HTTP/JSON receiver with periodic WAL checkpointing |
| `traka proxy` | Opt-in local HTTP/1.1 reverse proxy for byte-level KV cache prefix-diff forensics |
| `traka doctor` | Read-only health check across binary, DB permissions (`0600`), schema version, collectors, and harness configs |

All report commands (`stats`, `friction`, `report`, `prompts`, `retro`, `doctor`, `sql`) support `--json`.

---

## Install

Requires Rust 1.80+ (macOS recommended for APFS compression & Keychain prompt encryption).

```sh
cargo build --release
install -m 755 target/release/traka ~/.local/bin/traka
traka sync
traka doctor
```

### Background collectors (macOS launchd)

Templates live in [`launchd/`](launchd/) for the loopback OTLP listener (`127.0.0.1:4318`), 15-minute incremental sync, and weekly lossless APFS compression:

```sh
for f in otel sync compress; do
  sed "s|__HOME__|$HOME|g" "launchd/dev.traka.$f.plist" > "$HOME/Library/LaunchAgents/dev.traka.$f.plist"
  launchctl bootstrap "gui/$(id -u)" "$HOME/Library/LaunchAgents/dev.traka.$f.plist"
done
```

Print OTLP environment / config snippets for Claude Code and Codex:

```sh
traka otel-env
```

---

## Privacy & storage

- **100% local:** OTLP binds strictly to `127.0.0.1:4318`; zero outbound network telemetry.
- **Encrypted prompts:** Prompt text is scrubbed for API keys, JWTs, PEM blocks, and URL credentials, then encrypted with ChaCha20-Poly1305 keyed in macOS Keychain (`dev.traka` / `prompt-history-key`, override via `TRAKA_KEYCHAIN_SERVICE`). `stats`, `friction`, and `doctor` never touch the Keychain.
- **One directory:** Everything lives in `~/.local/share/traka/` (`0700` dir, `0600` `trace.db`). Uninstall by unloading the LaunchAgents and deleting `~/.local/bin/traka` and `~/.local/share/traka/`.

## License

[MIT](LICENSE)
