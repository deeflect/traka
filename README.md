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
  <strong>Receipts for your coding agents.</strong><br>
  It read <code>src/main.rs</code> 41 times. We counted. Locally.<br>
  <sub>Single Rust binary · SQLite WAL · &lt;4 ms hooks · APFS compression · Keychain-encrypted prompts · MIT</sub>
</p>

<p align="center">
  <img src="assets/og-home.png" alt="traka — Receipts for your coding agents" width="100%">
</p>

Your coding agent doesn't send you an itemised bill. It burns a million tokens, busts the KV cache three times, hits the same guardrail seven times and waits four minutes for a permission prompt nobody saw. Then it tells you the task went great.

**traka** is the receipt. It's one Rust binary that reads the transcripts, hooks, and OTLP logs Claude Code, Codex CLI, Antigravity, T3 Code and [`nope`](https://github.com/deeflect/nope) already write, and stores them in one local SQLite WAL file. Nothing leaves your machine. Prompt history is encrypted with the macOS Keychain, and old transcripts get losslessly APFS-compressed so the evidence takes up less disk.

---

## Itemised

Every token, cache bust, tool error, and re-read — per harness, per session, week over week.

```sh
traka sync                              # incrementally index transcripts, T3, nope & logs
traka stats --days 7                    # 7d vs prior 7d scorecard (per harness + total)
traka report --days 30                  # cache hits/busts, prompt tax, tool bloat, dup reads
traka prompts --repeats --days 30       # encrypted prompt search & repeated-prompt clustering
traka sql "SELECT harness, COUNT(*) FROM sessions GROUP BY 1"
```

## Caught red-handed

The friction report ranks where agents actually waste time and tokens — without touching your Keychain.

```sh
traka friction --days 7 --limit 10      # nope blocks, failing/slow tools, dup reads, compactions, stalls
traka retro --days 30                   # depth cliff, after-interrupt burn, permission waits
traka doctor                            # binary, DB, OTLP listener, LaunchAgents & hook wiring
```

| Command | What it catches |
| :--- | :--- |
| `traka stats` | Period-over-period deltas (sessions, turns, cache hit %, cache busts, tool errors, `nope` denies, compactions, T3 delegations) |
| `traka friction` | Top `nope` guardrail blocks, failing/slow tools, duplicate file reads, project auto-compaction hotspots, turn-depth cliff, permission stalls |
| `traka report` | Cache bust breakdown, static prompt tax, worst sessions by cache-write burn |
| `traka prompts` | ChaCha20-Poly1305 Keychain-encrypted prompt history with secret scrubbing before encryption |
| `traka compress` | Lossless macOS APFS `UF_COMPRESSED` in-place compression for transcripts & closed provider logs (>14d) — still 100% readable in place |
| `traka hook` | `<4 ms` non-blocking live hook collector (`PreToolUse`, `PostToolUse`, `PermissionRequest`, `Stop`) |
| `traka otel-listen` | Loopback-only (`127.0.0.1:4318`) OTLP HTTP/JSON receiver with periodic WAL checkpointing |
| `traka proxy` | Opt-in local HTTP/1.1 reverse proxy for byte-level KV cache prefix-diff forensics |
| `traka doctor` | Read-only health check across binary, DB permissions (`0600`), schema version, collectors, and harness configs |

All report commands (`stats`, `friction`, `report`, `prompts`, `retro`, `doctor`, `sql`) support `--json`.

---

## No refunds

Install, wire background collectors, or remove the one directory `traka` touches.

### Build & install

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

### Privacy & data layout

- **100% local:** OTLP binds strictly to `127.0.0.1:4318`; zero outbound telemetry.
- **Encrypted prompts:** Prompt text is scrubbed for API keys/JWTs/PEMs/URL creds and encrypted with ChaCha20-Poly1305 keyed in macOS Keychain (`dev.traka` / `prompt-history-key`, override via `TRAKA_KEYCHAIN_SERVICE`).
- **One directory:** Everything lives in `~/.local/share/traka/` (`0700` dir, `0600` `trace.db`). Uninstall by unloading the LaunchAgents and deleting `~/.local/bin/traka` and `~/.local/share/traka/`.

## License

[MIT](LICENSE)
