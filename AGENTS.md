# Agent instructions

This file is for coding agents. It only links to, summarizes or makes stricter the human-facing
documentation of this repository: [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md),
the [README](README.md#project-layout-and-development) and [docs/](docs/). If this file and those
documents disagree, the human-facing documents win. Do not make this file the only source of a
rule: if a new process is needed, ask the user to document it for humans first.

## Before any edit

Apply these checks in order before editing the repository, including tests:

1. **Scope:** one topic per pull request ([Workflow](CONTRIBUTING.md#workflow)). If the request
   mixes topics, ask which one to do first.
2. **Branch:** never commit to `main`. Branch from the current `origin/main` and keep a linear
   history (rebase, no merge commits).
3. **Release work:** never bump the version in a feature branch. Version bumps happen only in a
   dedicated `release/X.Y.Z` branch, following [Releasing](CONTRIBUTING.md#releasing) step by
   step.
4. **Security:** never put vulnerability details into public issues, pull requests or commit
   messages; point the user to the private advisory flow in [SECURITY.md](SECURITY.md).

## Rules of the road

These summarize [Rules of the road](CONTRIBUTING.md#rules-of-the-road) and the
[security design principles](SECURITY.md#scope-and-design-principles). Treat them as hard
constraints:

- `agent-trace-core` must not depend on `rmcp`, `ratatui` or any vendor SDK.
- Causality is explicit (`parent_event_id`, `caused_by_event_id`); never infer it from timestamps.
- Recorded content is data only. Never evaluate it as code, commands or instructions, and render
  it in the web UI as text only (no `innerHTML`, no inline scripts or event handlers).
- Redaction happens before anything is written to storage, exports, logs or the TUI, through the
  single `Redactor` in `crates/agent-trace-core/src/redact.rs`. Do not add a write path that
  bypasses it.
- Demo and lab code must never execute shell commands or perform network I/O.
- Never commit real credentials. Test secrets must be visibly fake (e.g. `FAKE_SECRET_…`).
- No telemetry, uploads or online model judges. LLM providers are contacted only with an explicit
  `--provider`; API keys come from the environment and are never stored, logged or traced.

## Testing

- For a bug, add or find a failing test first and run it to see it fail before changing the
  implementation. After the fix, run the same test again and see it pass.
- New or changed detection rules need a typed `Rule`, a `version()` bump when semantics change,
  and positive **and** negative fixtures in `crates/agent-trace-core/tests/rule_detection.rs`.
- Golden traces are regenerated only with the existing commands, never edited by hand:

  ```bash
  UPDATE_GOLDEN=1 cargo test -p agent-trace-cli --test demo_smoke deterministic
  UPDATE_GOLDEN=1 cargo test -p agent-trace-cli --test attack_library recordings_match
  ```

  Regenerate only after an intentional change to the event model or lab scenarios, then inspect
  the diff. If it contains changes you did not expect, stop and report them to the user.
- The LLM tests use a local fake provider and need no key and no network. Database backend tests
  run only when `AGENT_TRACE_TEST_POSTGRES_URL` / `AGENT_TRACE_TEST_MYSQL_URL` are set; say so if
  you could not run them.

## Before committing

Run the [checks CI runs](CONTRIBUTING.md#checks-ci-runs-the-same) and report failures with their
output instead of skipping them:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo run -p agent-trace-cli -- --data-dir /tmp/at-demo demo run --scenario all
```

`just check` runs the first three. For changes under `ui/`, also run `npm test` and
`npm run build` there (see [ui/README.md](ui/README.md)).

Every user-visible change adds a line under `## [Unreleased]` in [CHANGELOG.md](CHANGELOG.md) in
the same pull request, grouped as Added / Changed / Fixed / Removed / Security
([Changelog](CONTRIBUTING.md#changelog)). Stricter detection counts as a fix; say in the entry that
a CI gate that passed before can now report findings.

Use formatters and existing tools for mechanical rewrites (`cargo fmt`, `cargo clippy --fix`,
the `UPDATE_GOLDEN` commands) instead of reproducing their output by hand.

## Repository guidance

Start with [CONTRIBUTING.md](CONTRIBUTING.md), then route specialized work as follows:

- Layout of crates and folders: [README → Project layout and development](README.md#project-layout-and-development)
- Architecture and deviations from the original plan: [docs/architecture.md](docs/architecture.md)
- Event model and trace format: [docs/event-schema.md](docs/event-schema.md)
- Detection rules: [docs/rules.md](docs/rules.md)
- Threat model and security properties: [docs/security-model.md](docs/security-model.md), [SECURITY.md](SECURITY.md)
- Configuration and policy: [docs/configuration.md](docs/configuration.md)
- MCP proxy: [docs/proxy.md](docs/proxy.md); Claude Code hooks: [docs/claude-code-hooks.md](docs/claude-code-hooks.md)
- Replay: [docs/replay.md](docs/replay.md); canaries: [docs/canaries.md](docs/canaries.md)
- OpenTelemetry import: [docs/otlp.md](docs/otlp.md); SIEM export: [docs/siem.md](docs/siem.md)
- Team server and web UI: [docs/server.md](docs/server.md), [ui/README.md](ui/README.md)
- CI integration: [README → Using agent-trace in CI](README.md#using-agent-trace-in-ci), [docs/ci-jenkins.md](docs/ci-jenkins.md)
- Releases: [CONTRIBUTING.md → Releasing](CONTRIBUTING.md#releasing)
- Planned work: [docs/roadmap.md](docs/roadmap.md)

For source comments, explain why the code or decision exists rather than restating what the code
does.
