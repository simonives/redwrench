---
name: verify
description: "Verify changes to redwrench with cargo test, rustfmt, clippy, and dispatch/argv safety checks. Skip for docs-only edits."
user-invocable: true
---

Verify changes end to end before reporting completion. Automated checks mirror `.github/workflows/ci.yml` (which runs inside a Fedora container).

## Automated checks (always run)

1. **Tests:** `cargo test --workspace --locked`
2. **Formatting:** `cargo fmt --check`
3. **Lint:** `cargo clippy --all-targets -- -D warnings`
4. **Safety rules check:** Confirm:
   - Every tool executes commands exclusively via `RedWrenchServer::dispatch` (`src/tools/mod.rs`), never `crate::executor::execute` directly.
   - Commands remain strictly argv (`Vec<String>`), never shell strings passed to `sh -c`.
   - New free-text parameters reaching spawned CLIs guard against flag injection (`--` separator for trailing positionals, validation for short-option values).
   - Any change to `src/policy/` includes corresponding tests.
   - `unsafe_code = "deny"` remains intact (no new `#[allow(unsafe_code)]` exceptions).

## Interactive checks (when UI/CLI changed or requested)

5. **CLI / MCP smoke check:** Exercise read-only tools (such as `list_capabilities`, `check_command`, `ip_addr`) against a non-destructive target or test harness. Never run destructive `dnf_remove` or `systemctl_control` calls against live hosts during verification.
6. **Try to break it:** Test flag-like inputs (`-h`, `--help`, `--version`, leading `-`) on any modified tool parameter and verify policy denials produce audit log entries.

## Reporting

7. **Report accurately:** State exactly which commands and checks ran, what passed or failed (with exact error text if any), and note any skipped interactive or Fedora-only checks in one line.
