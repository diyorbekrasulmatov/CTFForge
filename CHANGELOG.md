# Changelog

Notable changes to CTFForge. Versions follow [Semantic Versioning](https://semver.org/).

## [0.2.0] - 2026-12-27

A maintenance release: clearer setup, honest tool status and a repeatable browser test of one full investigation. No new labs or tools, no database migration and no change to the default security policy.

### Fixed
- Tools that are installed but blocked by an unavailable sandbox are no longer shown as `MISSING`. Each tool now reports `READY`, `SANDBOX UNAVAILABLE`, `CHECK FAILED` or `NOT INSTALLED`, with the reason and a fix.
- The dashboard no longer says "sandboxed tools ready" based only on files on disk. It shows how many tools are installed and whether the sandbox works.
- The workspace explains why a tool cannot run instead of only disabling the Run button.
- The launcher prints the exact commands for a missing or outdated database, and refuses `--auth` when no account exists.
- `--data-dir` works with a new folder (`make db-init DATA_DIR=...`, `make admin DATA_DIR=...`) and with a relative path from another directory.
- `make admin` asks for the password twice and reports a short password without a traceback.
- Browser scripts no longer write to `docs/screenshots` by default.

### Added
- `last_succeeded_at` per tool: the latest job that really succeeded, limited to jobs the user may see.
- `make verify-browser` with a new upload-to-report workflow test, and a CI job that runs all browser checks.
- `make setup` checks Python, Node.js and npm before it changes anything.
- A [10-minute walkthrough](docs/WALKTHROUGH.md) with a synthetic file.

### Changed
- `./ctfforge --check` prints a readable summary. The previous JSON output is available with `--check --json`. It now exits with `2` when CTFForge can start but the sandbox is unavailable.
- API: `GET /tools` adds `state`, `state_detail` and `last_succeeded_at`. `GET /dashboard/summary` adds `sandbox_active` and `counts.tools_runnable`. Existing fields keep their meaning.
- CI uses `actions/checkout@v7`, `actions/setup-python@v7` and `actions/setup-node@v7`, which run on Node.js 24.

### Documentation
- Corrected the browser test requirements (Selenium, not Playwright), the CI triggers and the statement that archive parsing runs in isolated workers.
- New README screenshots. The introduction no longer suggests that all analysis runs in the sandbox: only the 11 external tools do.

## [0.1.0] - 2026-12-24

Initial public release.

[0.2.0]: https://github.com/diyorbekrasulmatov/CTFForge/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/diyorbekrasulmatov/CTFForge/releases/tag/v0.1.0
