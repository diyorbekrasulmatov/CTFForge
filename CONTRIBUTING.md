# Contributing

1. Set up with `make setup`.
2. Make a focused change and add a test for it.
3. Run `make test` and `make lint`. If you changed the interface, also run `make verify-browser` ([prerequisites](docs/TESTING.md#browser-checks)).
4. Open a pull request that explains what changed and why.

## Rules

- External programs run only through `backend/runner/executor.py`, with `shell=False` and typed parameters. No free-form arguments.
- Never commit `.env`, databases, real flags or credentials. Use made-up test data.
- Tests must not contact external targets.
- Use Conventional Commit messages (`feat:`, `fix:`, `docs:`).
