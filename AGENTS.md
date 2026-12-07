# AGENTS.md — NeverTwice repository

Rules for any AI agent (any client, any model) working **on this repository**.

1. **Zero personal data.** `nevertwice/`, `nevertwice/rulepacks/`, `docs/`, `examples/`, `tests/` must not contain personal absolute paths,
   user names, internal hosts, accounts or tokens. Personal configs live outside the repo.
2. **Every rule ships its disproof.** New or changed rules need `counterexamples` + `negatives`; never weaken a negative to make a test pass.
3. **Adapters never over-grant.** Neutral output = the client's no-decision form, never an explicit allow. Document the contract source.
4. **Fail open.** Hook paths must not raise to the client.
5. **Done means evidence.** Before reporting done, run and quote the exit codes of:
   ```
   python ntw.py selftest
   python -m unittest discover tests
   ```
6. Do not `git push` or tag without the maintainer's explicit go-ahead.
