# Instructions for coding agents

You are helping someone contribute to Oxidair, a daemon that lets a
UniFi controller manage an OpenWrt access point. The rules for people are in
[CONTRIBUTING.md](CONTRIBUTING.md). Read it first. This file adds what an
agent tends to get wrong.

## Before you propose a commit

Run the checks from CONTRIBUTING.md. All must be clean.

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
python3 tools/check-docs.py
```

- The files in `testdata/golden` are recorded results. Never change an
  expected result just to make a test pass.
- Follow the workspace lints in `Cargo.toml`. Check bounds, conversions
  and arithmetic. Use `get`, `try_from` and checked arithmetic on input.
  Keep `unwrap`, `expect`, panics and unchecked indexing out of production
  code. Use [`ignore`](crates/base/src/error.rs) for a deliberately ignored result.
- Use `#[expect(..., reason = "...")]` on the smallest item, with a reason
  that explains why it is safe. No blanket exceptions. Use `unsafe` only
  for a system call with no safe alternative, one call per block, with
  a `// SAFETY:` comment and a safe interface.
- Keep the change to the one topic you were asked for. No drive-by refactors,
  no reformatting of lines you did not change, no new dependencies.
- Rebase on `main`. Do not merge `main` into the branch.
- Do not change the version number. Releases are made by the maintainer.

## Text you write

- Commit message: `area: What changed` (areas: `openwrt`, `translate`, `oxidair`,
  `inform`, `packaging`, `README`, `docs`), then a short body that says what
  was wrong and what the change does.
- Pull request: Follow "How to write it up" in CONTRIBUTING.md and fill in the
  template. No summary of the diff file by file.
- State only what was run. If your user tested it on a device, ask which
  device, OpenWrt version and controller version, and write that down. If
  nothing ran on real hardware, say so in those words.
- Before you report a setup fault (no adoption, no radios, a missing feature),
  have `oxidair -doctor` run on the AP and fix what it marks `FAIL`. Put the output
  of `oxidair -doctor -anon` in the report. It only reads.
- A new row in the README's "Tested devices" table needs all six cells. Ask
  your user for the ones you do not know. Do not guess a version. Without a
  code change, the device report form under "New issue" takes the same facts.

## Never

- Never put real MAC or IP addresses, SSIDs, passphrases, keys or host names
  into code, tests, logs or dumps. Use `02:00:00:00:00:xx` and `192.0.2.x`.
- Never weaken a safety check to make a test pass: The rollback timer, the
  health check after an apply, and the refusal of firmware upgrades are there
  to keep an AP reachable.
- Never break a rule of the security model in `docs/internals.md`: Text from
  the controller is data until it is checked, nothing root runs lives in
  `/tmp`, and after adoption only the AP's own key counts.
- Never open a public issue or pull request for a security hole. Tell your
  user to report it in private (`SECURITY.md`).
- Never write to a UniFi controller from a test or a tool. The daemon talks
  to it as a device only.
