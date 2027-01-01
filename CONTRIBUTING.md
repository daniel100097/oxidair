# Contributing

Issues and pull requests are welcome. A report from a router that is not in the
[list](README.md#tested-devices) yet helps as much as code.

## Before you send code

Run these checks at the top of the tree on Linux. Use Rust with rustfmt
and Clippy, and Python 3.9 or later for the documentation check.

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
python3 tools/check-docs.py
```

- One topic per pull request, rebased on `main`, no merge commits.
- Add a test for what you fix. Most of the code is tested with text captured
  from a real AP, so a new case is usually a few lines.
- No secrets and no personal data in code, tests, logs or dumps: No real MAC
  or IP addresses, SSIDs, passphrases or keys.
- Change `docs/internals.md` when the behaviour it describes changes.
- Keep to the security model at the top of `docs/internals.md`. Code that
  handles text from the controller, writes files as root or opens a
  listener comes with a test for the hostile case, and a parser with one for
  [damaged input](docs/internals.md#damaged-input).

GitHub runs the same four checks on each push and pull request
(`.github/workflows/ci.yml`).

The workspace tests compare the program with [recorded results](docs/internals.md#recorded-results)
in `testdata/golden/`. Explain a difference before you change an expected result.

### Build it

`cargo build --locked --bin oxidair` makes `target/debug/oxidair` for your own
computer. The build image uses Rust 1.101.0. Remote mode (`-ap host:port`) also needs the
OpenSSH client on the host. For binaries and packages for a router see
[Packages for OpenWrt](docs/packaging.md#cross-compile-the-static-binaries).

| Path | What |
|---|---|
| `crates/oxidair/src/` | The daemon and its main loop |
| `crates/oxidair/src/bin/` | Development helpers. `owprobe` prints the inform fields over SSH, `owplan` prints the UCI plan for a saved system_cfg and `owctl` runs one AP action |
| `crates/` | Protocol (`inform`, `device`, `discovery`), AP (`openwrt`, `ftrelay`, `netcheck`), settings (`translate`), model catalogue (`models`), read-only UniFi API (`unifiapi`), HTTP (`http`) and shared code (`base`) |
| `packaging/` | Files installed on the AP, installer and OpenWrt package Makefile |
| `tools/` | Builds, packages, tests, model catalogue generator and a small SNMP test client |
| `testdata/golden/` | Inputs and expected results from the Go version |
| `docs/` | [Guide](docs/guide.md), [setup](docs/setup.md), [features](docs/features.md), [internals](docs/internals.md), [packaging](docs/packaging.md) and more |

### Rust on the AP

A panic stops the daemon in a release build. Check input lengths, use `get` for
indexing, check arithmetic and use `try_from` for narrowing conversions.
Bound reads and queues. Use enums for a fixed choice and give mutable
state an owner. Avoid `unwrap` and `expect` outside tests. Use
[`ignore`](crates/base/src/error.rs) only when a failure does not matter.

The lint settings are in `Cargo.toml`. For a justified exception, put
`#[expect(..., reason = "...")]` on the smallest item that needs it.
Keep `unsafe` behind a safe interface. Use one system call per block and
explain why it is safe in a `// SAFETY:` comment.

## How to write it up

Short and factual, in the commit message and in the pull request:

1. What was wrong and why it matters, in one or two sentences.
2. What changed, one fact per bullet, with the exact option, key or function.
3. How it was tested: Which device, OpenWrt version and controller version,
   and what you did. Say what you did not test.

If a change restarts the Wi-Fi or changes what an AP does after an upgrade,
say so. It goes into the release notes.

## Reporting a device

Tested Oxidair on a device that is not in the [README's table](README.md#tested-devices)?
Fill in the device report form under "New issue"
and the row is written for you. Or add the row yourself in a pull request,
with all six cells:

```md
| [Device name](link to its OpenWrt page) | SoC (`driver`), Wi-Fi generation | OpenWrt version | UniFi model (`CODE`) | Network version on which console | By [@you](https://github.com/you): What you tested |
```

- **Adopted as**: The model you set with `-model` (UCI `model`), for example
  UAP-AC-Pro (`U7PG2`).
- **UniFi**: The Network application's version and the console it runs on,
  for example "Network 10.6.109 on a UCG Ultra".
- **Tested**: Only what you ran yourself, and what did not work.

## Reporting a problem

A security hole is reported in private, not as an issue: See `SECURITY.md`.

Say which device, OpenWrt version, model (`-model`) and controller version,
and attach `logread -e oxidair`. The daemon never logs keys or passphrases.

Add the output of the setup check. It prints no keys, and `-anon` replaces MAC
and IPv4 addresses and the controller's name. Read it before you paste it:

```sh
oxidair -doctor -anon
```

A dump of what the daemon reads from your AP helps even more, because it
becomes a test case for your device:

```sh
oxidair -dump /tmp/oxidair-dump.txt
```

MAC and IP addresses, SSIDs and the hostname are replaced by made-up ones,
and Wi-Fi passwords and every text field the daemon does not know are left
out. Read the file before you attach it.
