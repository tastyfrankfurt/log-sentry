# Conventions

> Canonical sources: "Development" and "Releasing" in [README.md](../README.md), [Cargo.toml](../Cargo.toml), [clippy.toml](../clippy.toml), [deny.toml](../deny.toml) and [ci.yml](../.github/workflows/ci.yml). If this file disagrees with them, they are right.

## Quick reference

**Code**
- Shared versions and lints are in the root `Cargo.toml`. Crates use `workspace = true`.
- `unsafe` is forbidden. `unwrap`, `expect` and `panic!` are denied outside tests.
- TLS uses rustls. `deny.toml` bans OpenSSL and lists the licences that are allowed.
- `sentry-detect` and `sentry-replay` use `log-sentry-openobserve` only in tests. Keep it that way.

**Names**
- `log-sentry-*`: detection, control and their modules. `sentry-*`: the other parts of the program.
- Settings start with `LOG_SENTRY_`, or with the name of the system, such as `OPENOBSERVE_` or `UNIFI_`.
- A secret has a `_FILE` variant.

**SQL**
- Each search is a file in `sql/`, with `{{name}}` for values.
- Fill values in with `render` and `Param`. `Param` has no variant for free text on purpose.

**Tests**
- Unit tests are next to the code. Tests of a whole crate are in `tests/`.
- Tests that need a real OpenObserve are marked `#[ignore]`. They remove log-sentry's pipelines, so never run them against a real installation.
- Use addresses and names that are reserved for documentation, such as `192.0.2.0/24` and `example.net`, or common private ones.

**Files in `context/`**
- The limits are in README, "Tune the verdicts".
- Name each Sigma rule, its ID and its authors in an HTML comment at the top. The licence requires it.

**Commits**
- The subject is a sentence in the imperative without a prefix or full stop: "Move the searches of the replay into the OpenObserve module".
- The body says what changes for the user, and what stays the same.
