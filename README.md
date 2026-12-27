# log-sentry

[![CI](https://github.com/tastyfrankfurt/log-sentry/actions/workflows/ci.yml/badge.svg)](https://github.com/tastyfrankfurt/log-sentry/actions/workflows/ci.yml)
[![CodeQL](https://github.com/tastyfrankfurt/log-sentry/actions/workflows/codeql.yml/badge.svg)](https://github.com/tastyfrankfurt/log-sentry/actions/workflows/codeql.yml)
[![Fuzz](https://github.com/tastyfrankfurt/log-sentry/actions/workflows/fuzz.yml/badge.svg)](https://github.com/tastyfrankfurt/log-sentry/actions/workflows/fuzz.yml)
[![Release](https://img.shields.io/github/v/release/tastyfrankfurt/log-sentry?sort=semver)](https://github.com/tastyfrankfurt/log-sentry/releases)
[![License: MIT](https://img.shields.io/github/license/tastyfrankfurt/log-sentry)](LICENSE)

Keeps a local security model loaded in memory and uses it to triage suspicious events from home network logs. No log data leaves your network.

**Status:** phase 2 of 3. log-sentry keeps the model loaded and finds suspicious activity in OpenObserve. Triage by the model and `eval` come in phase 3.

## Model server

log-sentry talks to any server that offers these parts of [Ollama's HTTP API](https://github.com/ollama/ollama/blob/main/docs/api.md): `/api/version`, `/api/tags`, `/api/ps`, `/api/generate`, and optionally `/api/pull`. If the server has no `/api/pull`, install the model on it yourself.

## Run it with Docker

With the bundled Ollama:

```sh
docker volume create log-sentry_ollama
docker compose --profile ollama up -d --build
docker compose exec log-sentry /sentry-cli health
```

The model is kept in the `log-sentry_ollama` volume. Compose does not own that volume, so `docker compose down -v` leaves it alone.

The first start downloads about 8.5 GB. Expect the loaded model to need 9 to 10 GB of memory. The bundled Ollama service has no GPU access configured, so it runs on the CPU.

With a server you run yourself, leave out the profile and set the address. For a server on the same computer:

```sh
LOG_SENTRY_SERVER_URL=http://host.docker.internal:11434 docker compose up -d --build
```

Ollama is published on `127.0.0.1` only. If port 11434 is taken or reserved, set `OLLAMA_PORT` to another one.

## Detection

`sentry-cli run` searches the `unifi` and `pihole` streams every 5 minutes and prints each case as a line of JSON.

| Check | What it finds |
|---|---|
| `ips_alert` | UniFi IPS alerts, with the names the device looked up in Pi-hole from 10 minutes before to 10 minutes after. It runs 10 minutes behind, so the later queries exist. |
| `pihole_bypass` | Devices that send DNS to the internet on port 53 or 853 without using an allowed resolver. It only sees traffic that a UniFi firewall rule logs. |

The queries are in `crates/sentry-detect/sql`. The same activity is reported at most once every 24 hours.

To run it with Docker, put the OpenObserve password in `secrets/openobserve_password`, put these settings in `.env`, and start it with `docker compose --profile detect up -d --build detect`:

```sh
OPENOBSERVE_URL=http://openobserve.example:5080
OPENOBSERVE_USER=reader@example.com
LOG_SENTRY_ALLOWED_RESOLVERS=192.168.1.2,192.168.1.3
```

`LOG_SENTRY_ALLOWED_RESOLVERS` lists the devices that may send DNS to the internet, such as Pi-hole and Unbound. Use an OpenObserve account with read-only access if your version offers one. Git ignores `.env` and `secrets`.

## Commands

| Command | What it does |
|---|---|
| `sentry-cli preload` | Waits for the server, downloads the model if it is missing, and loads it with no unload timer. |
| `sentry-cli preload --watch` | Does the same, then checks every 30 seconds and loads the model again if it is gone, for example after a server restart. The container runs this. |
| `sentry-cli preload --accept-digest` | Trusts the model's current digest after it has changed. |
| `sentry-cli health` | Reports the memory used, the share in VRAM, the context size and the digest. Exits with 0 only if the model is loaded. |
| `sentry-cli run` | Scans OpenObserve on a schedule. |
| `sentry-cli run --once` | Scans once. Exits with 0 only if every check worked. |

The first digest seen for a model is saved. If it changes later, both commands warn until you accept the new one.

## Settings

| Variable | Default |
|---|---|
| `LOG_SENTRY_SERVER_URL` | `http://127.0.0.1:11434` |
| `LOG_SENTRY_MODEL` | `hf.co/fdtn-ai/Foundation-Sec-8B-Reasoning-Q8_0-GGUF:Q8_0` |
| `LOG_SENTRY_STATE_DIR` | `state` (`/state` in the container) |
| `OPENOBSERVE_URL`, `OPENOBSERVE_USER` | none, needed by `run` |
| `OPENOBSERVE_PASSWORD_FILE` or `OPENOBSERVE_PASSWORD` | none, needed by `run` |
| `OPENOBSERVE_ORG` | `default` |
| `LOG_SENTRY_ALLOWED_RESOLVERS` | none, needed by `run` |
| `RUST_LOG` | `info` |

The context size is fixed at 8192 tokens, because changing it makes the server reload the model.

## Releasing

1. Set the new version in `Cargo.toml`: `version` under `[workspace.package]`, and the same number on each `sentry-*` line under `[workspace.dependencies]`.
2. Run `cargo check` so that `Cargo.lock` picks it up.
3. If you want to write the release notes yourself, put them in `.github/release-notes/v<version>.md`. Otherwise GitHub writes them from the merged pull requests.
4. Merge to `main`.

When the checks pass, CI tags `v<version>` and publishes a [release](https://github.com/tastyfrankfurt/log-sentry/releases) with a Linux x86-64 binary, and pushes the Docker image to `ghcr.io/tastyfrankfurt/log-sentry`. The release notes give the image's digest. Nothing is published if that version is already released.

## Development

```sh
cargo fmt --all --check
cargo clippy --workspace --exclude sentry-fuzz --all-targets --all-features --locked -- -D warnings
cargo test --workspace --locked
cargo audit
cargo deny check
```

Outside tests, CI rejects `#[allow(...)]` and `#[expect(...)]`, so fix the finding instead.

The Docker image and the release binary are built with [cargo auditable](https://github.com/rust-secure-code/cargo-auditable), which stores the dependency list inside the binary. To check one for known vulnerabilities, run `cargo audit bin sentry-cli`.

One test runs the SQL on a real OpenObserve. It writes made-up logs, so only use a throwaway instance. Set `TEST_OPENOBSERVE_URL`, `TEST_OPENOBSERVE_USER` and `TEST_OPENOBSERVE_PASSWORD`, then run:

```sh
cargo test -p sentry-detect --test detectors -- --ignored
```

### Fuzzing

`crates/sentry-fuzz` feeds made-up hostile input to the code that handles text from the network. It uses [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz), which needs a nightly compiler and runs on Linux or macOS. On Windows, use WSL.

| Target | What it checks |
|---|---|
| `cef_field` | The parser for UniFi alerts never picks a value that a device could have forged. |
| `detection` | Both checks and the scanner, against a fake OpenObserve. Log text never changes a query, and one log row never looks like several. |
| `model_server` | The model client copes with any answer from the model server. |

Every target also fails on a panic, an integer overflow or a hang.

```sh
rustup toolchain install nightly
cargo install cargo-fuzz --locked
cargo +nightly fuzz run --fuzz-dir crates/sentry-fuzz detection
```

It runs until it finds a problem or you stop it. To stop after ten minutes, add `-- -max_total_time=600`. A failing input is saved in `crates/sentry-fuzz/artifacts`, which Git ignores. If it shows a way to attack log-sentry, do not post it in a public issue.

CI runs every target for a minute on each pull request and after each merge, and for 15 minutes once a week.
