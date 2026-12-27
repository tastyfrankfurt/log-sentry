# log-sentry

Keeps a local security model loaded in memory and uses it to triage suspicious events from home network logs. No log data leaves your network.

**Status:** phase 1 of 3. log-sentry can download the model, load it, keep it loaded and report on it. Detection (`run`), triage and `eval` come in later phases.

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

## Commands

| Command | What it does |
|---|---|
| `sentry-cli preload` | Waits for the server, downloads the model if it is missing, and loads it with no unload timer. |
| `sentry-cli preload --watch` | Does the same, then checks every 30 seconds and loads the model again if it is gone, for example after a server restart. The container runs this. |
| `sentry-cli preload --accept-digest` | Trusts the model's current digest after it has changed. |
| `sentry-cli health` | Reports the memory used, the share in VRAM, the context size and the digest. Exits with 0 only if the model is loaded. |

The first digest seen for a model is saved. If it changes later, both commands warn until you accept the new one.

## Settings

| Variable | Default |
|---|---|
| `LOG_SENTRY_SERVER_URL` | `http://127.0.0.1:11434` |
| `LOG_SENTRY_MODEL` | `hf.co/fdtn-ai/Foundation-Sec-8B-Reasoning-Q8_0-GGUF:Q8_0` |
| `LOG_SENTRY_STATE_DIR` | `state` (`/state` in the container) |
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
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo audit
cargo deny check
```
