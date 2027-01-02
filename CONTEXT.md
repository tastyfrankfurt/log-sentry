# Where to go

Routing for work on log-sentry (ICM Layer 1). [IDENTITY.md](IDENTITY.md) has the map. This file is for people and coding agents. The `context/` folder is something else: prompt text for the triage model.

## Session start

1. Read IDENTITY.md, if it is not loaded yet.
2. Find the task below and read what its row names. Do not load all of `crates/`.
3. Read `_config/conventions.md` before changing code, and `_config/voice.md` before writing text.
4. Check the branch and `git status`. Work goes to `main` through pull requests.

## Routing

| Task | Go to | Read first |
|---|---|---|
| Understand the workspace | `IDENTITY.md` | README, "Detection modules" and "Control modules" |
| Understand a data flow | `wiki/README.md` | The page for that flow |
| Change a detector | `crates/sentry-detect/src/detectors/` | `scanner.rs` in the same crate, `log-sentry-detection/src/checks.rs` |
| Add a detector | Same folder | "Adding a detector" below |
| Change or add a search | `crates/log-sentry-openobserve/sql/` | `src/sql.rs` in the same crate, "Adding a search" below |
| Change how rules are downloaded, checked or updated | `crates/log-sentry-detection/src/` | `updater.rs`, then `sigma.rs`, `sentinel.rs`, `list.rs` or `own_lists.rs` |
| Change how a rule becomes SQL | `crates/log-sentry-openobserve/src/` | `sigma.rs` or `sentinel.rs`, `pipelines.rs`. `realtime.rs` for the rules in real time |
| Support another log store | New crate | `module.rs`, `review.rs`, `checks.rs`, `replay.rs` in `log-sentry-detection/src/`, and its `tests/module.rs` |
| Change firewall decisions | `crates/log-sentry-control/src/` | `decide.rs`, `plan.rs`, `control.example.yaml`. The search of the audit is in `sql/` of the same crate |
| Change blocking | `wanted.rs` and `blocking.rs` in the same folder | `wiki/firewall-control.md`, `log-sentry-unifi/src/enforce.rs`, `log-sentry-control/tests/blocking.rs` |
| Support another firewall | New crate | `log-sentry-control/src/firewall.rs`, `log-sentry-unifi/` as the example |
| Tune verdicts | `context/` | README, "Tune the verdicts"; `crates/sentry-cli/src/context.rs` for the limits |
| Change the prompt or the checks on answers | `crates/sentry-triage/src/` | `prompt.rs`, `triage.rs` |
| Change alerts | `crates/sentry-alert/src/` | `dispatcher.rs`, README, "Alerts" |
| Change a command or setting | `crates/sentry-cli/src/` | README, "Commands" and "Settings"; `docker-compose.yml` |
| Work on fuzzing | `crates/sentry-fuzz/` | README, "Fuzzing" |
| Review a change | The diff | Stage 3 below, `_config/conventions.md` |
| Release | `Cargo.toml`, `.github/release-notes/` | README, "Releasing"; the latest release notes |

## Stages of a change

These stages are only described here. There are no folders for them.

### 1. Scope
- **Inputs:** the task, its row above, and the code it names.
- **Process:** find the crate that owns the job. Check whether a trait, the README or `docker-compose.yml` has to change too.
- **Output:** a short plan, or go straight on if the change is small.

### 2. Build
- **Inputs:** the plan and `_config/conventions.md`.
- **Process:** change the code and its tests together. If users can see the change, update the README in the same change. If a data flow changes, update its page in `wiki/`.
- **Output:** a working tree that compiles.

### 3. Verify
- **Inputs:** the diff.
- **Process:** run the commands under "Development" in the README. For searches and pipelines, also run the two sets of ignored tests, only against a throwaway OpenObserve. For `context/` or the prompt, run `sentry-cli eval`, which needs the model. For parsers and untrusted input, run the matching fuzz target.
- **Output:** what passed, what failed, and what was not run.

### 4. Publish
- **Inputs:** a verified change and the user's request to commit or push.
- **Process:** open a pull request to `main`. A new version in `Cargo.toml` that reaches `main` publishes a release, so only change it for a release.
- **Output:** the pull request.

If a stage fails, go back to the one before it.

## Changes that touch several places

**Adding a detector:** its name has to match in all of these.
- the new file, and `mod.rs`, in `sentry-detect/src/detectors/`
- the list of detectors in `sentry-cli/src/run.rs`
- `DETECTORS` in `sentry-cli/src/context.rs`, and a folder in `context/` if it needs rules
- `about` in `sentry-triage/src/prompt.rs`
- the `detection` fuzz target, `sentry-cli/eval/cases.json` and the README

**Adding a search:** besides the `.sql` file and its `include_str!`:
- the list in the tests of `log-sentry-openobserve/src/sql.rs`, which keeps `CONCAT` out of searches
- `QUERIES` in `sentry-fuzz/fuzz_targets/detection.rs`, if a check or the scanner uses it

## Shared config

- `_config/conventions.md`: rules for code, tests, SQL and commits
- `_config/glossary.md`: what the terms and streams mean
- `_config/voice.md`: how to write the README, wiki, release notes and messages
