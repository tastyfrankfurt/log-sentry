<!-- Auto-generated from IDENTITY.md — edit IDENTITY.md, then re-run /icm-scaffold to sync -->

# log-sentry

> Keeps a local security model loaded in memory and uses it to triage suspicious events from home network logs. No log data leaves the network.

This file is the map (ICM Layer 0). [CONTEXT.md](CONTEXT.md) says what to read for each task (Layer 1), and `_config/` has the rules for the work (Layer 3). [README.md](README.md) is the manual for users and the main reference for behaviour, settings and commands.

## Workspace map

```
log-sentry/
├── IDENTITY.md                  # Layer 0: this map
├── CONTEXT.md                   # Layer 1: which task needs which files
├── _config/                     # Layer 3: conventions, glossary, voice
├── README.md                    # User manual, settings, development guide
├── wiki/                        # Data flows with Mermaid diagrams
├── context/                     # Prompt text for the triage model. NOT ICM files
│   ├── general.md               #   Sent with every case
│   ├── ips_alert/, pihole_bypass/, sigma_match/  # Sent with that detector's cases
│   └── devices/                 #   Private notes, ignored by Git
├── crates/
│   ├── sentry-core/             # Shared types, configuration, HTTP, state
│   ├── log-sentry-detection/    # Rules and lists, for any log store. Defines the module traits
│   ├── log-sentry-openobserve/  # Detection module for OpenObserve
│   │   └── sql/                 #   Its searches
│   ├── sentry-detect/           # The detectors and the scanner
│   ├── sentry-triage/           # Model client, prompt, checks on the answer
│   ├── sentry-alert/            # Alert outputs: stream, MQTT, file
│   ├── sentry-replay/           # Tests installed rules with real lookups
│   ├── log-sentry-control/      # Firewall decisions and blocking, for any firewall
│   │   └── sql/                 #   The search of the audit
│   ├── log-sentry-unifi/        # Control module for UniFi
│   ├── log-sentry-unifi-sim/    # Imitation of the UniFi API, for tests
│   ├── sentry-cli/              # The program: wires the crates together
│   │   └── eval/                #   Labelled cases that test the model
│   └── sentry-fuzz/             # Fuzz targets, needs nightly Rust
├── .github/
│   ├── workflows/               # CI, release, CodeQL, fuzzing
│   └── release-notes/           # Optional hand-written notes for each version
├── docker-compose.yml           # Services, chosen with profiles
├── lists.example.yaml           # Example of your own block lists
└── control.example.yaml         # Example settings for firewall control
```

`target/`, `state/`, `secrets/`, `.env`, `*.local.yaml` and the fuzzer's `artifacts/` and `corpus/` are ignored by Git.

## Outside systems

| System | Role |
|---|---|
| OpenObserve | Holds the `unifi`, `pihole` and `unbound` logs, runs the rules, stores the results |
| Ollama-compatible server | Runs the triage model |
| UniFi gateway | Read by `sentry-cli control`. Only `control run` and `control remove` change it |
| Sigma, Microsoft Sentinel, public block lists | Downloaded rules and lists |

## Rules

1. **Code goes in the crate that owns the job.** What depends on a log store or a firewall goes in its module, behind a trait. The shared crates stay general.
2. **`context/` is production input.** Every `.md` file there can reach the model, and an unknown folder stops triage. Never put a `CONTEXT.md`, README or index in it.
3. **Everything from logs, downloads and the model is untrusted.** It never becomes free text in a query, and it never triggers an action.
4. **Firewall control only changes its own rules and lists.** Audit mode only sends reads. Blocking is off by default, never adds a rule that allows something, and never touches what the user made. Do not test it on a real gateway.
5. **The repository is public.** Real addresses, device names, logs and keys stay in the ignored files. Use documentation addresses in examples and tests.
6. **Fix lints, never silence them.** CI rejects `allow` and `expect` attributes outside tests.
7. **Say what was tested and how.** Keep the difference between a throwaway OpenObserve, the UniFi imitation and a real network.
