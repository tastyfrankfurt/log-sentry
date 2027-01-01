# Crates

The code is split so that one log store or firewall can be swapped for another. General crates define traits, and a module implements them.

## What depends on what

```mermaid
flowchart TD
    cli["sentry-cli<br/>the program"]
    detect["sentry-detect<br/>detectors, scanner"]
    triage["sentry-triage<br/>model client, prompt"]
    alert["sentry-alert<br/>alert outputs"]
    replay["sentry-replay<br/>tests the rules"]
    control["log-sentry-control<br/>firewall decisions"]
    unifi["log-sentry-unifi<br/>UniFi module"]
    oo["log-sentry-openobserve<br/>OpenObserve module"]
    detection["log-sentry-detection<br/>rules, lists, traits"]

    cli --> detect
    cli --> triage
    cli --> alert
    cli --> replay
    cli --> unifi
    detect --> detection
    replay --> detection
    unifi --> control
    control --> oo
    alert --> oo
    oo --> detection
```

The diagram leaves some things out to stay readable:

- Every crate here uses `sentry-core`, which has the shared types, state files and HTTP code.
- `sentry-cli` also uses `log-sentry-control`, `log-sentry-openobserve` and `log-sentry-detection` directly. `log-sentry-control` and `log-sentry-unifi` also use `log-sentry-detection`.
- `log-sentry-unifi-sim` and `sentry-fuzz` are only for tests.

`sentry-detect` and `sentry-replay` do not depend on OpenObserve. `sentry-alert` and `log-sentry-control` still do.

## The traits

```mermaid
classDiagram
    direction LR
    class RuleConverter {
        <<trait>>
        turns rules into searches
    }
    class DetectionModule {
        <<trait>>
        installs and runs rules
    }
    class ReplayLogs {
        <<trait>>
        lets replay test the rules
    }
    class ReviewLogs {
        <<trait>>
        matches and related logs
    }
    class CheckLogs {
        <<trait>>
        logs for the other checks
    }
    class Firewall {
        <<trait>>
        reads the layout
    }
    class Enforcer {
        <<trait>>
        changes log-sentry's rules
    }
    DetectionModule --> RuleConverter : has one
    DetectionModule <|-- ReplayLogs
    ReviewLogs <|-- CheckLogs
    RuleConverter <|.. SqlConverter
    ReplayLogs <|.. OpenObserve
    CheckLogs <|.. OpenObserveClient
    Firewall <|-- Enforcer
    Firewall <|.. UniFi
    Enforcer <|.. UniFiEnforcer
```

To add a log store, implement the first five. To add a firewall, implement `Firewall`, which is enough for audit mode, and `Enforcer` for blocking. "Detection modules" and "Control modules" in the [main README](../README.md#detection-modules) say where to start.

## Where each flow is in the code

| Flow | Starts in | Main work in |
|---|---|---|
| [Detection and triage](detection-and-triage.md) | `sentry-cli/src/run.rs` | `sentry-detect`, `sentry-triage` |
| [Rules and lists](rules-and-lists.md) | `sentry-cli/src/rules.rs` | `log-sentry-detection`, `log-sentry-openobserve` |
| [Alerts](alerts.md) | `sentry-cli/src/alerts.rs` | `sentry-alert` |
| [Firewall control](firewall-control.md) | `sentry-cli/src/control.rs` | `log-sentry-control`, `log-sentry-unifi` |
| [Replay](replay.md) | `sentry-cli/src/replay.rs` | `sentry-replay` |
