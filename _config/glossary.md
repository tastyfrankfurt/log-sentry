# Glossary

> [README.md](../README.md) explains these in full.

| Term | Meaning |
|---|---|
| Case | What the model triages at one time: one finding and its log lines |
| Check, detector | Code that finds cases: `ips_alert`, `sigma_match`, `pihole_bypass`, `failed_lookups` |
| Triage | The model's assessment of a case |
| Verdict | `benign`, `suspicious`, `malicious` or `insufficient_evidence` |
| `manual_review` | A status, not a verdict: the model gave no valid answer |
| Review | The hourly triage of the matches in `sigma_alerts` |
| Rule | A detection rule from Sigma or Microsoft Sentinel |
| List | A public list of known bad addresses or domains |
| Match | One time that a rule or list reacted |
| Slow activity | What a rule matched took 2 hours or more. The review then covers all of it, and counts the last 10 days |
| Pipeline | A scheduled search in OpenObserve that stores matches |
| Detection module | A crate that connects log-sentry to one log store |
| Control module | A crate that connects log-sentry to one firewall |
| Audit mode | Records what the firewall should block, and changes nothing |
| Block mode | Also keeps rules on the firewall that block addresses on the chosen lists |
| Zone | A group of networks in UniFi's zone-based firewall |
| Safe list | What firewall control never blocks |
| Replay | A test of the installed rules with real lookups |
| Eval | A test of the model with labelled cases |
| Digest | The fingerprint of the model, saved when it is first seen |

## Streams in OpenObserve

| Stream | Contents |
|---|---|
| `unifi`, `pihole`, `unbound` | The logs. log-sentry only reads them |
| `sigma_alerts` | Matches of rules and lists |
| `llm_triage` | The full result of every case |
| `log_sentry_control` | Decisions of the firewall control |
| `log_sentry_replay` | Results of the replay |
| `log_sentry_alerts` | Alerts, if that output is on. The name is a setting |

## Easy to confuse

- **`context/` and `CONTEXT.md`:** the folder is for the triage model, the file is for people and coding agents.
- **Triage model and coding agent:** the first runs inside log-sentry and has no tools. The second works on this repository.
