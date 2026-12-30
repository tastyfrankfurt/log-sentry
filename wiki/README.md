# log-sentry wiki

How data moves through log-sentry, with diagrams. The [main README](../README.md) says how to install and use it. These pages explain what happens inside.

| Page | What it answers |
|---|---|
| [Overview](overview.md) | Which services are there, and what do they talk to? |
| [Detection and triage](detection-and-triage.md) | How does a log line become a verdict? |
| [Rules and lists](rules-and-lists.md) | How do public rules and block lists reach your logs? |
| [Alerts](alerts.md) | How does a verdict become a notification? |
| [Firewall control](firewall-control.md) | How does log-sentry decide what to block, and how does it change the gateway? |
| [Replay](replay.md) | How are the installed rules tested? |
| [Data and trust](data-and-trust.md) | Where is everything stored, and what is trusted? |
| [Crates](crates.md) | Which code does what? |

Start with the overview. The other pages can be read in any order.

## The short version

```mermaid
flowchart LR
    logs["Logs in OpenObserve<br/>unifi, pihole"] --> find["Find<br/>checks and rules"]
    find --> cases["Cases<br/>related log lines"]
    cases --> model["Triage<br/>local model"]
    model --> check["Check the answer"]
    check --> store["Store<br/>llm_triage"]
    store --> alert["Alert<br/>optional"]
```

1. **Find:** searches and published rules pick out unusual activity. The model does not read all your logs.
2. **Triage:** the model gets one case at a time and gives a verdict.
3. **Check:** code compares the evidence in the answer with the log lines. An answer that fails twice goes to manual review.
4. **Store and alert:** every result is stored. Alerts are only sent for the results that you choose.

The diagrams use [Mermaid](https://mermaid.js.org/), which GitHub shows as pictures. The pages describe version 0.3.1 and the changes on `main` up to December 2026. If a page and the code disagree, the code is right.
