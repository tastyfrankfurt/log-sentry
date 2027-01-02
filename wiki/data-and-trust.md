# Data and trust

## Where data is stored

### Streams in OpenObserve

| Stream | Written by | Read by |
|---|---|---|
| `unifi`, `pihole`, `unbound` | Your log setup. If [real-time rules](rules-and-lists.md#rules-in-real-time) are on, `pihole` goes through their pipeline | `detect`, `rules`, `replay`, the pipelines |
| `sigma_alerts` | The pipelines, `rules` | `detect`, `control`, `replay` |
| `llm_triage` | `detect` | You |
| `log_sentry_control` | `control` | You |
| `log_sentry_replay` | `replay` | `detect`, `replay` |
| The alert stream, if you set one | `detect` | You |

### Files

```mermaid
flowchart LR
    subgraph state["Volume: state"]
        digests["model-digests.json"]
        detection["detection.json"]
        waiting["alerts.json"]
    end
    subgraph rulesvol["Volume: rules"]
        rulesjson["rules.json"]
        counting["counting.json"]
        lists["lists.json<br/>list_*.json"]
    end
    subgraph controlvol["Volume: control"]
        controljson["control.json<br/>safe_names.json<br/>blocking.json"]
    end
    subgraph alertsvol["Volume: alerts"]
        jsonl["alerts.jsonl"]
    end

    preload["log-sentry"] --> digests
    detect["detect"] --> digests
    detect --> detection
    detect --> waiting
    detect --> jsonl
    rules["rules"] --> rulesjson
    rules --> counting
    rules --> lists
    rulesjson -->|read only| replay["replay"]
    control["control"] --> controljson
    lists -->|read only| control
```

| File | What it remembers |
|---|---|
| `model-digests.json` | The fingerprint of each model that you trust |
| `detection.json` | How far each detector has searched, and what it reported in the last 24 hours |
| `alerts.json` | Alerts that are not sent yet |
| `rules.json` | Installed rules, up to 5 earlier sets, the rules that you turned off, and whether updates are paused |
| `counting.json` | When each rule that the `rules` service runs itself last ran |
| `lists.json`, `list_*.json` | The downloaded lists, their age and how often they matched |
| `control.json` | How far the audit has searched |
| `safe_names.json` | The addresses of safe names in the last day |
| `blocking.json` | Whether blocking is paused, and when the address lists on the gateway last changed |

A state file is written to a temporary file first and then renamed, so a crash cannot leave half a file.

## What is trusted

```mermaid
flowchart LR
    subgraph bad["Untrusted"]
        logs["Log text"]
        downloads["Downloaded rules"]
        listed["Downloaded lists"]
        answer["Model's answer"]
    end
    subgraph guards["Checks in the code"]
        param["Only checked addresses, MACs,<br/>names and numbers enter a query"]
        quote["Rule text stays<br/>inside quotes"]
        mark["Marked as data,<br/>control tags replaced"]
        compare["Read as addresses and names,<br/>home addresses left out"]
        verify["Fixed shape, evidence<br/>must be in the logs"]
    end
    subgraph good["What they reach"]
        sql["SQL searches"]
        prompt["Model prompt"]
        inside["Comparison inside log-sentry,<br/>never in a query"]
        firewall["Address lists on the gateway,<br/>only if you turn on blocking"]
        results["Results and alerts"]
    end
    logs --> param --> sql
    downloads --> quote --> sql
    listed --> compare --> inside
    compare --> firewall
    logs --> mark --> prompt
    answer --> verify --> results
```

An attacker can choose domain names and sometimes device names, and both end up in logs. That is why log text is never used as it is.

Only the lists that you choose can reach the gateway, and only as addresses. Log text and the model's answer never do.

**These checks do not make a verdict right.** They stop an answer that is badly formed or quotes something that is not in the logs. The model can still judge real evidence wrongly.

The notes in `context/` are trusted, because you write them. Never copy log text into them.

## Who holds which key

| Service | OpenObserve account | Other secrets |
|---|---|---|
| `log-sentry` | none | none |
| `detect` | The reader, which also writes results | MQTT password, if used |
| `rules` | The rules account, which can change pipelines | none |
| `control` | The reader | UniFi API key. View Only is enough until you turn on blocking |
| `replay` | The rules account | none |

The open source OpenObserve has no roles, so there both accounts are full administrators. The table shows what each service needs, and not a limit that OpenObserve enforces.
