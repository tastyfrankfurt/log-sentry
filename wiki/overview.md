# Overview

log-sentry is one program, `sentry-cli`, that runs as several small services. Each has its own job, and most only meet through OpenObserve.

## Services and what they talk to

```mermaid
flowchart TB
    subgraph home["Your network"]
        shipper["Your log setup<br/>UniFi and Pi-hole logs"]
        oo[("OpenObserve")]
        model["Model server<br/>Ollama or compatible"]
        gateway["UniFi gateway"]
        pihole["Pi-hole"]
        outputs["MQTT broker, log file"]

        subgraph ls["log-sentry"]
            preload["log-sentry<br/>preload"]
            detect["detect<br/>run"]
            rules["rules<br/>rules update"]
            control["control<br/>control audit or run"]
            replay["replay<br/>only when you start it"]
        end
    end

    subgraph net["Internet"]
        sources["Sigma, Microsoft Sentinel,<br/>block lists"]
    end

    shipper -->|logs| oo
    preload -->|keeps the model loaded| model
    detect <-->|"reads logs and matches,<br/>writes results"| oo
    detect <-->|one case at a time| model
    detect -->|alerts| outputs
    sources -->|rules and lists| rules
    rules <-->|"installs pipelines,<br/>searches, stores matches"| oo
    gateway -->|"zones and rules"| control
    control -->|"its own rules and lists,<br/>only if you turn on blocking"| gateway
    control <-->|"reads matches,<br/>writes decisions"| oo
    replay -->|test lookups| pihole
    replay <-->|"checks the matches,<br/>writes test records"| oo
```

log-sentry does not collect logs. Something else has to send UniFi's logs to the `unifi` stream and Pi-hole's to the `pihole` stream. Unbound's logs, in the `unbound` stream, are optional.

| Service | Compose profile | How often it works |
|---|---|---|
| `log-sentry` | always on | Checks every 30 seconds that the model is loaded |
| `detect` | `detect` | Every 5 minutes after the last scan. The review of rule matches is once an hour |
| `rules` | `rules` | Wakes every 15 minutes. Sigma is updated weekly, Microsoft's rules are checked daily, and logs are compared with the lists hourly. It also runs the few rules that need a day or more of logs |
| `control` | `control` | Once an hour |
| `replay` | `replay` | Once, when you start it |

## Streams connect the services

The services do not call each other. One writes to a stream in OpenObserve, and another reads it. The only exception is that `control` reads the lists that `rules` downloaded, if you turn on blocking.

```mermaid
flowchart LR
    unifi[("unifi")]
    pihole[("pihole")]
    unbound[("unbound<br/>optional")]
    sigma[("sigma_alerts")]
    tests[("log_sentry_replay")]
    triage[("llm_triage")]
    decisions[("log_sentry_control")]
    alerts[("alert stream<br/>optional")]

    pipelines["Pipelines<br/>in OpenObserve"]
    rules["rules"]
    detect["detect"]
    control["control"]
    replay["replay"]

    unifi --> pipelines
    pihole --> pipelines
    unbound --> pipelines
    unifi --> rules
    pihole --> rules
    unbound --> rules
    pipelines --> sigma
    rules --> sigma
    unifi --> detect
    pihole --> detect
    unbound --> detect
    sigma --> detect
    tests --> detect
    detect --> triage
    detect --> alerts
    sigma --> control
    control --> decisions
    sigma --> replay
    replay --> tests
```

The arrows leave out one detail: `replay` also searches `unifi` and `pihole`, to see whether its own traffic was logged.

This has two effects:

- **A service can stop for a while without losing work.** `detect`, `control` and the comparison with the lists continue from where they finished, up to 24 hours back. The rules that the `rules` service runs itself only look back over their own period.
- **`detect` works without `rules`.** It then only finds what its other three checks see: `ips_alert`, `pihole_bypass` and `failed_lookups`. It has no rule matches to review.

## What leaves your network

| Traffic | Contents |
|---|---|
| Downloads by `rules` | Requests for public files. Logs are compared with the lists on your own computer |
| Model download | Done by the model server, the first time |
| `replay` | Some test names are looked up on the internet, if you run it. `--dry-run` shows which |
| `control` | Looks up the domain names on your safe lists, through your own DNS |

No log data is sent to the internet. That holds as long as OpenObserve, the model server and the MQTT broker that you set are on your own network, because log-sentry uses the addresses that you give it.
