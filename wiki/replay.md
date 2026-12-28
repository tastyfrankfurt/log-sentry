# Replay

`sentry-cli replay` proves that the installed rules work from end to end. It makes real but harmless traffic, and checks that the right matches appear. It only runs when you start it.

```mermaid
sequenceDiagram
    autonumber
    participant R as replay
    participant P as Pi-hole
    participant O as OpenObserve
    participant S as Pipelines and rules service

    R->>R: read the installed rules, plan a test for each
    R->>O: check that the pipelines are running
    R->>P: look up a made-up marker name
    P->>O: log line, through your log setup
    R->>O: who looked up the marker?
    O-->>R: the address that Pi-hole saw
    Note over R,O: Stops here if the lookup is not logged in 3 minutes
    R->>O: write the test records to log_sentry_replay
    R->>P: send the test lookups
    P->>O: log lines
    S->>O: run the rules, store matches in sigma_alerts
    loop until all matched or time is up
        R->>O: search for matches about this address
    end
    R->>O: run the search of each rule that failed
    R->>O: write the final results
```

Some rules need more than lookups. With `--blocked-address`, it also tries connections that your firewall should block. With `--outside-dns`, it sends DNS packets to an address that is reserved for documentation.

## What a result means

```mermaid
flowchart TD
    rule["Rule"] --> can{"Can it be tested<br/>without harm?"}
    can -->|no| skip["Not tested, with the reason"]
    can -->|yes| stored{"Is there a match<br/>in sigma_alerts?"}
    stored -->|yes| pass["Passed"]
    stored -->|no| search{"Does the rule's own search<br/>find the traffic now?"}
    search -->|yes| runner["Failed: the pipeline or the<br/>rules service stored nothing"]
    search -->|no| missing["Failed: the logs are<br/>missing or different"]
```

A rule also fails if its pipeline is missing or different from the installed rule. If you turned the pipeline off in OpenObserve, the rule is not tested. Nothing is sent for it in either case.

The marker name fits no rule. If a rule reacts to it, the report shows a false alarm.

## Why tests do not become cases

The test records are written before the traffic is sent. The hourly review reads them and leaves out a match only if the rule, device, target and time are all those of a test. Other activity from the same address is still reviewed.

`replay --past` sends nothing. It shows what each rule and list stored in the last 7 days.

The code is in [replay.rs](../crates/sentry-replay/src/replay.rs).
