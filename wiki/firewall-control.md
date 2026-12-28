# Firewall control

The `control` service works out what your firewall should block. For now it only has audit mode: it records its decisions and changes nothing. The only request that it can send to the gateway is a read.

## One run

```mermaid
sequenceDiagram
    autonumber
    participant C as control service
    participant Y as control.local.yaml
    participant O as OpenObserve
    participant G as UniFi gateway
    participant D as Your DNS

    C->>Y: read the settings again
    C->>O: search sigma_alerts for address list matches
    O-->>C: connections since the last run
    C->>G: GET version, zones, policies and networks
    G-->>C: layout of the firewall
    C->>D: look up the safe domain names
    D-->>C: addresses, remembered for a day
    C->>C: decide about each connection
    C->>O: write to log_sentry_control
    C->>C: save progress
```

It runs once an hour, half an hour behind. The first run covers 24 hours. After an error, it tries again in 5 minutes.

The connections come from the `rules` service, so nothing is found without it. UniFi also has to log the connections that it allows.

## How it decides

The first answer that fits is the decision.

```mermaid
flowchart TD
    conn["Connection with a<br/>listed address"] --> zone{"Is the device in<br/>a known network?"}
    zone -->|no| unknown["unknown_zone"]
    zone -->|yes| chosen{"Did you choose<br/>this zone?"}
    chosen -->|no| zoneoff["zone_off"]
    chosen -->|yes| direction{"Did you choose<br/>this direction?"}
    direction -->|no| diroff["direction_off"]
    direction -->|yes| list{"Is it on a list<br/>that you chose?"}
    list -->|no| notlist["list_not_chosen"]
    list -->|yes| safe{"Is the device or the<br/>address on a safe list?"}
    safe -->|yes| issafe["safe"]
    safe -->|no| blocked{"Did the firewall<br/>already block it?"}
    blocked -->|yes| already["already_blocked"]
    blocked -->|no| would["would_block"]
```

So `safe` can also be the decision for something that the firewall blocked, because the safe lists are checked first.

The code is in [audit.rs](../crates/log-sentry-control/src/audit.rs) and [decide.rs](../crates/log-sentry-control/src/decide.rs).

## Checking the setup

`sentry-cli control check` uses the same settings and the same reads from the gateway, but not OpenObserve. It shows the zones, where rules would go among your own, and which of your rules would let traffic go around the lists.
