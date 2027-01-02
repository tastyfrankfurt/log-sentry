# Firewall control

The `control` service works out what your firewall should block. In audit mode, which is the default, it records its decisions and changes nothing. The only request that it can then send to the gateway is a read. In block mode, it also keeps a few rules on the gateway.

## One run of the audit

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

`already_blocked` can also mean that a rule of log-sentry blocked it. `safe` can also be the decision for something that the firewall blocked, because the safe lists are checked first.

The code is in [audit.rs](../crates/log-sentry-control/src/audit.rs) and [decide.rs](../crates/log-sentry-control/src/decide.rs).

## Blocking

`control run` with `mode: block` does this once an hour, before the audit. Every question that has no clear answer stops the run before the first change.

```mermaid
flowchart TD
    start["Settings, lists, safe names<br/>and the layout of the gateway"] --> clear{"Is everything known?<br/>Zones, safe names, lists"}
    clear -->|no| stop["Error, nothing changes"]
    clear -->|yes| build["Merge the chosen lists,<br/>take out what is safe<br/>and your own networks"]
    build --> fits{"At most 10,000<br/>entries?"}
    fits -->|no| leave["Leave out whole lists,<br/>with a warning"] --> build
    fits -->|yes| lists["1. Add or change address lists"]
    lists --> rules["2. Add or change rules"]
    rules --> order["3. Put them in their place"]
    order --> remove["4. Remove own rules and lists<br/>that are not needed"]
    remove --> verify["5. Read the rules again<br/>and compare"]
```

- **It compares first and only writes differences.** A run without differences only reads.
- **It recognises its own rules** by the start of the name and the description, and its lists by the name. Nothing else is changed. In step 3, it has to send the order of all custom rules between two zones, and keeps the order of yours.
- **A failure halfway is repaired by the next run**, because it finds what is already there by name. A change is never sent twice in one run.
- **Two things make safe entries win.** Safe addresses are cut out of the block lists. Safe devices are in a list of their own, and the rules are for every device except those.
- **`control remove` saves that blocking is paused before it removes anything**, so the service cannot add the rules again.

The code is in [wanted.rs](../crates/log-sentry-control/src/wanted.rs), [blocking.rs](../crates/log-sentry-control/src/blocking.rs) and [enforce.rs](../crates/log-sentry-unifi/src/enforce.rs).

## Checking the setup

`sentry-cli control check` uses the same settings and the same reads from the gateway, but not OpenObserve. It shows the zones, where rules would go among your own, and which of your rules would let traffic go around the lists.

## Exporting the setup

`sentry-cli control export` prints the zones, networks, lists and rules of the gateway as JSON. It needs neither OpenObserve nor `control.local.yaml`, and it only reads. Only fields with a name that log-sentry knows are copied, so a password or key does not get into the output. The code is in [export.rs](../crates/log-sentry-unifi/src/export.rs).
