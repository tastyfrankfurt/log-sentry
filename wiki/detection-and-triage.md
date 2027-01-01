# Detection and triage

This is the main flow: the `detect` service finds cases, and the model gives each one a verdict. The code starts in [run.rs](../crates/sentry-cli/src/run.rs).

## One scan

```mermaid
sequenceDiagram
    autonumber
    participant R as detect service
    participant S as Scanner
    participant O as OpenObserve
    participant C as context folder
    participant M as Model server
    participant F as State files

    R->>S: scan
    S->>F: read progress
    loop each of the four detectors
        S->>O: search the time since its last scan
        O-->>S: rows
        S->>S: build cases, drop repeats
        opt rule matches only
            S->>O: search for related logs
        end
    end
    S-->>R: new cases
    opt there are cases
        R->>C: read the notes again
        R->>M: check that the model is loaded
        loop each case
            R->>M: notes and log lines
            M-->>R: answer
            R->>R: check the answer
            R->>O: write to llm_triage
        end
    end
    R->>F: save alerts, then progress
    R->>R: send the waiting alerts
```

**Progress is saved last.** If the model server or OpenObserve stops halfway, the same cases are found again. A result can be stored twice, but a case is not lost.

**One detector can fail alone.** The others carry on, and the failed one searches the same time again in the next scan.

## The four detectors

```mermaid
flowchart TB
    subgraph ips["ips_alert"]
        i1["IPS alerts in unifi"] --> i2["Find the device,<br/>by address or MAC"]
        i2 --> i3["Add its DNS lookups,<br/>10 minutes either side"]
    end
    subgraph bypass["pihole_bypass"]
        b1["DNS to the internet<br/>on port 53 or 853"] --> b2["Leave out the<br/>allowed resolvers"]
        b2 --> b3["Add the firewall's<br/>log lines"]
        b4["Lookups in unbound"] --> b5["Leave out the<br/>allowed resolvers"]
        b5 --> b6["Mark the names that<br/>Pi-hole blocks"]
    end
    subgraph failed["failed_lookups"]
        f1["Names in pihole<br/>that do not exist"] --> f2["Count the lookups<br/>of each device"]
        f2 --> f3["Over 200 in<br/>15 minutes"]
    end
    subgraph sigma["sigma_match"]
        s1["Matches in sigma_alerts"] --> s2["Leave out matches<br/>that a replay caused"]
        s2 --> s3["Group by rule, device<br/>and target"]
        s3 --> s4{"Did it take<br/>2 hours or more?"}
        s4 -->|no| s5["Add related logs,<br/>10 minutes either side"]
        s4 -->|yes| s6["Add related logs of the whole time,<br/>and a count for each of 10 days"]
    end
    i3 --> case["Case<br/>at most 50 log lines go to the model"]
    b3 --> case
    b6 --> case
    f3 --> case
    s5 --> case
    s6 --> case
```

| Detector | How far behind it runs | Reason |
|---|---|---|
| `pihole_bypass`, `failed_lookups` | 2 minutes | Logs need time to arrive |
| `ips_alert` | 12 minutes | The DNS lookups after the alert have to exist |
| `sigma_match` | 32 minutes, once an hour | OpenObserve stores a match some time after it happened |

For a rule match, the related logs are:

- which devices contacted the same target in the last 7 days
- IPS alerts, blocked connections and allowed connections of the device
- what the device looked up in DNS

The last two cover 10 minutes before and after the match. If the activity took 2 hours or more, such as a slow scan, they cover all of it. Then there is also a line for each of the last 10 days with the number of lookups and connections, and the lookups are counted for each domain. The lookups are only those through Pi-hole.

An attack from the internet has no home device, so the attacker's address is used for the firewall logs and IPS alerts.

## Which cases go on

```mermaid
flowchart TD
    found["Case found"] --> repeat{"Same activity reported<br/>in the last 24 hours?"}
    repeat -->|yes| drop["Drop it"]
    repeat -->|no| full{"Already 30 cases in<br/>this review?"}
    full -->|"yes, only for sigma_match"| wait["Waits for the next review"]
    full -->|no| triage["Goes to the model"]
```

The most serious rules come first, so what waits is the least serious.

## How the model is asked

```mermaid
flowchart TB
    subgraph trusted["Trusted: the instructions"]
        task["Fixed task and rules<br/>in the code"]
        notes["Your notes from context/<br/>general, detector, device"]
        format["Fixed answer format<br/>in the code"]
    end
    subgraph untrusted["Untrusted: the case"]
        lines["Log lines"] --> safe["Replace control tags,<br/>limit the length"]
        safe --> marked["Placed between log markers"]
    end
    task --> prompt["Request to the model"]
    notes --> prompt
    format --> prompt
    marked --> prompt
    prompt --> answer["Answer"]
    answer --> valid{"Valid JSON, and evidence<br/>copied exactly from a log line?"}
    valid -->|yes| verdict{"Verdict"}
    valid -->|"no, first time"| again["Ask again with the reason"]
    again --> prompt
    valid -->|"no, second time"| manual["manual_review<br/>no verdict"]
    verdict -->|"benign, suspicious<br/>or malicious"| store[("llm_triage")]
    verdict -->|insufficient_evidence| widen{"More logs within<br/>2 hours either side?"}
    widen -->|"yes, asked once more"| prompt
    widen -->|no| store
    manual --> store
```

- **Only `sigma_match` can search wider.** For the other detectors, `insufficient_evidence` is the final answer. After the wider search, the second answer stands, whatever it is.
- **A request that fails is also tried once more.** If that fails too, the case goes to manual review.
- **The model has no tools.** It cannot choose what is searched, and its answer cannot start an action.
- **A prompt that is too long goes straight to manual review.** The server would otherwise cut it without an error, which could remove the instructions.
- **Suspicious and malicious need evidence.** Without it, the answer is not accepted.

The code is in [triage.rs](../crates/sentry-triage/src/triage.rs), [prompt.rs](../crates/sentry-triage/src/prompt.rs) and [assessment.rs](../crates/sentry-core/src/assessment.rs).

## Keeping the model loaded

```mermaid
flowchart TD
    start["preload"] --> ready["Wait for the server"]
    ready --> there{"Is the model<br/>on the server?"}
    there -->|no| pull["Download it"] --> digest
    there -->|yes| digest{"Digest compared with<br/>the recorded one"}
    digest -->|first time| record["Record it"] --> load
    digest -->|same| load["Load it with no unload timer"]
    digest -->|different| warn["Warn until you accept it"] --> load
    load --> sleep["Wait 30 seconds"]
    sleep --> still{"Still loaded?"}
    still -->|yes| sleep
    still -->|no| ready
```

A changed digest means that the model file is not the one from before. log-sentry warns but keeps working. Use `sentry-cli preload --accept-digest` to trust the new one.
