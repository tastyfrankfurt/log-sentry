# Rules and lists

The `rules` service turns public detection rules into searches on your logs. It also compares your logs with public lists of known bad addresses and domains. Both store their matches in `sigma_alerts`.

It has its own OpenObserve account and never talks to the model.

## What it does every 15 minutes

```mermaid
flowchart TD
    tick["Wake up"] --> paused{"Updates paused, or failed<br/>in the last hour?"}
    paused -->|yes| count
    paused -->|no| weekly{"A week since the<br/>last full update?"}
    weekly -->|yes| full["Update Sigma and<br/>Microsoft's rules"] --> count
    weekly -->|no| daily{"A day since Microsoft's<br/>rules were checked?"}
    daily -->|yes| sentinel["Update Microsoft's rules<br/>if there is a new commit"] --> count
    daily -->|no| count
    count["Run the rules that<br/>need a long time"] --> lists["Compare logs with the lists,<br/>if an hour has passed"]
    lists --> tick
```

## From a public rule to a running one

```mermaid
flowchart TD
    sigma["Sigma archive"] --> convert["Turn into SQL"]
    ms["Microsoft Sentinel rules<br/>for connections and DNS"] --> convert
    convert -->|"does not fit the logs"| skipped["Skipped, with the reason"]
    convert --> off{"Did you turn it off?"}
    off -->|yes| held["Held back"]
    off -->|no| try["Try it on the last<br/>7 days of logs"]
    try -->|"OpenObserve rejects it"| held
    try --> noisy{"Low or medium rule that<br/>matches more than 5 devices?"}
    noisy -->|no| set["New set of rules"]
    noisy -->|"yes, and it is new"| held
    noisy -->|"yes, and already installed"| old["Keep the installed version"]
    old --> set
    set --> enough{"At least half as many<br/>rules as before?"}
    enough -->|no| stop["Stop, change nothing"]
    enough -->|yes| install["Install"]
    install -->|works| save["Save the set. Keep the<br/>last 5 for a rollback"]
    install -->|fails| restore["Restore the earlier set"]
```

- **A high or critical rule is never held back for matching a lot.** Many devices may be the attack.
- **An installed rule that gets noisy stays**, for the same reason. The update reports it.
- **You always win.** Trying the rules takes minutes. If you turn one off or roll back in that time, the update keeps your change.
- **Rule text is untrusted.** It can only end up inside quotes in the SQL.

The code is in [updater.rs](../crates/log-sentry-detection/src/updater.rs).

## Who runs a rule

```mermaid
flowchart LR
    rule["Installed rule"] --> kind{"Sigma rule that counts over<br/>more than 15 minutes?"}
    kind -->|no| back{"Compares with<br/>earlier days?"}
    back -->|no| pipe["Scheduled pipeline<br/>OpenObserve runs it"]
    kind -->|yes| service["The rules service<br/>runs it every 15 minutes"]
    back -->|yes| daily["The rules service<br/>runs it once a day"]
    logs[("unifi, pihole,<br/>unbound")] --> pipe
    logs --> service
    logs --> daily
    pipe -->|"at most 100 rows a run"| sigma[("sigma_alerts")]
    service -->|"at most 100 rows a run"| sigma
    daily -->|"at most 100 rows a run"| sigma
```

OpenObserve covers each period once, so a rule that counts over a day would only run at midnight. The `rules` service runs those itself, over a window that moves. If the service stops, the pipelines carry on but these rules do not run.

One rule does run only at midnight UTC, as a pipeline: the version of Microsoft's beaconing rule that is counted per day. It finds connections that are too far apart for the hourly version.

Two of Microsoft's DNS rules compare the last day with the nine days before. A pipeline cannot do that, because it only gets the logs since its last run. So the `rules` service searches all ten days itself, once a day. If fewer than three of the earlier days have lookups, everything would look new. The rule then waits, and the service looks again an hour later.

The pipelines have names that start with `log_sentry_sigma_`. log-sentry changes no others.

## Lists of known bad addresses and domains

```mermaid
flowchart TD
    pub["Spamhaus, DShield, CINS,<br/>Emerging Threats, FireHOL, HaGeZi,<br/>and your own lists"] -->|once a day| files["Lists on disk<br/>home addresses left out"]
    unifi[("unifi")] -->|"connections of<br/>the last hour"| addr{"Address on a list?"}
    pihole[("pihole, unbound")] -->|"lookups of<br/>the last hour"| name{"Domain on a list?"}
    files --> addr
    files --> name
    addr -->|"a device contacted it"| match["Match"]
    addr -->|"it contacted a device<br/>and was allowed"| match
    addr -->|"it contacted a device<br/>and was blocked"| ignore["Ignored, this<br/>happens all the time"]
    name -->|yes| match
    match -->|"at most 100 a search,<br/>serious ones first"| sigma[("sigma_alerts")]
```

- **The comparison is done inside log-sentry.** The lists never become part of a search, so long lists do not make OpenObserve slower.
- **If several lists agree, there is one match.** It names all of them.
- **A failed download changes nothing.** The last list stays in use, and the next try is an hour later.
- **Your own lists work the same way.** They come from a YAML file. If you give a name another address, its old entries are deleted at once.

The code is in [known_bad.rs](../crates/log-sentry-detection/src/known_bad.rs), and the reader of the YAML file in [own_lists.rs](../crates/log-sentry-detection/src/own_lists.rs).

## What reads the matches

- `detect` reviews them once an hour. See [Detection and triage](detection-and-triage.md).
- `control` reads those from address lists. See [Firewall control](firewall-control.md).
- `replay` looks for the ones that it caused. See [Replay](replay.md).
