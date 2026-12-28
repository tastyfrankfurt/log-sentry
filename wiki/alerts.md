# Alerts

`llm_triage` keeps every result. An alert is a short notice about the results that you choose, sent to the outputs that you turn on. All of them are off by default.

```mermaid
flowchart TD
    result["Result of a case"] --> stored[("llm_triage<br/>always")]
    result --> wanted{"Is it in<br/>LOG_SENTRY_ALERT_ON?"}
    wanted -->|no| none["No alert"]
    wanted -->|yes| clean["Remove control characters"]
    clean --> queue[("alerts.json<br/>a queue for each output")]
    queue --> stream["OpenObserve stream"]
    queue --> file["Log file<br/>alerts.jsonl"]
    queue --> strip["Leave out evidence and next checks,<br/>replace brackets"]
    strip --> mqtt["MQTT broker"]
    mqtt --> ha["Home Assistant"]
    file --> vector["Collector,<br/>such as Vector"]
```

Without a change to `LOG_SENTRY_ALERT_ON`, alerts are sent for `malicious`, `suspicious` and `manual_review`.

## If an output fails

```mermaid
sequenceDiagram
    participant R as detect service
    participant Q as alerts.json
    participant A as Output A, working
    participant B as Output B, failing

    R->>Q: save the alerts for both outputs
    R->>R: save the progress of the scan
    R->>A: send
    A-->>R: done
    R->>Q: remove what A received
    R->>B: send
    B-->>R: error
    Note over Q,B: The alerts for B stay in the queue
    R->>B: send again after the next scan
    B-->>R: done
    R->>Q: remove what B received
```

- **Outputs do not affect each other**, and a problem with alerts never repeats a scan.
- **Each output keeps up to 500 waiting alerts.** After that, the oldest are dropped.
- **An alert can arrive twice** if log-sentry stops at the wrong moment. Both copies have the same `id`.

The MQTT copy is shorter, because it ends up in notifications. Brackets are replaced, so that text from a log cannot become a formatted link, a tag or a template there.

Alert text comes from logs and the model, so an attacker can influence it. Do not let it decide what an automation does.

The code is in [dispatcher.rs](../crates/sentry-alert/src/dispatcher.rs).
