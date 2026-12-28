//! Installs rules in a real OpenObserve. See the README.
#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use std::{
    env,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use log_sentry_detection::{
    Archive, DetectionModule, ModuleError, Origin, Rule, RuleFile, convert, convert_sentinel,
};
use log_sentry_openobserve::{
    Credentials, OpenObserve, OpenObserveClient, OpenObserveConfig, OpenObserveOptions,
    PipelineStatus, SqlConverter, firewall_summary, pipeline_status,
};
use sentry_core::{TimeRange, http::RetryPolicy};
use serde_json::json;

const MINUTE: i64 = 60_000_000;
const HOUR: i64 = 60 * MINUTE;
const DEVICE: &str = "192.168.7.1";

fn id(number: u8) -> String {
    format!("00000000-0000-4000-8000-0000000000{number:02x}")
}

fn sigma(number: u8, category: &str, detection: &str) -> RuleFile {
    let id = id(number);
    RuleFile {
        path: format!("rules/{number}.yml"),
        text: format!(
            "title: Rule {number}\nid: {id}\nstatus: test\nauthor: An author\nlevel: high\n\
             logsource:\n  category: {category}\ndetection:\n{detection}"
        ),
    }
}

/// Rules of each kind, which are made up.
fn rules() -> Vec<Rule> {
    let converter = SqlConverter::new().unwrap();
    let archive = Archive {
        commit: "c".into(),
        files: vec![
            sigma(
                1,
                "dns",
                "  selection:\n    query|contains: o'real\n  condition: selection\n",
            ),
            sigma(
                2,
                "firewall",
                "  selection:\n    action: denied\n    dst_port: 4444\n  condition: selection\n",
            ),
            sigma(
                3,
                "dns",
                "  selection:\n    record_type: 'NULL'\n  timeframe: 1m\n  \
                 condition: selection | count() by src_ip > 2\n",
            ),
        ],
    };
    let mut conversion = convert(&archive, &converter);
    let query = "_Im_NetworkSession\n| where DstPortNumber == 4444\n\
        | summarize Count = count() by SrcIpAddr, DstIpAddr\n| where Count > 0";
    let microsoft = RuleFile {
        path: "Analytic Rules/4.yaml".into(),
        text: json!({
            "id": id(4), "name": "Rule 4", "description": "d", "severity": "High",
            "queryPeriod": "1h", "query": query, "kind": "Scheduled",
            "triggerOperator": "gt", "triggerThreshold": 0,
        })
        .to_string(),
    };
    let (rules, skipped) = convert_sentinel("c", &[microsoft], &converter);
    conversion.rules.extend(rules);
    conversion.skipped.extend(skipped);
    assert_eq!(conversion.skipped, []);
    conversion.rules
}

#[tokio::test]
#[ignore = "needs a throwaway OpenObserve"]
async fn rules_run_in_a_real_openobserve() {
    let config = OpenObserveConfig {
        url: env::var("TEST_OPENOBSERVE_URL").unwrap(),
        org: "default".into(),
        credentials: Credentials {
            user: env::var("TEST_OPENOBSERVE_USER").unwrap(),
            password: env::var("TEST_OPENOBSERVE_PASSWORD").unwrap().into(),
        },
    };
    let logs = OpenObserveClient::new(&config, OpenObserveOptions::default()).unwrap();
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let now = i64::try_from(now.as_micros()).unwrap();
    // All in the same minute on the clock.
    let time = (now / MINUTE - 5) * MINUTE;

    let lookup = |name: &str, record: &str, offset: i64| {
        json!({ "_timestamp": time + offset, "action": "query", "client": DEVICE,
            "domain": name, "qtype": record })
    };
    let mut lookups = vec![lookup("a.o'real.example", "A", 0)];
    lookups.extend((1..=3).map(|n| lookup("many.example", "NULL", n)));
    logs.write("pihole", &lookups).await.unwrap();
    let blocked = format!(
        "0|Ubiquiti|UniFi Network|1.0|203|Blocked by Firewall|4|proto=TCP spt=5000 dpt=4444 \
         UNIFIsrcClientIp={DEVICE} UNIFIdstDeviceIp=198.51.100.9 end=1"
    );
    let connections = [
        json!({ "_timestamp": time, "log_type": "system", "message": blocked }),
        json!({ "_timestamp": time, "log_type": "firewall", "src_ip": DEVICE,
            "dst_ip": "198.51.100.9", "dst_port": 443, "message": "allowed" }),
    ];
    logs.write("unifi", &connections).await.unwrap();
    tokio::time::sleep(Duration::from_secs(3)).await;

    let module = OpenObserve::new(&config, RetryPolicy::default()).unwrap();
    let rules = rules();
    module.install(&rules).await.unwrap();
    // Installing the same again must not touch or double anything.
    module.install(&rules).await.unwrap();
    let status = pipeline_status(&config, &rules).await.unwrap();
    assert_eq!(status, vec![PipelineStatus::Running; rules.len()]);

    let range = TimeRange {
        start: now - HOUR,
        end: now,
    };
    for rule in &rules {
        let found = module.search(rule, range, 10).await.unwrap();
        assert_eq!(found.len(), 1, "{}", rule.title);
        assert_eq!(found[0]["device"], DEVICE, "{}", rule.title);
    }
    assert_eq!(
        rules
            .iter()
            .filter(|r| r.origin == Origin::Sentinel)
            .count(),
        1
    );

    let connections = module.connections(range, 10).await.unwrap();
    assert!(!connections.rows.is_empty());
    let lookups = module.lookups(range, 10).await.unwrap();
    assert!(!lookups.rows.is_empty());

    let summary = logs.search(&firewall_summary(), range, 10).await.unwrap();
    let results: Vec<_> = summary
        .rows
        .iter()
        .map(|row| (row["direction"].as_str(), row["result"].as_str()))
        .collect();
    // Another test can have written more to the same OpenObserve.
    for result in ["Failure", "Success"] {
        let expected = (Some("Outbound"), Some(result));
        assert!(results.contains(&expected), "{results:?}");
    }

    let broken = Rule {
        search: "SELECT nothing FROM \"pihole\"".into(),
        ..rules[0].clone()
    };
    let error = module.search(&broken, range, 10).await.unwrap_err();
    assert!(matches!(error, ModuleError::Rejected(_)), "{error}");

    module.install(&[]).await.unwrap();
    let status = pipeline_status(&config, &rules).await.unwrap();
    assert_eq!(status, vec![PipelineStatus::Missing; rules.len()]);
}
