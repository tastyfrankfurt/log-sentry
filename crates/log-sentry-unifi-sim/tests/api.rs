#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use log_sentry_unifi_sim::{BASE, Simulator, State};
use reqwest::Method;
use serde_json::{Value, json};

const KEY: &str = "k";

struct Client {
    simulator: Simulator,
    site: String,
}

async fn start(state: State) -> Client {
    let simulator = Simulator::start(KEY, state).await;
    let mut client = Client {
        simulator,
        site: String::new(),
    };
    let (_, sites) = client.send(Method::GET, "sites", None).await;
    client.site = format!("sites/{}", sites["data"][0]["id"].as_str().unwrap());
    client
}

impl Client {
    async fn send(&self, method: Method, path: &str, body: Option<Value>) -> (u16, Value) {
        let url = format!("{}{BASE}/{path}", self.simulator.url());
        let mut request = reqwest::Client::builder()
            .no_proxy()
            .build()
            .unwrap()
            .request(method, url)
            .header("X-API-KEY", KEY);
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.send().await.unwrap();
        let status = response.status().as_u16();
        let bytes = response.bytes().await.unwrap();
        (status, serde_json::from_slice(&bytes).unwrap_or_default())
    }

    async fn site(&self, method: Method, path: &str, body: Option<Value>) -> (u16, Value) {
        self.send(method, &format!("{}/{path}", self.site), body)
            .await
    }

    fn zone(&self, name: &str) -> String {
        self.simulator.with(|state| state.zone(name))
    }

    fn block(&self, name: &str, list: &str) -> Value {
        json!({
            "enabled": true, "name": name, "action": { "type": "BLOCK" },
            "source": { "zoneId": self.zone("Internal") },
            "destination": { "zoneId": self.zone("External"), "trafficFilter": {
                "type": "IP_ADDRESS",
                "ipAddressFilter": { "type": "TRAFFIC_MATCHING_LIST", "matchOpposite": false,
                    "trafficMatchingListId": list },
            } },
            "ipProtocolScope": { "ipVersion": "IPV4" },
            "connectionStateFilter": ["NEW"],
            "loggingEnabled": true,
        })
    }
}

#[tokio::test]
async fn needs_the_key() {
    let simulator = Simulator::start(KEY, State::home()).await;
    let url = format!("{}{BASE}/info", simulator.url());
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    for request in [client.get(&url), client.get(&url).header("X-API-KEY", "x")] {
        assert_eq!(request.send().await.unwrap().status(), 401);
    }
}

#[tokio::test]
async fn a_rule_can_be_made_moved_and_removed() {
    let client = start(State::home()).await;
    client.simulator.with(|state| {
        state.add_policy("Mine", "ALLOW", "Internal", "External", false);
    });
    let list = json!({ "type": "IPV4_ADDRESSES", "name": "bad",
        "items": [{ "type": "SUBNET", "value": "203.0.113.0/24" }] });
    let (status, list) = client
        .site(Method::POST, "traffic-matching-lists", Some(list))
        .await;
    assert_eq!(status, 201);
    let list = list["id"].as_str().unwrap();

    let body = client.block("Bad", list);
    let (status, made) = client
        .site(Method::POST, "firewall/policies", Some(body))
        .await;
    assert_eq!((status, &made["index"]), (201, &json!(10_001)));
    let id = made["id"].as_str().unwrap();

    // It goes before the user's rule. All of them have to be named.
    let path = format!(
        "firewall/policies/ordering?sourceFirewallZoneId={}&destinationFirewallZoneId={}",
        client.zone("Internal"),
        client.zone("External")
    );
    let (_, order) = client.site(Method::GET, &path, None).await;
    let mut ids = order["orderedFirewallPolicyIds"]["beforeSystemDefined"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(ids.len(), 2);
    ids.reverse();
    let order = |ids: &[Value]| {
        json!({ "orderedFirewallPolicyIds": {
            "beforeSystemDefined": ids, "afterSystemDefined": [] } })
    };
    let (status, error) = client
        .site(Method::PUT, &path, Some(order(&ids[..1])))
        .await;
    assert_eq!(status, 400, "{error}");
    let (status, _) = client.site(Method::PUT, &path, Some(order(&ids))).await;
    assert_eq!(status, 200);
    let one = format!("firewall/policies/{id}");
    let (_, moved) = client.site(Method::GET, &one, None).await;
    assert_eq!(moved["index"], 10_000);

    // A list that is in use stays.
    let list = format!("traffic-matching-lists/{list}");
    assert_eq!(client.site(Method::DELETE, &list, None).await.0, 400);
    assert_eq!(client.site(Method::DELETE, &one, None).await.0, 200);
    assert_eq!(client.site(Method::DELETE, &list, None).await.0, 200);
    assert_eq!(client.site(Method::GET, &one, None).await.0, 404);
}

#[tokio::test]
async fn refuses_what_the_description_does_not_allow() {
    let client = start(State::home()).await;
    let good = client.block("x", "00000000-0000-4000-8000-ffffffffffff");
    // The list does not exist.
    let (status, _) = client
        .site(Method::POST, "firewall/policies", Some(good.clone()))
        .await;
    assert_eq!(status, 404);
    for (name, value) in [
        ("name", json!("")),
        ("index", json!(10_000)),
        ("action", json!({ "type": "DROP" })),
        ("action", json!({ "type": "ALLOW" })),
        ("connectionStateFilter", json!([])),
        ("ipProtocolScope", json!({ "ipVersion": "BOTH" })),
        ("loggingEnabled", json!("yes")),
    ] {
        let mut body = good.clone();
        body[name] = value;
        let (status, error) = client
            .site(Method::POST, "firewall/policies", Some(body))
            .await;
        assert_eq!(status, 400, "{name}");
        assert_eq!(error["statusName"], "BAD_REQUEST");
    }
    for items in [
        json!([]),
        json!([{ "type": "IP_ADDRESS", "value": "2001:db8::1" }]),
        json!([{ "type": "SUBNET", "value": "203.0.113.0/33" }]),
        json!([{ "type": "IP_ADDRESS", "value": "203.0.113.1" },
               { "type": "IP_ADDRESS", "value": "203.0.113.1" }]),
    ] {
        let list = json!({ "type": "IPV4_ADDRESSES", "name": "bad", "items": items });
        let (status, _) = client
            .site(Method::POST, "traffic-matching-lists", Some(list))
            .await;
        assert_eq!(status, 400);
    }
}

#[tokio::test]
async fn system_rules_can_only_change_their_logging() {
    let client = start(State::home()).await;
    let (_, all) = client.site(Method::GET, "firewall/policies", None).await;
    let rule = &all["data"][0];
    assert_eq!(rule["metadata"]["origin"], "SYSTEM_DEFINED");
    let path = format!("firewall/policies/{}", rule["id"].as_str().unwrap());
    let patch = json!({ "loggingEnabled": true });
    let (status, changed) = client.site(Method::PATCH, &path, Some(patch)).await;
    assert_eq!((status, &changed["loggingEnabled"]), (200, &json!(true)));
    let patch = json!({ "enabled": false });
    assert_eq!(client.site(Method::PATCH, &path, Some(patch)).await.0, 400);
    assert_eq!(client.site(Method::DELETE, &path, None).await.0, 400);
}
