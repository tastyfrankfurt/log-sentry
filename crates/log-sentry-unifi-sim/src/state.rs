use serde_json::{Value, json};

use crate::{Answer, Refusal, VERSION, check};

/// Where the numbers of the rules start. Those that a user made come first.
const FIRST_USER_INDEX: u64 = 10_000;
const FIRST_SYSTEM_INDEX: u64 = 30_000;

#[derive(Debug, Clone)]
pub struct Zone {
    pub id: String,
    pub name: String,
    /// Made by UniFi, so it cannot be removed.
    pub system: bool,
    /// For the External zone, these are its internet connections.
    pub networks: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct Network {
    pub id: String,
    pub name: String,
    pub vlan: u16,
    /// The gateway's own address in the network.
    pub gateway: String,
    pub prefix: u8,
}

/// A rule as it was sent, and who made it.
#[derive(Debug, Clone)]
struct Policy {
    id: String,
    system: bool,
    body: Value,
}

/// What is configured on the imitated console.
#[derive(Debug, Clone)]
pub struct State {
    /// Off on a console that still has the older kind of rules.
    pub zone_based: bool,
    site: String,
    pub zones: Vec<Zone>,
    pub networks: Vec<Network>,
    /// In the order in which they are checked, separately for each pair of
    /// zones. Those of a user come before those of the system.
    policies: Vec<Policy>,
    lists: Vec<Value>,
    next: u64,
}

impl Default for State {
    fn default() -> Self {
        Self::home()
    }
}

impl State {
    /// A home with an Internal and an IoT zone, and the rules that UniFi makes
    /// itself. Nothing is logged yet.
    pub fn home() -> Self {
        let mut state = Self {
            zone_based: true,
            site: String::new(),
            zones: Vec::new(),
            networks: Vec::new(),
            policies: Vec::new(),
            lists: Vec::new(),
            next: 0,
        };
        state.site = state.new_id();
        let main = state.add_network("Default", 1, "192.168.1.1", 24);
        let iot = state.add_network("IoT", 20, "192.168.20.1", 24);
        let internet = state.new_id();
        let internal = state.add_zone("Internal", true, &[main]);
        let external = state.add_zone("External", true, &[internet]);
        for name in ["Gateway", "Vpn", "Hotspot", "Dmz"] {
            state.add_zone(name, true, &[]);
        }
        let iot = state.add_zone("IoT", false, &[iot]);
        for zone in [&internal, &iot] {
            state.add_system_policy("Allow All Traffic", "ALLOW", zone, &external);
            state.add_system_policy("Allow Return Traffic", "ALLOW", &external, zone);
            state.add_system_policy("Block All Traffic", "BLOCK", &external, zone);
        }
        state
    }

    fn new_id(&mut self) -> String {
        self.next += 1;
        format!("00000000-0000-4000-8000-{:012x}", self.next)
    }

    pub fn add_network(&mut self, name: &str, vlan: u16, gateway: &str, prefix: u8) -> String {
        let id = self.new_id();
        self.networks.push(Network {
            id: id.clone(),
            name: name.into(),
            vlan,
            gateway: gateway.into(),
            prefix,
        });
        id
    }

    pub fn add_zone(&mut self, name: &str, system: bool, networks: &[String]) -> String {
        let id = self.new_id();
        self.zones.push(Zone {
            id: id.clone(),
            name: name.into(),
            system,
            networks: networks.to_vec(),
        });
        id
    }

    /// The id of the zone with this name, or an empty text.
    pub fn zone(&self, name: &str) -> String {
        let zone = self.zones.iter().find(|zone| zone.name == name);
        zone.map(|zone| zone.id.clone()).unwrap_or_default()
    }

    /// Adds a rule as a user would, after their other rules.
    pub fn add_policy(&mut self, name: &str, action: &str, from: &str, to: &str, log: bool) {
        let (from, to) = (self.zone(from), self.zone(to));
        let body = simple(name, action, &from, &to, log);
        self.insert(body, false);
    }

    fn add_system_policy(&mut self, name: &str, action: &str, from: &str, to: &str) {
        self.insert(simple(name, action, from, to, false), true);
    }

    fn insert(&mut self, body: Value, system: bool) -> String {
        let id = self.new_id();
        self.policies.push(Policy {
            id: id.clone(),
            system,
            body,
        });
        // Keeps the order otherwise.
        self.policies.sort_by_key(|policy| policy.system);
        id
    }

    /// Turns logging on for every rule from one zone to another.
    pub fn log_all(&mut self, from: &str, to: &str) {
        let pair = (self.zone(from), self.zone(to));
        for policy in &mut self.policies {
            if policy.pair() == (pair.0.as_str(), pair.1.as_str()) {
                policy.body["loggingEnabled"] = true.into();
            }
        }
    }

    pub(crate) fn answer(
        &mut self,
        method: &str,
        route: &[&str],
        query: &[(String, String)],
        body: &[u8],
    ) -> Answer {
        let route = match route {
            ["info"] => return get(method, json!({ "applicationVersion": VERSION })),
            ["sites"] => {
                let site = json!({
                    "id": self.site, "internalReference": "default", "name": "Default",
                });
                return get(method, page(vec![site], query)?);
            }
            ["sites", site, route @ ..] if *site == self.site => route,
            ["sites", ..] => return Err(Refusal::not_found("Site")),
            _ => return Err(Refusal::not_found("Page")),
        };
        if route.first() == Some(&"firewall") && !self.zone_based {
            return Err(Refusal::new(
                400,
                "api.firewall.zone-based-firewall-not-configured",
                "Zone Based Firewall is not configured",
            ));
        }
        let body = || {
            serde_json::from_slice::<Value>(body)
                .map_err(|_| Refusal::invalid("the request has no valid JSON"))
        };
        match (method, route) {
            ("GET", ["networks"]) => {
                let networks = self.networks.iter().map(|n| self.network(n, false));
                Ok((200, page(networks.collect(), query)?))
            }
            ("GET", ["networks", id]) => {
                let network = self.networks.iter().find(|network| network.id == *id);
                let network = network.ok_or_else(|| Refusal::not_found("Network"))?;
                Ok((200, self.network(network, true)))
            }
            ("GET", ["firewall", "zones"]) => {
                Ok((200, page(self.zones.iter().map(zone).collect(), query)?))
            }
            ("POST", ["firewall", "zones"]) => {
                let body = body()?;
                check::zone(&body)?;
                let networks: Vec<String> = texts(&body["networkIds"]);
                let id = self.add_zone(body["name"].as_str().unwrap_or_default(), false, &networks);
                let made = self.zones.iter().find(|zone| zone.id == id);
                Ok((201, made.map(zone).unwrap_or_default()))
            }
            ("GET", ["firewall", "policies"]) => {
                let policies = (0..self.policies.len()).map(|at| self.policy(at));
                Ok((200, page(policies.collect(), query)?))
            }
            ("POST", ["firewall", "policies"]) => {
                let body = body()?;
                self.check_policy(&body)?;
                let id = self.insert(body, false);
                Ok((201, self.policy(self.find(&id)?)))
            }
            (_, ["firewall", "policies", "ordering"]) => self.ordering(method, query, body),
            (_, ["firewall", "policies", id]) => {
                let at = self.find(id)?;
                match method {
                    "GET" => {}
                    "PATCH" => {
                        let patch = body()?;
                        check::policy_patch(&patch)?;
                        for (name, value) in check::object(&patch, "policy")? {
                            self.policies[at].body[name] = value.clone();
                        }
                    }
                    _ if self.policies[at].system => {
                        return Err(Refusal::invalid(
                            "a system-defined policy cannot be changed",
                        ));
                    }
                    "PUT" => {
                        let body = body()?;
                        self.check_policy(&body)?;
                        self.policies[at].body = body;
                    }
                    "DELETE" => {
                        self.policies.remove(at);
                        return Ok((200, Value::Null));
                    }
                    _ => return Err(not_allowed()),
                }
                Ok((200, self.policy(at)))
            }
            ("GET", ["traffic-matching-lists"]) => Ok((200, page(self.lists.clone(), query)?)),
            ("POST", ["traffic-matching-lists"]) => {
                let list = self.new_list(body()?)?;
                self.lists.push(list.clone());
                Ok((201, list))
            }
            (_, ["traffic-matching-lists", id]) => {
                let at = self.lists.iter().position(|list| list["id"] == *id);
                let at = at.ok_or_else(|| Refusal::not_found("Traffic matching list"))?;
                match method {
                    "GET" => {}
                    "PUT" => {
                        let mut list = self.new_list(body()?)?;
                        list["id"] = (*id).into();
                        self.lists[at] = list;
                    }
                    "DELETE" => {
                        let used = |policy: &Policy| policy.list_ids().any(|used| used == *id);
                        if self.policies.iter().any(used) {
                            return Err(Refusal::invalid("the list is used by a firewall policy"));
                        }
                        self.lists.remove(at);
                        return Ok((200, Value::Null));
                    }
                    _ => return Err(not_allowed()),
                }
                Ok((200, self.lists[at].clone()))
            }
            (_, ["networks" | "firewall" | "traffic-matching-lists", ..]) => Err(not_allowed()),
            _ => Err(Refusal::not_found("Page")),
        }
    }

    /// All of a user's rules for a pair of zones, in order. A change has to
    /// name every one of them.
    fn ordering(
        &mut self,
        method: &str,
        query: &[(String, String)],
        body: impl Fn() -> Result<Value, Refusal>,
    ) -> Answer {
        let zone = |name: &str| {
            let zone = query.iter().find(|(key, _)| key == name);
            let zone = zone.map(|(_, id)| id.clone());
            zone.ok_or_else(|| Refusal::invalid(format!("'{name}' is required")))
        };
        let from = zone("sourceFirewallZoneId")?;
        let to = zone("destinationFirewallZoneId")?;
        if ![&from, &to]
            .iter()
            .all(|id| self.zones.iter().any(|zone| zone.id == **id))
        {
            return Err(Refusal::not_found("Firewall zone"));
        }
        let theirs = |policy: &Policy| !policy.system && policy.pair() == (&from, &to);
        if method == "PUT" {
            let body = body()?;
            let order = &body["orderedFirewallPolicyIds"];
            let mut wanted = texts(&order["beforeSystemDefined"]);
            wanted.extend(texts(&order["afterSystemDefined"]));
            let mut current: Vec<_> = self.policies.iter().filter(|p| theirs(p)).collect();
            current.sort_by(|a, b| a.id.cmp(&b.id));
            let mut sorted = wanted.clone();
            sorted.sort();
            if !current.iter().map(|policy| &policy.id).eq(&sorted) {
                return Err(Refusal::new(
                    400,
                    "api.firewall.policy.ordering.not-all-firewall-policies-specified",
                    "Not all firewall policies are specified",
                ));
            }
            let place = |policy: &Policy| wanted.iter().position(|id| *id == policy.id);
            let (mut pair, others): (Vec<_>, Vec<_>) =
                self.policies.drain(..).partition(|policy| theirs(policy));
            pair.sort_by_key(place);
            pair.extend(others);
            self.policies = pair;
        } else if method != "GET" {
            return Err(not_allowed());
        }
        let ids: Vec<&str> = self
            .policies
            .iter()
            .filter(|policy| theirs(policy))
            .map(|policy| policy.id.as_str())
            .collect();
        Ok((
            200,
            json!({ "orderedFirewallPolicyIds": {
                "beforeSystemDefined": ids, "afterSystemDefined": [],
            } }),
        ))
    }

    fn check_policy(&self, body: &Value) -> Result<(), Refusal> {
        check::policy(body)?;
        for side in ["source", "destination"] {
            if !self
                .zones
                .iter()
                .any(|zone| body[side]["zoneId"] == zone.id)
            {
                return Err(Refusal::not_found("Firewall zone"));
            }
        }
        for id in list_ids(body) {
            if !self.lists.iter().any(|list| list["id"] == id) {
                return Err(Refusal::not_found("Traffic matching list"));
            }
        }
        Ok(())
    }

    fn new_list(&mut self, body: Value) -> Result<Value, Refusal> {
        check::list(&body)?;
        let mut list = json!({ "id": self.new_id() });
        for (name, value) in check::object(&body, "list")? {
            list[name] = value.clone();
        }
        Ok(list)
    }

    fn find(&self, id: &str) -> Result<usize, Refusal> {
        let at = self.policies.iter().position(|policy| policy.id == id);
        at.ok_or_else(|| Refusal::not_found("Firewall policy"))
    }

    fn policy(&self, at: usize) -> Value {
        let policy = &self.policies[at];
        // Numbered for each pair of zones.
        let same = |other: &&Policy| other.pair() == policy.pair() && other.system == policy.system;
        let place = self.policies[..at].iter().filter(same).count();
        let first = if policy.system {
            FIRST_SYSTEM_INDEX
        } else {
            FIRST_USER_INDEX
        };
        let mut answer = json!({
            "id": policy.id,
            "index": first + u64::try_from(place).unwrap_or(0),
            "metadata": { "origin": origin(policy.system) },
            "reportFlowEnabled": true,
        });
        for (name, value) in policy.body.as_object().into_iter().flatten() {
            answer[name] = value.clone();
        }
        answer
    }

    fn network(&self, network: &Network, details: bool) -> Value {
        let mut answer = json!({
            "management": "GATEWAY",
            "id": network.id,
            "name": network.name,
            "enabled": true,
            "vlanId": network.vlan,
            "metadata": { "origin": "USER_DEFINED" },
            "default": network.vlan == 1,
        });
        let zone = self
            .zones
            .iter()
            .find(|zone| zone.networks.contains(&network.id));
        if let Some(zone) = zone.filter(|_| self.zone_based) {
            answer["zoneId"] = zone.id.clone().into();
        }
        if details {
            answer["isolationEnabled"] = false.into();
            answer["cellularBackupEnabled"] = false.into();
            answer["internetAccessEnabled"] = true.into();
            answer["mdnsForwardingEnabled"] = true.into();
            answer["ipv4Configuration"] = json!({
                "autoScaleEnabled": false,
                "hostIpAddress": network.gateway,
                "prefixLength": network.prefix,
            });
        }
        answer
    }
}

impl Policy {
    fn pair(&self) -> (&str, &str) {
        let zone = |side: &str| self.body[side]["zoneId"].as_str().unwrap_or_default();
        (zone("source"), zone("destination"))
    }

    fn list_ids(&self) -> impl Iterator<Item = &str> {
        list_ids(&self.body)
    }
}

fn list_ids(policy: &Value) -> impl Iterator<Item = &str> {
    ["source", "destination"].into_iter().filter_map(|side| {
        policy[side]["trafficFilter"]["ipAddressFilter"]["trafficMatchingListId"].as_str()
    })
}

fn simple(name: &str, action: &str, from: &str, to: &str, log: bool) -> Value {
    let mut kind = json!({ "type": action });
    if action == "ALLOW" {
        kind["allowReturnTraffic"] = false.into();
    }
    json!({
        "enabled": true,
        "name": name,
        "action": kind,
        "source": { "zoneId": from },
        "destination": { "zoneId": to },
        "ipProtocolScope": { "ipVersion": "IPV4_AND_IPV6" },
        "loggingEnabled": log,
    })
}

fn zone(zone: &Zone) -> Value {
    json!({
        "id": zone.id,
        "name": zone.name,
        "networkIds": zone.networks,
        "metadata": if zone.system {
            json!({ "origin": "SYSTEM_DEFINED", "configurable": true })
        } else {
            json!({ "origin": "USER_DEFINED" })
        },
    })
}

fn origin(system: bool) -> &'static str {
    if system {
        "SYSTEM_DEFINED"
    } else {
        "USER_DEFINED"
    }
}

fn texts(list: &Value) -> Vec<String> {
    let items = list.as_array().into_iter().flatten();
    items.filter_map(Value::as_str).map(str::to_owned).collect()
}

fn not_allowed() -> Refusal {
    Refusal::new(405, "api.request.method-not-allowed", "Method not allowed")
}

fn get(method: &str, body: Value) -> Answer {
    if method == "GET" {
        Ok((200, body))
    } else {
        Err(not_allowed())
    }
}

/// At most 200 at a time, and 25 if the client does not say how many.
fn page(all: Vec<Value>, query: &[(String, String)]) -> Result<Value, Refusal> {
    let number = |name: &str, default: usize| {
        let text = query.iter().find(|(key, _)| key == name);
        text.map_or(Ok(default), |(_, text)| {
            text.parse::<usize>()
                .map_err(|_| Refusal::invalid(format!("'{name}' must be a number")))
        })
    };
    let (offset, limit) = (number("offset", 0)?, number("limit", 25)?);
    if limit > 200 {
        return Err(Refusal::invalid("'limit' must be at most 200"));
    }
    if query.iter().any(|(key, _)| key == "filter") {
        return Err(Refusal::invalid("the imitation has no filters"));
    }
    let total = all.len();
    let data: Vec<Value> = all.into_iter().skip(offset).take(limit).collect();
    Ok(json!({
        "offset": offset, "limit": limit, "count": data.len(), "totalCount": total, "data": data,
    }))
}
