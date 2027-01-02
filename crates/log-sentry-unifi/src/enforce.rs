use std::{collections::HashMap, time::Duration};

use log_sentry_control::{
    AddressList, Applied, BlockRule, Direction, Enforcer, Family, Firewall, FirewallFuture, Layout,
    Position, Wanted, is_own_list,
};
use log_sentry_detection::Network;
use reqwest::Method;
use serde_json::{Map, Value, json};
use tracing::info;

use crate::{
    UniFi, UniFiConfig, UniFiError,
    api::{self, Ids, Item, ListId, MatchingList, Ordering},
    client::{ORDER_INCOMPLETE, ORDER_REFUSED, USER_DEFINED, find_internet, is_own_rule},
};

/// UniFi's own limit for a list. Other tools report that the gateway refuses all
/// of its settings if a list is longer, so this must never be tried.
const MAX_ENTRIES: usize = 10_000;
/// In the description of each rule, next to the prefix of its name.
pub(crate) const MARKER: &str = "Made by log-sentry";
const DESCRIPTION: &str = "Made by log-sentry. It undoes changes to this rule, but if you turn the \
                           rule off, it stays off. \"sentry-cli control remove\" removes it.";
/// A long list takes the gateway a while.
const WRITE_TIMEOUT: Duration = Duration::from_secs(120);

/// A UniFi gateway that log-sentry may change. [`UniFi`] can only read.
#[derive(Debug, Clone)]
pub struct UniFiEnforcer(UniFi);

impl UniFiEnforcer {
    pub fn new(config: UniFiConfig) -> Result<Self, UniFiError> {
        UniFi::new(config).map(Self)
    }
}

impl Firewall for UniFiEnforcer {
    fn name(&self) -> &'static str {
        self.0.name()
    }

    fn layout(&self) -> FirewallFuture<'_, Layout> {
        self.0.layout()
    }

    fn export(&self) -> FirewallFuture<'_, Value> {
        self.0.export()
    }
}

impl Enforcer for UniFiEnforcer {
    fn max_entries(&self) -> usize {
        MAX_ENTRIES
    }

    fn apply<'a>(&'a self, wanted: &'a Wanted, dry_run: bool) -> FirewallFuture<'a, Applied> {
        Box::pin(async move {
            let run = Run {
                site: self.0.site().await?,
                unifi: &self.0,
                dry_run,
                applied: Applied::default(),
            };
            Ok(run.apply(wanted).await?)
        })
    }
}

struct Run<'a> {
    unifi: &'a UniFi,
    site: String,
    dry_run: bool,
    applied: Applied,
}

/// The ids of the lists and zones, by name. In a dry run, new lists have none.
#[derive(Default)]
struct Known {
    lists: HashMap<String, String>,
    zones: HashMap<String, String>,
}

impl Run<'_> {
    /// First the lists, then the rules that use them and their order, and only
    /// then what is no longer needed. So at any moment, what is blocked is what
    /// the old or the new settings say.
    async fn apply(mut self, wanted: &Wanted) -> Result<Applied, UniFiError> {
        // First, because it says whether the zone-based firewall is on.
        let zones: Vec<api::Zone> = self.unifi.list(&self.at(&["firewall", "zones"])).await?;
        let policies = self.policies().await?;
        let lists: Vec<ListId> = self
            .unifi
            .list(&self.at(&["traffic-matching-lists"]))
            .await?;
        let internet = find_internet(&zones)?.id.clone();
        let mut known = Known {
            zones: zones.into_iter().map(|zone| (zone.name, zone.id)).collect(),
            ..Known::default()
        };

        let (own_lists, _): (Vec<_>, Vec<_>) =
            lists.into_iter().partition(|list| is_own_list(&list.name));
        for list in &wanted.lists {
            self.put_list(list, &own_lists, wanted.refresh, &mut known)
                .await?;
        }
        let (own, others): (Vec<_>, Vec<_>) = policies.iter().partition(|policy| is_ours(policy));
        let mut kept = Vec::new();
        for rule in &wanted.rules {
            let body = body(rule, &internet, &known)?;
            let old = own.iter().find(|policy| policy["name"] == rule.name);
            kept.push(self.put_rule(&rule.name, body, old.copied()).await?);
        }
        self.order(wanted, &kept, &internet, &known).await?;
        self.remove(&own, &kept, &others, &own_lists, wanted)
            .await?;
        if !self.dry_run && !self.applied.changes.is_empty() {
            self.verify(wanted, &internet, &known).await?;
        }
        Ok(self.applied)
    }

    fn at(&self, path: &[&str]) -> Vec<String> {
        let start = ["sites", self.site.as_str()];
        let parts = start.iter().chain(path);
        parts.map(|&part| part.to_owned()).collect()
    }

    async fn policies(&self) -> Result<Vec<Value>, UniFiError> {
        self.unifi.list(&self.at(&["firewall", "policies"])).await
    }

    /// Notes a change. Returns whether it should really be made.
    fn change(&mut self, text: String) -> bool {
        if !self.dry_run {
            // Also shows how far it came if a later step fails.
            info!("changing the firewall: {text}");
        }
        self.applied.changes.push(text);
        !self.dry_run
    }

    async fn write(
        &self,
        method: Method,
        path: &[&str],
        query: &[(&str, &str)],
        body: Option<&Value>,
    ) -> Result<Value, UniFiError> {
        self.unifi
            .write(method, &self.at(path), query, body, WRITE_TIMEOUT)
            .await
    }

    async fn put_list(
        &mut self,
        list: &AddressList,
        existing: &[ListId],
        refresh: bool,
        known: &mut Known,
    ) -> Result<(), UniFiError> {
        let count = list.networks.len();
        if count > MAX_ENTRIES {
            return Err(UniFiError::TooManyEntries(count));
        }
        let name = &list.name;
        let body = json!({
            "type": match list.family {
                Family::V4 => "IPV4_ADDRESSES",
                Family::V6 => "IPV6_ADDRESSES",
            },
            "name": name,
            "items": list.networks.iter().map(|&network| item(network)).collect::<Vec<_>>(),
        });
        let Some(old) = existing.iter().find(|old| old.name == *name) else {
            if self.change(format!("add the list \"{name}\", entries: {count}")) {
                let path = ["traffic-matching-lists"];
                let made = self.write(Method::POST, &path, &[], Some(&body)).await?;
                known.lists.insert(name.clone(), id(&made)?.to_owned());
            }
            return Ok(());
        };
        known.lists.insert(name.clone(), old.id.clone());
        if !refresh {
            return Ok(());
        }
        let path = ["traffic-matching-lists", old.id.as_str()];
        let current: MatchingList = self.unifi.get(&self.at(&path), None).await?;
        // What log-sentry cannot read is not from log-sentry, so it goes.
        let entries: Vec<Option<Network>> = current.items.iter().map(Item::network).collect();
        let removed = entries
            .iter()
            .filter(|entry| entry.is_none_or(|entry| list.networks.binary_search(&entry).is_err()))
            .count();
        let added = (count + removed).saturating_sub(entries.len());
        if (added, removed) != (0, 0)
            && self.change(format!(
                "change the list \"{name}\", entries: {count}, new: {added}, gone: {removed}"
            ))
        {
            self.write(Method::PUT, &path, &[], Some(&body)).await?;
        }
        Ok(())
    }

    /// Returns the id of the rule, or nothing in a dry run that would make it.
    async fn put_rule(
        &mut self,
        name: &str,
        mut body: Map<String, Value>,
        old: Option<&Value>,
    ) -> Result<Option<String>, UniFiError> {
        let Some(old) = old else {
            if !self.change(format!("add the rule \"{name}\"")) {
                return Ok(None);
            }
            let path = ["firewall", "policies"];
            let body = Value::Object(body);
            let made = self.write(Method::POST, &path, &[], Some(&body)).await?;
            return Ok(Some(id(&made)?.to_owned()));
        };
        let id = id(old)?;
        // Someone may turn a rule off in a hurry, because it blocks too much.
        if old["enabled"] == false {
            self.applied.warnings.push(format!(
                "the rule \"{name}\" is turned off in UniFi, so it blocks nothing. log-sentry \
                 leaves it off"
            ));
        }
        for setting in ["enabled", "reportFlowEnabled"] {
            if let Some(value) = old.get(setting).filter(|value| !value.is_null()) {
                body.insert(setting.to_owned(), value.clone());
            }
        }
        let body = Value::Object(body);
        if !has(old, &body) && self.change(format!("change the rule \"{name}\"")) {
            let path = ["firewall", "policies", id];
            self.write(Method::PUT, &path, &[], Some(&body)).await?;
        }
        Ok(Some(id.to_owned()))
    }

    /// Puts the rules in their place among the user's own, whose order stays the
    /// same.
    async fn order(
        &mut self,
        wanted: &Wanted,
        ids: &[Option<String>],
        internet: &str,
        known: &Known,
    ) -> Result<(), UniFiError> {
        let mut groups: Vec<(&str, Direction, Position, Vec<Option<&str>>)> = Vec::new();
        for (rule, id) in wanted.rules.iter().zip(ids) {
            let id = id.as_deref();
            match groups
                .iter_mut()
                .find(|group| (group.0, group.1) == (rule.zone.as_str(), rule.direction))
            {
                Some(group) => group.3.push(id),
                None => groups.push((&rule.zone, rule.direction, rule.position, vec![id])),
            }
        }
        if groups.is_empty() {
            return Ok(());
        }
        // Read again, because new rules change the numbers of the others.
        let policies = self.policies().await?;
        for (zone, direction, position, ids) in groups {
            let zone_id = zone_id(known, zone)?;
            let (from, to) = match direction {
                Direction::Outgoing => (zone_id, internet),
                Direction::Incoming => (internet, zone_id),
            };
            let query = [
                ("sourceFirewallZoneId", from),
                ("destinationFirewallZoneId", to),
            ];
            let pair = format!("{zone} {}", direction.as_str());
            self.order_pair(&pair, &query, position, &ids, &policies)
                .await?;
        }
        Ok(())
    }

    async fn order_pair(
        &mut self,
        pair: &str,
        query: &[(&str, &str)],
        position: Position,
        ids: &[Option<&str>],
        policies: &[Value],
    ) -> Result<(), UniFiError> {
        let path = ["firewall", "policies", "ordering"];
        let rules: Vec<&Value> = policies
            .iter()
            .filter(|policy| {
                let ends = ["source", "destination"].map(|side| policy[side]["zoneId"].as_str());
                ends == [Some(query[0].1), Some(query[1].1)]
            })
            .collect();
        let index = |policy: &Value| policy["index"].as_i64().unwrap_or(i64::MAX);
        let is_own = |policy: &Value| ids.contains(&policy["id"].as_str());
        // The number that a rule would have without log-sentry, so that its own
        // rules do not change where it goes.
        let number = |id: &str| {
            let policy = rules.iter().find(|policy| policy["id"] == id)?;
            let own = rules
                .iter()
                .filter(|rule| is_own(rule) && index(rule) < index(policy));
            index(policy).checked_sub(i64::try_from(own.count()).ok()?)
        };
        let mut refused = false;
        // Twice, because someone can add a rule at the same moment.
        for attempt in 0..2 {
            let current = self.unifi.read(&self.at(&path), query).await?;
            let Ordering { ids: old } = current;
            let is_new = |id: &String| ids.contains(&Some(id));
            let others: Vec<&String> = old.before.iter().filter(|&id| !is_new(id)).collect();
            let known: Vec<&str> = ids.iter().copied().flatten().collect();
            let listed = |id: &&str| old.before.iter().chain(&old.after).any(|old| old == id);
            if !known.iter().all(listed) {
                refused = true;
                break;
            }
            if others.is_empty() && !old.after.iter().any(is_new) {
                // Nothing to be before or after. The order among each other does
                // not matter, because all of them block.
                return Ok(());
            }
            let at = match position {
                Position::Before => 0,
                Position::After => others.len(),
                Position::At(first) => others
                    .iter()
                    .position(|id| number(id).is_some_and(|number| number >= first))
                    .unwrap_or(others.len()),
            };
            let (first, last) = others.split_at(at);
            let texts = |ids: &[&String]| ids.iter().map(|&id| id.clone()).collect::<Vec<_>>();
            let new = Ids {
                before: [
                    texts(first),
                    known.iter().map(|&id| id.to_owned()).collect(),
                    texts(last),
                ]
                .concat(),
                after: old
                    .after
                    .iter()
                    .filter(|&id| !is_new(id))
                    .cloned()
                    .collect(),
            };
            if new == old && known.len() == ids.len() {
                return Ok(());
            }
            if attempt == 0 {
                let place = match (first.len(), last.len()) {
                    (0, 0) => "in front of UniFi's own rules".to_owned(),
                    (0, count) => format!("before your {count} custom rules"),
                    (count, 0) => format!("after your {count} custom rules"),
                    (before, after) => {
                        format!("after {before} and before {after} of your custom rules")
                    }
                };
                if !self.change(format!("put the rules for {pair} {place}")) {
                    return Ok(());
                }
            }
            let body = json!(Ordering { ids: new });
            match self.write(Method::PUT, &path, query, Some(&body)).await {
                Ok(_) => return Ok(()),
                Err(UniFiError::Status { code, .. }) if code == ORDER_REFUSED => {
                    refused = true;
                    break;
                }
                Err(UniFiError::Status { code, .. })
                    if code == ORDER_INCOMPLETE && attempt == 0 => {}
                Err(error) => return Err(error),
            }
        }
        // It only matters if there is a rule that could be in the way.
        let first = rules
            .iter()
            .filter(|rule| is_own(rule))
            .map(|rule| index(rule))
            .min();
        let others = rules.iter().any(|rule| {
            let custom = rule["metadata"]["origin"] == USER_DEFINED;
            let allows = rule["action"]["type"] == "ALLOW" && rule["enabled"] == true;
            !is_own(rule) && (custom || allows && first.is_some_and(|first| index(rule) < first))
        });
        if refused && others {
            self.applied.warnings.push(format!(
                "UniFi does not let log-sentry move its rules for {pair}, so they are not where \
                 the settings say. What other rules allow there may not be blocked. Move \
                 the rules in UniFi if you can"
            ));
        }
        Ok(())
    }

    /// Removes the rules and lists of log-sentry that are not wanted.
    async fn remove(
        &mut self,
        own: &[&Value],
        kept: &[Option<String>],
        others: &[&Value],
        lists: &[ListId],
        wanted: &Wanted,
    ) -> Result<(), UniFiError> {
        for policy in own {
            let id = id(policy)?;
            if kept.iter().flatten().any(|kept| kept == id) {
                continue;
            }
            let name = policy["name"].as_str().unwrap_or_default();
            if self.change(format!("remove the rule \"{name}\"")) {
                self.delete(&["firewall", "policies", id]).await?;
            }
        }
        for list in lists {
            // The first with a name is the one that is used.
            let first = lists.iter().find(|other| other.name == list.name);
            let used = wanted.lists.iter().any(|wanted| wanted.name == list.name)
                && first.is_some_and(|first| first.id == list.id);
            if used {
                continue;
            }
            let name = &list.name;
            if others
                .iter()
                .any(|policy| policy.to_string().contains(&list.id))
            {
                self.applied.warnings.push(format!(
                    "the list \"{name}\" stays, because one of your own rules uses it"
                ));
            } else if self.change(format!("remove the list \"{name}\"")) {
                self.delete(&["traffic-matching-lists", &list.id]).await?;
            }
        }
        Ok(())
    }

    async fn delete(&self, path: &[&str]) -> Result<(), UniFiError> {
        match self.write(Method::DELETE, path, &[], None).await {
            // Someone else removed it at the same moment.
            Ok(_) | Err(UniFiError::NotFound(_)) => Ok(()),
            Err(error) => Err(error),
        }
    }

    /// Reads the rules again. An answer that says "done" is not enough.
    async fn verify(
        &self,
        wanted: &Wanted,
        internet: &str,
        known: &Known,
    ) -> Result<(), UniFiError> {
        let policies = self.policies().await?;
        for rule in &wanted.rules {
            let mut expected = body(rule, internet, known)?;
            expected.remove("enabled");
            let expected = Value::Object(expected);
            let found = policies.iter().filter(|policy| is_ours(policy));
            if !found.into_iter().any(|policy| has(policy, &expected)) {
                return Err(UniFiError::NotStored(rule.name.clone()));
            }
        }
        let left = policies.iter().filter(|policy| is_ours(policy)).count();
        if left > wanted.rules.len() {
            return Err(UniFiError::NotRemoved(left - wanted.rules.len()));
        }
        Ok(())
    }
}

fn is_ours(policy: &Value) -> bool {
    is_own_rule(
        policy["name"].as_str().unwrap_or_default(),
        policy["description"].as_str(),
    )
}

fn id(value: &Value) -> Result<&str, UniFiError> {
    value["id"].as_str().ok_or(UniFiError::NoId)
}

fn zone_id<'a>(known: &'a Known, zone: &str) -> Result<&'a str, UniFiError> {
    let id = known.zones.get(zone);
    id.map(String::as_str)
        .ok_or_else(|| UniFiError::NoZone(zone.to_owned()))
}

/// Whether a value has all of `expected`. UniFi adds fields of its own.
fn has(value: &Value, expected: &Value) -> bool {
    let (Value::Object(value), Value::Object(expected)) = (value, expected) else {
        return value == expected;
    };
    // Without a filter, a rule is for everything. So a filter that should not
    // be there is a difference too.
    let filter = "trafficFilter";
    let same_filter = expected.contains_key(filter) || value.get(filter).is_none_or(Value::is_null);
    same_filter
        && expected.iter().all(|(name, field)| match value.get(name) {
            Some(value) => has(value, field),
            None => *field == false,
        })
}

fn item(network: Network) -> Value {
    match network.single() {
        Some(address) => json!({ "type": "IP_ADDRESS", "value": address }),
        None => json!({ "type": "SUBNET", "value": network.to_string() }),
    }
}

/// The rule in UniFi's form. It only looks at new connections. That costs the
/// least, and answers to connections that are allowed still get through.
fn body(rule: &BlockRule, internet: &str, known: &Known) -> Result<Map<String, Value>, UniFiError> {
    let filter = |list: &str, all_others: bool| {
        // Only empty in a dry run, for a list that does not exist yet.
        let id = known.lists.get(list).cloned().unwrap_or_default();
        json!({
            "type": "IP_ADDRESS",
            "ipAddressFilter": {
                "type": "TRAFFIC_MATCHING_LIST",
                "trafficMatchingListId": id,
                "matchOpposite": all_others,
            },
        })
    };
    let mut home = json!({ "zoneId": zone_id(known, &rule.zone)? });
    if let Some(except) = &rule.except {
        home["trafficFilter"] = filter(except, true);
    }
    let outside = json!({ "zoneId": internet, "trafficFilter": filter(&rule.blocked, false) });
    let (source, destination) = match rule.direction {
        Direction::Outgoing => (home, outside),
        Direction::Incoming => (outside, home),
    };
    let fields = [
        ("enabled", json!(true)),
        ("name", json!(rule.name)),
        ("description", json!(DESCRIPTION)),
        ("action", json!({ "type": "BLOCK" })),
        ("source", source),
        ("destination", destination),
        (
            "ipProtocolScope",
            json!({
                "ipVersion": match rule.family {
                    Family::V4 => "IPV4",
                    Family::V6 => "IPV6",
                },
            }),
        ),
        ("connectionStateFilter", json!(["NEW"])),
        // Otherwise nobody can see what it blocked.
        ("loggingEnabled", json!(true)),
    ];
    Ok(fields
        .map(|(name, value)| (name.to_owned(), value))
        .into_iter()
        .collect())
}
