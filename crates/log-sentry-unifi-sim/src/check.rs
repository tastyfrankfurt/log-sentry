//! Checks request bodies against Ubiquiti's description of the API.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde_json::{Map, Value};

use crate::Refusal;

type Checked = Result<(), Refusal>;

pub(crate) fn object<'a>(value: &'a Value, at: &str) -> Result<&'a Map<String, Value>, Refusal> {
    value
        .as_object()
        .ok_or_else(|| Refusal::invalid(format!("'{at}' must be an object")))
}

/// Refuses fields that are not known, and says which one is missing.
fn fields(object: &Map<String, Value>, at: &str, required: &[&str], optional: &[&str]) -> Checked {
    if let Some(name) = required
        .iter()
        .find(|name| object.get(**name).is_none_or(serde_json::Value::is_null))
    {
        return Err(Refusal::invalid(format!("'{at}.{name}' must not be null")));
    }
    let known = |name: &str| required.contains(&name) || optional.contains(&name);
    match object.keys().find(|name| !known(name)) {
        Some(name) => Err(Refusal::invalid(format!("'{at}.{name}' is not known"))),
        None => Ok(()),
    }
}

fn boolean(object: &Map<String, Value>, at: &str, name: &str) -> Checked {
    match object.get(name) {
        None | Some(Value::Bool(_)) => Ok(()),
        Some(_) => Err(Refusal::invalid(format!("'{at}.{name}' must be a boolean"))),
    }
}

fn text<'a>(object: &'a Map<String, Value>, at: &str, name: &str) -> Result<&'a str, Refusal> {
    object
        .get(name)
        .and_then(Value::as_str)
        .filter(|text| !text.is_empty())
        .ok_or_else(|| Refusal::invalid(format!("'{at}.{name}' must be a text")))
}

fn one_of(value: &str, at: &str, allowed: &[&str]) -> Checked {
    if allowed.contains(&value) {
        Ok(())
    } else {
        let allowed = allowed.join(", ");
        Err(Refusal::invalid(format!("'{at}' must be one of {allowed}")))
    }
}

/// Not empty, and without repeats.
fn items<'a>(object: &'a Map<String, Value>, at: &str, name: &str) -> Result<&'a [Value], Refusal> {
    let items = object.get(name).and_then(Value::as_array);
    let items = items
        .filter(|items| !items.is_empty())
        .ok_or_else(|| Refusal::invalid(format!("'{at}.{name}' must have at least one item")))?;
    let mut seen = std::collections::HashSet::new();
    if items.iter().any(|item| !seen.insert(item.to_string())) {
        return Err(Refusal::invalid(format!(
            "'{at}.{name}' has a repeated item"
        )));
    }
    Ok(items)
}

pub(crate) fn policy(body: &Value) -> Checked {
    let policy = object(body, "policy")?;
    fields(
        policy,
        "policy",
        &[
            "action",
            "destination",
            "enabled",
            "ipProtocolScope",
            "loggingEnabled",
            "name",
            "source",
        ],
        &[
            "description",
            "connectionStateFilter",
            "ipsecFilter",
            "reportFlowEnabled",
            "schedule",
        ],
    )?;
    text(policy, "policy", "name")?;
    for name in ["enabled", "loggingEnabled", "reportFlowEnabled"] {
        boolean(policy, "policy", name)?;
    }

    let action = object(&policy["action"], "action")?;
    let kind = text(action, "action", "type")?;
    one_of(kind, "action.type", &["ALLOW", "BLOCK", "REJECT"])?;
    if kind == "ALLOW" {
        fields(action, "action", &["type", "allowReturnTraffic"], &[])?;
        boolean(action, "action", "allowReturnTraffic")?;
    } else {
        fields(action, "action", &["type"], &[])?;
    }

    let scope = object(&policy["ipProtocolScope"], "ipProtocolScope")?;
    fields(
        scope,
        "ipProtocolScope",
        &["ipVersion"],
        &["protocolFilter"],
    )?;
    one_of(
        text(scope, "ipProtocolScope", "ipVersion")?,
        "ipProtocolScope.ipVersion",
        &["IPV4", "IPV6", "IPV4_AND_IPV6"],
    )?;

    if policy.contains_key("connectionStateFilter") {
        for state in items(policy, "policy", "connectionStateFilter")? {
            one_of(
                state.as_str().unwrap_or_default(),
                "connectionStateFilter",
                &["NEW", "INVALID", "ESTABLISHED", "RELATED"],
            )?;
        }
    }
    for side in ["source", "destination"] {
        let end = object(&policy[side], side)?;
        fields(end, side, &["zoneId"], &["trafficFilter"])?;
        text(end, side, "zoneId")?;
        if let Some(filter) = end.get("trafficFilter") {
            traffic_filter(filter)?;
        }
    }
    Ok(())
}

/// Only the kinds of filter that log-sentry could use.
fn traffic_filter(filter: &Value) -> Checked {
    let at = "trafficFilter";
    let filter = object(filter, at)?;
    match text(filter, at, "type")? {
        "IP_ADDRESS" => {
            fields(
                filter,
                at,
                &["type", "ipAddressFilter"],
                &["portFilter", "macAddressFilter"],
            )?;
            let at = "ipAddressFilter";
            let addresses = object(&filter[at], at)?;
            boolean(addresses, at, "matchOpposite")?;
            match text(addresses, at, "type")? {
                "IP_ADDRESSES" => {
                    fields(addresses, at, &["type", "matchOpposite", "items"], &[])?;
                    for item in items(addresses, at, "items")? {
                        let v4 = address_item(item, true);
                        v4.or_else(|_| address_item(item, false))?;
                    }
                    Ok(())
                }
                "TRAFFIC_MATCHING_LIST" => {
                    let list = "trafficMatchingListId";
                    fields(addresses, at, &["type", "matchOpposite", list], &[])
                }
                _ => Err(Refusal::invalid("'ipAddressFilter.type' is not known")),
            }
        }
        "DOMAIN" => {
            fields(filter, at, &["type", "domainFilter"], &["portFilter"])?;
            let at = "domainFilter";
            let domains = object(&filter[at], at)?;
            fields(domains, at, &["type", "domains"], &[])?;
            if items(domains, at, "domains")?.len() > 10_000 {
                return Err(Refusal::invalid("'domainFilter.domains' is too long"));
            }
            Ok(())
        }
        other => Err(Refusal::invalid(format!(
            "the imitation has no '{other}' filter"
        ))),
    }
}

/// Only whether to log can be changed on its own.
pub(crate) fn policy_patch(body: &Value) -> Checked {
    let patch = object(body, "policy")?;
    let known = ["loggingEnabled", "reportFlowEnabled"];
    fields(patch, "policy", &[], &known)?;
    known
        .iter()
        .try_for_each(|name| boolean(patch, "policy", name))
}

pub(crate) fn zone(body: &Value) -> Checked {
    let zone = object(body, "zone")?;
    fields(zone, "zone", &["name", "networkIds"], &[])?;
    text(zone, "zone", "name")?;
    if zone["networkIds"].is_array() {
        Ok(())
    } else {
        Err(Refusal::invalid("'zone.networkIds' must be a list"))
    }
}

pub(crate) fn list(body: &Value) -> Checked {
    let list = object(body, "list")?;
    fields(list, "list", &["type", "name", "items"], &[])?;
    text(list, "list", "name")?;
    let entries = items(list, "list", "items")?;
    // The description has no limit, but people saw a gateway refuse all of its
    // settings with a longer list.
    if entries.len() > 10_000 {
        return Err(Refusal::invalid("'list.items' is too long"));
    }
    match text(list, "list", "type")? {
        "IPV4_ADDRESSES" => entries.iter().try_for_each(|item| address_item(item, true)),
        "IPV6_ADDRESSES" => entries
            .iter()
            .try_for_each(|item| address_item(item, false)),
        "PORTS" => entries.iter().try_for_each(port_item),
        _ => Err(Refusal::invalid("'list.type' is not known")),
    }
}

fn address_item(item: &Value, v4: bool) -> Checked {
    let object = object(item, "item")?;
    let address = |name| {
        let text = text(object, "item", name)?;
        let valid = if v4 {
            text.parse::<Ipv4Addr>().is_ok()
        } else {
            text.parse::<Ipv6Addr>().is_ok()
        };
        if valid {
            Ok(())
        } else {
            Err(Refusal::invalid(format!("'{text}' is not an address")))
        }
    };
    match text(object, "item", "type")? {
        "IP_ADDRESS" => {
            fields(object, "item", &["type", "value"], &[])?;
            address("value")
        }
        "SUBNET" => {
            fields(object, "item", &["type", "value"], &[])?;
            let subnet = text(object, "item", "value")?;
            let valid = subnet.split_once('/').is_some_and(|(address, bits)| {
                let family = address.parse::<IpAddr>().is_ok_and(|a| a.is_ipv4() == v4);
                family
                    && bits
                        .parse::<u8>()
                        .is_ok_and(|b| b <= if v4 { 32 } else { 128 })
            });
            if valid {
                Ok(())
            } else {
                Err(Refusal::invalid(format!("'{subnet}' is not a subnet")))
            }
        }
        "IP_ADDRESS_RANGE" if v4 => {
            fields(object, "item", &["type", "start", "stop"], &[])?;
            address("start")?;
            address("stop")
        }
        _ => Err(Refusal::invalid("'item.type' is not known")),
    }
}

fn port_item(item: &Value) -> Checked {
    let object = object(item, "item")?;
    let names: &[&str] = match text(object, "item", "type")? {
        "PORT_NUMBER" => &["value"],
        "PORT_NUMBER_RANGE" => &["start", "stop"],
        _ => return Err(Refusal::invalid("'item.type' is not known")),
    };
    let valid = |name: &&str| {
        let port = object.get(*name).and_then(Value::as_u64);
        port.is_some_and(|port| (1..=65535).contains(&port))
    };
    if names.iter().all(valid) {
        Ok(())
    } else {
        Err(Refusal::invalid("a port must be from 1 to 65535"))
    }
}
