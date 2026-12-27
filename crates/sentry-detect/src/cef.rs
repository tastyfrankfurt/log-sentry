//! Reads CEF, the format that UniFi uses for IPS alerts.

/// Reads the value of `key` from the extension part of a CEF message.
///
/// Values can contain spaces and are not escaped reliably, so a device could
/// put `key=value` in its own name. If a key appears twice there is no way to
/// tell which one is real, and the result is `None`.
pub fn field<'a>(message: &'a str, key: &str) -> Option<&'a str> {
    match values(message, key).as_slice() {
        [value] if !value.is_empty() => Some(value),
        _ => None,
    }
}

/// Whether `key` appears more than once, so that its real value is not known.
pub fn is_ambiguous(message: &str, key: &str) -> bool {
    values(message, key).len() > 1
}

/// Every value that `key` could have.
fn values<'a>(message: &'a str, key: &str) -> Vec<&'a str> {
    // The extension follows seven fields that are separated by "|". UniFi's
    // syslog prefix has already taken "CEF:", but not the version number.
    let Some(extension) = message.splitn(8, '|').nth(7) else {
        return Vec::new();
    };
    let mut keys = Vec::new();
    let mut previous = 0;
    for (equals, _) in extension.match_indices('=') {
        // Only looks back to the previous "=", so that a message made of "="
        // does not take quadratic time. A name never holds one anyway.
        let since = &extension[previous..equals];
        let space = since.rfind(' ');
        let start = previous + space.map_or(0, |space| space + 1);
        let name = &extension[start..equals];
        let follows_space = space.is_some() || previous == 0;
        previous = equals + 1;
        if follows_space
            && !name.is_empty()
            && name.bytes().all(|byte| byte.is_ascii_alphanumeric())
        {
            keys.push((start, equals, name));
        }
    }
    keys.iter()
        .enumerate()
        .filter(|(_, (_, _, name))| *name == key)
        .filter_map(|(index, (_, equals, _))| {
            let end = keys
                .get(index + 1)
                .map_or(extension.len(), |(start, _, _)| *start);
            extension.get(equals + 1..end).map(str::trim)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEADER: &str = "0|Ubiquiti|UniFi Network|1.0|200|Threat Detected|7|";

    #[test]
    fn reads_values_with_spaces() {
        let message = format!("{HEADER}src=10.0.0.5 name=My Phone a:b msg=All done.");
        assert_eq!(field(&message, "src"), Some("10.0.0.5"));
        assert_eq!(field(&message, "name"), Some("My Phone a:b"));
        assert_eq!(field(&message, "msg"), Some("All done."));
        assert_eq!(field(&message, "dst"), None);
    }

    #[test]
    fn ignores_a_key_that_appears_twice() {
        let message = format!("{HEADER}name=evil src=10.0.0.9 src=10.0.0.5 dst=1.1.1.1");
        assert_eq!(field(&message, "src"), None);
        assert!(is_ambiguous(&message, "src"));
        assert!(!is_ambiguous(&message, "dst"));
        assert_eq!(field(&message, "dst"), Some("1.1.1.1"));
    }

    #[test]
    fn text_that_is_not_cef_has_no_fields() {
        assert_eq!(field("src=10.0.0.5", "src"), None);
    }
}
