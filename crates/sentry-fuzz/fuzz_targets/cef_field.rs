//! The CEF parser on raw log text, which includes names that devices choose.
#![no_main]

use libfuzzer_sys::fuzz_target;
use log_sentry_openobserve::cef;

fuzz_target!(|input: (&str, &str)| {
    let (extension, extra) = input;
    // Text with no header has no fields, but must not cause a panic.
    let _ = cef::field(extension, extra);

    let message = format!("0|Ubiquiti|UniFi Network|1.0|200|Threat Detected|7|{extension}");
    for key in ["src", "UNIFIsrcClientMac", extra] {
        let Some(value) = cef::field(&message, key) else {
            continue;
        };
        assert!(!value.is_empty() && value == value.trim());
        // The value has to be the one that follows the only `key=`.
        let assignment = format!("{key}=");
        let mut places = extension
            .match_indices(&assignment)
            .filter(|(at, _)| *at == 0 || extension[..*at].ends_with(' '))
            .map(|(at, _)| at + assignment.len());
        let place = places.next();
        assert!(place.is_some_and(|at| extension[at..].trim_start().starts_with(value)));
        assert!(places.next().is_none(), "an ambiguous key was accepted");
    }
});
