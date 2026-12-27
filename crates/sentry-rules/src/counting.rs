use rsigma_parser::Timespan;

use crate::INTERVAL_MINUTES;

/// The longest time that a rule can count over.
const MAX_MINUTES: u32 = 24 * 60;

/// The part of an older Sigma rule that counts matches, such as
/// `count(dst_port) by src_ip > 10`.
///
/// Sigma replaced this format, so its parser does not read it any more. The
/// rules for scans and floods still use it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Counting {
    /// Counts the different values of this field, or all rows without one.
    pub(crate) field: Option<String>,
    pub(crate) by: String,
    pub(crate) more_than: u64,
}

impl Counting {
    /// Takes the counting part out of a rule. Returns the rule without it, or
    /// `None` if the rule does not count.
    pub(crate) fn split(text: &str) -> Result<Option<(String, Self)>, String> {
        let mut counting = None;
        let mut rest = String::with_capacity(text.len());
        for line in text.lines() {
            let parts = line
                .trim_start()
                .starts_with("condition:")
                .then(|| line.split_once(" | "))
                .flatten();
            let kept = match parts {
                Some((condition, count)) => {
                    let count = Self::parse(count)
                        .ok_or("counts in a way that is not supported".to_owned())?;
                    if counting.replace(count).is_some() {
                        return Err("counts more than once".into());
                    }
                    condition
                }
                None => line,
            };
            rest.push_str(kept);
            rest.push('\n');
        }
        Ok(counting.map(|counting| (rest, counting)))
    }

    fn parse(text: &str) -> Option<Self> {
        let words: Vec<&str> = text.split_whitespace().collect();
        let [count, "by", by, ">", more_than] = words.as_slice() else {
            return None;
        };
        let field = count.strip_prefix("count(")?.strip_suffix(')')?;
        Some(Self {
            field: (!field.is_empty()).then(|| field.to_owned()),
            by: (*by).to_owned(),
            more_than: more_than.parse().ok()?,
        })
    }
}

/// How many minutes a rule counts over.
pub(crate) fn minutes(timeframe: Option<&str>) -> Result<u32, String> {
    let timeframe = timeframe.ok_or("does not say how long to count")?;
    Timespan::parse(timeframe)
        .ok()
        .filter(|time| time.seconds % 60 == 0)
        .and_then(|time| u32::try_from(time.seconds / 60).ok())
        .filter(|minutes| (1..=MAX_MINUTES).contains(minutes))
        .ok_or_else(|| format!("counts over {timeframe}, which is not supported"))
}

/// How much time one run of the rule covers.
pub(crate) fn period(minutes: u32) -> u32 {
    minutes.max(INTERVAL_MINUTES)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn takes_out_the_counting_part() {
        let text =
            "detection:\n    condition: selection | count(dst_port) by src_ip > 10\nlevel: high\n";
        let (rest, counting) = Counting::split(text).unwrap().unwrap();
        assert_eq!(rest, "detection:\n    condition: selection\nlevel: high\n");
        assert_eq!(
            counting,
            Counting {
                field: Some("dst_port".into()),
                by: "src_ip".into(),
                more_than: 10
            }
        );
        let (_, counting) = Counting::split("condition: a | count() by src_ip > 5")
            .unwrap()
            .unwrap();
        assert_eq!(counting.field, None);
        assert_eq!(Counting::split("condition: a or b"), Ok(None));
        assert_eq!(Counting::split("title: a | count() by b > 5"), Ok(None));
    }

    #[test]
    fn refuses_what_it_does_not_understand() {
        for count in [
            "sum(size) by src_ip > 5",
            "count() by src_ip < 5",
            "count() by src_ip > 5 and not b",
            "count() > 5",
            "count(a by b > 5",
            "near a",
        ] {
            assert!(Counting::split(&format!("condition: a | {count}")).is_err());
        }
        let twice = "condition: a | count() by b > 1\ncondition: a | count() by b > 1";
        assert!(Counting::split(twice).is_err());
    }

    #[test]
    fn reads_the_time() {
        assert_eq!(minutes(Some("1m")), Ok(1));
        assert_eq!(minutes(Some("24h")), Ok(1440));
        for text in [None, Some("30s"), Some("0m"), Some("2d"), Some("x")] {
            assert!(minutes(text).is_err());
        }
    }
}
