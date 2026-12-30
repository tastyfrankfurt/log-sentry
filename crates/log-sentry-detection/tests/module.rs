//! A detection module that has nothing to do with OpenObserve. It shows that
//! the shared part only needs what the traits promise.
#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use std::sync::{Arc, Mutex};

use log_sentry_detection::{
    Archive, Connections, Details, DetectionModule, Level, Lookups, Match, ModuleError,
    ModuleFuture, Origin, Rule, RuleConverter, RuleFile, SentinelSearch, SigmaRequest, SigmaSearch,
    Sources, UpdateError, Updater, UpdaterOptions, convert, kql,
};
use rsigma_parser::LogSource;
use sentry_core::TimeRange;
use serde_json::{Value, json};

const NOW: i64 = 1_800_000_000_000_000;

/// Keeps everything in memory and has a query language of its own.
#[derive(Debug, Default)]
struct Memory {
    installed: Mutex<Vec<String>>,
    stored: Mutex<Vec<Match>>,
    /// Refuses this rule once.
    refuses: Mutex<Option<String>>,
}

impl RuleConverter for Memory {
    fn reads(&self, source: &LogSource) -> bool {
        source.category.as_deref() == Some("proxy")
    }

    fn sigma(&self, request: &SigmaRequest<'_>) -> Result<SigmaSearch, String> {
        Ok(SigmaSearch {
            search: format!("find {}", request.details.title),
            condition: request.details.title.clone(),
        })
    }

    fn sentinel(
        &self,
        _: &kql::Program,
        _: kql::Counting,
        _: &Details,
    ) -> Result<SentinelSearch, String> {
        Err("is for other logs".into())
    }
}

impl DetectionModule for Memory {
    fn name(&self) -> &'static str {
        "Memory"
    }

    fn converter(&self) -> &dyn RuleConverter {
        self
    }

    fn schedules(&self, rule: &Rule) -> bool {
        rule.period_minutes < 60
    }

    fn install<'a>(&'a self, rules: &'a [Rule]) -> ModuleFuture<'a, ()> {
        Box::pin(async move {
            let ids: Vec<String> = rules.iter().map(|rule| rule.id.clone()).collect();
            let refused = self.refuses.lock().unwrap().take();
            *self.installed.lock().unwrap() = ids;
            match refused {
                Some(id) => Err(ModuleError::Rejected(id)),
                None => Ok(()),
            }
        })
    }

    fn search<'a>(
        &'a self,
        rule: &'a Rule,
        range: TimeRange,
        _: usize,
    ) -> ModuleFuture<'a, Vec<Match>> {
        Box::pin(async move {
            let row = json!({ "search": rule.search, "last_seen": range.end });
            Ok(vec![row.as_object().unwrap().clone()])
        })
    }

    fn store<'a>(&'a self, matches: &'a [Match]) -> ModuleFuture<'a, ()> {
        Box::pin(async move {
            self.stored.lock().unwrap().extend_from_slice(matches);
            Ok(())
        })
    }

    fn connections(&self, _: TimeRange, _: usize) -> ModuleFuture<'_, Connections> {
        Box::pin(async {
            Ok(Connections {
                rows: Vec::new(),
                truncated: false,
                source_stream: "memory",
            })
        })
    }

    fn lookups(&self, _: TimeRange, _: usize) -> ModuleFuture<'_, Lookups> {
        Box::pin(async {
            Ok(Lookups {
                rows: Vec::new(),
                truncated: false,
                source_stream: "memory",
            })
        })
    }
}

fn rule(id: &str, period_minutes: u32) -> Rule {
    Rule {
        id: id.into(),
        title: id.into(),
        level: Level::High,
        search: format!("find {id}"),
        period_minutes,
        look_back_minutes: None,
        origin: Origin::Sigma,
    }
}

/// The updater with rules that version 0.2.0 saved.
fn updater(module: &Arc<Memory>, state: &std::path::Path) -> Updater {
    let rules = [("a", 15), ("b", 15), ("daily", 1440)].map(|(id, minutes)| {
        json!({ "id": id, "title": id, "level": "high", "sql": format!("find {id}"),
            "period_minutes": minutes, "origin": "sigma" })
    });
    let saved = json!({ "installed": { "commit": "c", "rules": rules }, "previous": [],
        "disabled": [], "paused": false, "updated_at": null });
    std::fs::write(state.join("rules.json"), saved.to_string()).unwrap();
    let sources = Sources {
        sigma: String::new(),
        sentinel: None,
    };
    let module: Arc<dyn DetectionModule> = Arc::<Memory>::clone(module);
    Updater::new(sources, module, UpdaterOptions::default(), state)
}

#[tokio::test]
async fn runs_what_the_module_cannot_schedule() {
    let state = tempfile::tempdir().unwrap();
    let module = Arc::new(Memory::default());
    let updater = updater(&module, state.path());
    let expected = [rule("a", 15), rule("b", 15), rule("daily", 1440)];
    assert_eq!(updater.state().unwrap().installed.rules, expected);

    assert_eq!(updater.count(NOW).await.unwrap(), 1);
    let stored = module.stored.lock().unwrap();
    assert_eq!(stored[0].get("search"), Some(&Value::from("find daily")));
}

#[tokio::test]
async fn a_failed_install_puts_the_earlier_rules_back() {
    let state = tempfile::tempdir().unwrap();
    let module = Arc::new(Memory::default());
    let updater = updater(&module, state.path());

    *module.refuses.lock().unwrap() = Some("b".into());
    let error = updater.disable("a").await.unwrap_err();
    assert!(matches!(error, UpdateError::Install(_)), "{error}");
    assert_eq!(*module.installed.lock().unwrap(), ["a", "b", "daily"]);
    assert_eq!(updater.state().unwrap().installed.rules.len(), 3);

    updater.disable("a").await.unwrap();
    assert_eq!(*module.installed.lock().unwrap(), ["b", "daily"]);
}

#[test]
fn a_module_chooses_the_logs_and_the_query_language() {
    let file = |number: u8, category: &str| RuleFile {
        path: format!("rules/{number}.yml"),
        text: format!(
            "title: Rule {number}\nid: 00000000-0000-4000-8000-00000000000{number}\n\
             status: test\nlogsource:\n    category: {category}\ndetection:\n    a:\n        \
             x: y\n    condition: a\nlevel: high\n"
        ),
    };
    let archive = Archive {
        commit: String::new(),
        files: vec![file(1, "proxy"), file(2, "dns")],
    };
    let conversion = convert(&archive, &Memory::default());
    let searches: Vec<_> = conversion.rules.iter().map(|rule| &rule.search).collect();
    assert_eq!(searches, ["find Rule 1"]);
    assert!(conversion.skipped.is_empty());
}
