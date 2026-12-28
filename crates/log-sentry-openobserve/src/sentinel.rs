use std::cell::Cell;

use log_sentry_detection::{
    Details, SentinelSearch,
    kql::{Counting, Expr, Item, Program, Stage},
};
use rsigma_convert::backends::postgres::string_literal;

use crate::sigma::{constants, firewall_events, one_line};

/// Microsoft's name for all network connections in one form.
const TABLE: &str = "_Im_NetworkSession";
const SESSIONS: &str = include_str!("../sql/network_sessions.sql");
const SUMMARY: &str = include_str!("../sql/firewall_summary.sql");
/// The columns of `network_sessions.sql`, and whether UniFi has the value.
///
/// A rule can show a value that is missing, but not search for it, because it
/// would then never match.
const COLUMNS: [(&str, bool); 13] = [
    ("TimeGenerated", true),
    ("SrcIpAddr", true),
    ("DstIpAddr", true),
    ("DstPortNumber", true),
    ("NetworkDirection", true),
    ("EventResult", true),
    ("EventCount", true),
    ("EventVendor", true),
    ("EventProduct", true),
    ("SrcPortNumber", false),
    ("NetworkProtocol", false),
    ("SrcBytes", false),
    ("DstBytes", false),
];
/// Addresses on a home network.
pub(crate) const PRIVATE: &str =
    r"^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|[fF][cCdD]|[fF][eE][89aAbB]|::1$)";
const NOT_DETAILS: [&str; 5] = [
    "TimeGenerated",
    "SrcIpAddr",
    "DstIpAddr",
    "EventVendor",
    "EventProduct",
];
/// The most characters of one value.
const MAX_DETAIL: usize = 100;
const MAX_STAGES: usize = 50;
const MAX_SQL: usize = 50_000;
const SECOND: i64 = 1_000_000;
const DAY: i64 = 24 * 60 * 60 * SECOND;
/// The time of the run. Matches get it because the review reads the newest ones.
const NOW: &str = "CAST(to_unixtime(now()) * 1000000 AS BIGINT)";
const CONNECTION: [&str; 3] = ["SrcIpAddr", "DstIpAddr", "DstPortNumber"];

/// Turns one of Microsoft's rules into SQL.
pub(crate) fn convert(
    program: &Program,
    counting: Counting,
    details: &Details,
) -> Result<SentinelSearch, String> {
    let query = translate(program, counting)?;
    Ok(SentinelSearch {
        search: matches_sql(&query, &constants(details, "unifi"))?,
        span: query.span,
        regular: query.regular,
    })
}

/// Gives the results of a rule the same columns as the matches of Sigma rules.
/// The device is the side that is on the home network.
fn matches_sql(query: &Query, constants: &str) -> Result<String, String> {
    if !query.has("SrcIpAddr") {
        return Err("does not say which device it is about".into());
    }
    let other = if query.has("DstIpAddr") {
        "\"DstIpAddr\""
    } else {
        "CAST(NULL AS VARCHAR)"
    };
    let seen = if query.has("TimeGenerated") {
        "\"TimeGenerated\""
    } else {
        NOW
    };
    let detail = query.detail();
    let home = is_private("\"SrcIpAddr\"");
    Ok(format!(
        "SELECT {NOW} AS _timestamp, max(seen) AS last_seen, min(seen) AS first_seen, \
         device, target, max(detail) AS detail, count(*) AS matches, {constants} \
         FROM (SELECT CASE WHEN {home} THEN \"SrcIpAddr\" ELSE {other} END AS device, \
         CASE WHEN {home} THEN {other} ELSE \"SrcIpAddr\" END AS target, \
         {seen} AS seen, {detail} AS detail FROM ({})) \
         GROUP BY device, target",
        query.sql
    ))
}

/// A search, and the names of the columns that it returns.
#[derive(Debug, PartialEq, Eq)]
struct Query {
    sql: String,
    columns: Vec<Column>,
    /// The longest time over which it counts, in microseconds. `None` if it
    /// counts over all the logs that it gets.
    span: Option<i64>,
    /// Whether it looks at the time between connections.
    regular: bool,
}

impl Query {
    fn has(&self, name: &str) -> bool {
        self.columns.iter().any(|column| column.name == name)
    }

    /// What the rule found, apart from the addresses and times, as text such as
    /// `DstPortNumber=443`.
    fn detail(&self) -> String {
        let parts: Vec<String> = self
            .columns
            .iter()
            .filter(|column| column.known && !NOT_DETAILS.contains(&column.name.as_str()))
            .map(|column| {
                format!(
                    "'{0}=' || coalesce(substr(CAST(\"{0}\" AS VARCHAR), 1, {MAX_DETAIL}), '')",
                    column.name
                )
            })
            .collect();
        if parts.is_empty() {
            "''".into()
        } else {
            parts.join(" || ' ' || ")
        }
    }
}

/// Whether the address in a column belongs to a home network.
fn is_private(column: &str) -> String {
    format!("re_match({column}, {})", string_literal(PRIVATE))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Column {
    name: String,
    known: bool,
}

/// Part of a query. `known` is false if it needs a value that UniFi does not
/// have.
struct Sql {
    text: String,
    known: bool,
}

impl Sql {
    fn new(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            known: true,
        }
    }
}

fn sessions() -> String {
    one_line(SESSIONS)
        .replace("{{private}}", &string_literal(PRIVATE))
        .replace("{{events}}", &firewall_events())
}

/// A search that counts the connections in the firewall log, by `direction` and
/// `result`. It shows whether Microsoft's rules have anything to look at.
pub fn firewall_summary() -> String {
    one_line(SUMMARY).replace("{{sessions}}", &sessions())
}

fn translate(program: &Program, counting: Counting) -> Result<Query, String> {
    let program = program.clone();
    if program.table != TABLE {
        return Err(format!("reads {}", program.table));
    }
    let mut state = Translator {
        sql: sessions(),
        columns: COLUMNS
            .iter()
            .map(|(name, known)| Column {
                name: (*name).to_owned(),
                known: *known,
            })
            .collect(),
        order: Vec::new(),
        span: Some(0),
        regular: Cell::new(false),
        counting,
    };
    for (name, value) in program.arguments {
        state.argument(name.as_deref().unwrap_or_default(), value)?;
    }
    if program.stages.len() > MAX_STAGES {
        return Err("has too many steps".into());
    }
    for stage in program.stages {
        state.stage(stage)?;
        check_size(&state.sql)?;
    }
    Ok(Query {
        sql: state.sql,
        columns: state.columns,
        span: state.span,
        regular: state.regular.get(),
    })
}

struct Translator {
    sql: String,
    columns: Vec<Column>,
    /// How the rows are sorted, which is what `next` goes by.
    order: Vec<(String, bool)>,
    span: Option<i64>,
    regular: Cell<bool>,
    counting: Counting,
}

impl Translator {
    fn argument(&mut self, name: &str, value: Expr) -> Result<(), String> {
        let compare = |column: &str, operator, value| {
            Expr::Operator(
                operator,
                Box::new(Expr::Name(column.into())),
                Box::new(value),
            )
        };
        let condition = match name.to_ascii_lowercase().as_str() {
            // The pipeline chooses the time.
            "starttime" | "endtime" if is_time(&value) => return Ok(()),
            "eventresult" => compare("EventResult", "==", value),
            _ => return Err(format!("uses the argument {name} of {TABLE}")),
        };
        self.stage(Stage::Where(condition))
    }

    fn stage(&mut self, stage: Stage) -> Result<(), String> {
        match stage {
            Stage::Serialize => {}
            Stage::Where(condition) => {
                let condition = self.known(&condition)?;
                self.sql = format!("SELECT * FROM ({}) WHERE {condition}", self.sql);
            }
            Stage::Sort(order) => {
                for (column, _) in &order {
                    self.known(&Expr::Name(column.clone()))?;
                }
                self.order = order;
            }
            Stage::Extend(items) => {
                let mut results = Vec::new();
                for item in &items {
                    results.push(self.single(item)?);
                }
                // A result replaces a column with the same name.
                let kept: Vec<_> = self
                    .columns
                    .iter()
                    .filter(|column| results.iter().all(|(name, _)| *name != column.name))
                    .map(|column| {
                        let value = Sql {
                            text: quote(&column.name),
                            known: column.known,
                        };
                        (column.name.clone(), value)
                    })
                    .collect();
                self.select(kept.into_iter().chain(results).collect(), "")?;
            }
            Stage::Project(items) => {
                let mut results = Vec::new();
                for item in &items {
                    results.push(self.single(item)?);
                }
                self.select(results, "")?;
            }
            Stage::Summarize(values, by) => {
                let mut results = Vec::new();
                let mut groups = Vec::new();
                let span = by.iter().filter_map(|item| time_bin(&item.value)).min();
                self.span = self.span.zip(span).map(|(old, new)| old.max(new));
                for item in &by {
                    let (name, value) = self.single(item)?;
                    if !value.known {
                        return Err(format!("groups by {name}, which UniFi does not log"));
                    }
                    groups.push(value.text.clone());
                    results.push((name, value));
                }
                for item in values {
                    results.extend(self.aggregate(item)?);
                }
                let groups = if groups.is_empty() {
                    String::new()
                } else {
                    format!(" GROUP BY {}", groups.join(", "))
                };
                self.select(results, &groups)?;
                self.order.clear();
            }
        }
        Ok(())
    }

    fn select(&mut self, results: Vec<(String, Sql)>, end: &str) -> Result<(), String> {
        let mut columns: Vec<Column> = Vec::new();
        let mut selected = Vec::new();
        for (name, value) in results {
            if columns.iter().any(|column| column.name == name) {
                return Err(format!("has two columns with the name {name}"));
            }
            selected.push(format!("{} AS {}", value.text, quote(&name)));
            columns.push(Column {
                name,
                known: value.known,
            });
        }
        // A column that the rows were sorted by can be gone.
        self.order
            .retain(|(name, _)| columns.iter().any(|column| column.name == *name));
        self.sql = format!("SELECT {} FROM ({}){end}", selected.join(", "), self.sql);
        self.columns = columns;
        Ok(())
    }

    /// One result and its name. KQL names a result after its column.
    fn single(&self, item: &Item) -> Result<(String, Sql), String> {
        let name = match (item.names.as_slice(), &item.value) {
            ([name], _) | ([], Expr::Name(name)) => name.clone(),
            ([], Expr::Call(function, arguments)) if function == "bin" => match arguments.first() {
                Some((None, Expr::Name(name))) => name.clone(),
                _ => return Err("has a result without a name".into()),
            },
            _ => return Err("has a result without a name".into()),
        };
        Ok((name, self.value(&item.value)?))
    }

    /// The results of one function in `summarize`.
    fn aggregate(&self, item: Item) -> Result<Vec<(String, Sql)>, String> {
        let Expr::Call(function, arguments) = item.value else {
            return Err("summarizes in a way that is not supported".into());
        };
        let arguments: Vec<Expr> = arguments.into_iter().map(|(_, value)| value).collect();
        let default = |prefix: &str| match arguments.first() {
            Some(Expr::Name(column)) => format!("{prefix}_{column}"),
            _ => format!("{prefix}_"),
        };
        let one = |sql: &str, prefix: &str| {
            let argument =
                self.value(arguments.first().ok_or("has a function without a value")?)?;
            Ok::<_, String>((
                default(prefix),
                Sql {
                    text: format!("{sql}{})", argument.text),
                    known: argument.known,
                },
            ))
        };
        let (name, value) = match function.as_str() {
            "count" => ("count_".to_owned(), Sql::new("count(*)")),
            "dcount" => one("count(DISTINCT ", "dcount")?,
            "sum" => one("sum(", "sum")?,
            "min" => one("min(", "min")?,
            "max" => one("max(", "max")?,
            "avg" => one("avg(", "avg")?,
            "make_set" => one("array_agg(DISTINCT ", "set")?,
            "make_list" => one("array_agg(", "list")?,
            "arg_max" => {
                let ([first, second], [by, column]) = (item.names.as_slice(), arguments.as_slice())
                else {
                    return Err("uses arg_max in a way that is not supported".into());
                };
                let by = self.known(by)?;
                let column = self.known(column)?;
                return Ok(vec![
                    (first.clone(), Sql::new(format!("max({by})"))),
                    (
                        second.clone(),
                        // The second column makes the result the same each time.
                        Sql::new(format!(
                            "first_value({column} ORDER BY {by} DESC, {column} DESC)"
                        )),
                    ),
                ]);
            }
            _ => return Err(format!("uses the function {function}")),
        };
        match item.names.as_slice() {
            [] => Ok(vec![(name, value)]),
            [name] => Ok(vec![(name.clone(), value)]),
            _ => Err("gives one result several names".into()),
        }
    }

    /// A value that has an effect on what the rule finds.
    fn known(&self, value: &Expr) -> Result<String, String> {
        let sql = self.value(value)?;
        if sql.known {
            Ok(sql.text)
        } else {
            Err("searches for a value that UniFi does not log".into())
        }
    }

    fn value(&self, value: &Expr) -> Result<Sql, String> {
        let sql = self.value_of(value)?;
        // Some functions use their value twice, so nesting them doubles it.
        check_size(&sql.text)?;
        Ok(sql)
    }

    fn value_of(&self, value: &Expr) -> Result<Sql, String> {
        Ok(match value {
            Expr::Text(text) => Sql::new(string_literal(text)),
            Expr::Number(number) | Expr::Time(number) => Sql::new(number.to_string()),
            Expr::Bool(value) => Sql::new(if *value { "TRUE" } else { "FALSE" }),
            Expr::List(_) => return Err("uses a list in a way that is not supported".into()),
            Expr::Name(name) => {
                let column = self
                    .columns
                    .iter()
                    .find(|column| column.name == *name)
                    .ok_or_else(|| format!("uses the column {name}"))?;
                Sql {
                    text: quote(name),
                    known: column.known,
                }
            }
            Expr::Operator(operator, left, right) => self.operator(operator, left, right)?,
            Expr::Call(function, arguments) => {
                let values: Vec<&Expr> = arguments
                    .iter()
                    .map(|(name, value)| match name {
                        None => Ok(value),
                        Some(name) => Err(format!("uses the argument {name}")),
                    })
                    .collect::<Result<_, _>>()?;
                self.function(function, &values)?
            }
        })
    }

    fn operator(&self, operator: &str, left: &Expr, right: &Expr) -> Result<Sql, String> {
        let sign = match operator {
            "==" => "=",
            "!=" => "<>",
            "in" | "!in" | "has_any" => {
                return self.list(operator, left, right);
            }
            "and" => "AND",
            "or" => "OR",
            other => other,
        };
        let left = self.value(left)?;
        let right = self.value(right)?;
        Ok(Sql {
            text: format!("({} {sign} {})", left.text, right.text),
            known: left.known && right.known,
        })
    }

    fn list(&self, operator: &str, left: &Expr, right: &Expr) -> Result<Sql, String> {
        // has_any looks for whole words. In a number, that is all of it.
        if operator == "has_any" && !matches!(left, Expr::Call(name, _) if name == "tostring") {
            return Err("uses has_any on text".into());
        }
        let single = std::slice::from_ref(right);
        let values = match right {
            Expr::List(values) => values.as_slice(),
            _ => single,
        };
        let mut texts = Vec::new();
        for value in values {
            if !matches!(value, Expr::Text(_) | Expr::Number(_)) {
                return Err("compares with a list that is not supported".into());
            }
            texts.push(self.value(value)?.text);
        }
        if texts.is_empty() {
            return Err("compares with an empty list".into());
        }
        let left = self.value(left)?;
        let not = if operator == "!in" { "NOT " } else { "" };
        Ok(Sql {
            text: format!("({} {not}IN ({}))", left.text, texts.join(", ")),
            known: left.known,
        })
    }

    fn function(&self, name: &str, arguments: &[&Expr]) -> Result<Sql, String> {
        if name == "strcat" {
            let mut parts = Vec::new();
            let mut known = true;
            for argument in arguments {
                let part = self.value(argument)?;
                known &= part.known;
                parts.push(format!("CAST({} AS VARCHAR)", part.text));
            }
            return Ok(Sql {
                text: format!("({})", parts.join(" || ")),
                known: known && !parts.is_empty(),
            });
        }
        let wrap = |start: &str, value: &Expr, end: &str| {
            let value = self.value(value)?;
            Ok::<_, String>(Sql {
                text: format!("{start}{}{end}", value.text),
                known: value.known,
            })
        };
        match (name, arguments) {
            ("not", [value]) => wrap("(NOT ", value, ")"),
            ("tostring", [value]) => wrap("CAST(", value, " AS VARCHAR)"),
            ("toreal" | "todouble", [value]) => wrap("CAST(", value, " AS DOUBLE)"),
            ("array_length", [value]) => wrap("array_length(", value, ")"),
            ("now" | "ago", _) => Err("compares with the time of the run".into()),
            ("bin", [value, Expr::Time(size) | Expr::Number(size)]) if *size > 0 => {
                let time = matches!(value, Expr::Name(name) if name == "TimeGenerated");
                let size = match self.counting {
                    Counting::PerDay if time => DAY.max(*size),
                    _ => *size,
                };
                let value = self.value(value)?;
                Ok(Sql {
                    text: format!("({0} - {0} % {size})", value.text),
                    known: value.known,
                })
            }
            // KQL counts the full seconds that start between the two times.
            ("datetime_diff", [Expr::Text(unit), later, earlier]) if unit == "second" => {
                let later = self.value(later)?;
                let earlier = self.value(earlier)?;
                let second =
                    |sql: &str| format!("CAST(({sql} - {sql} % {SECOND}) / {SECOND} AS BIGINT)");
                Ok(Sql {
                    text: format!("({} - {})", second(&later.text), second(&earlier.text)),
                    known: later.known && earlier.known,
                })
            }
            ("ipv4_is_private", [value]) => {
                let value = self.value(value)?;
                Ok(Sql {
                    text: is_private(&value.text),
                    known: value.known,
                })
            }
            ("ipv4_is_in_any_range", [value, Expr::List(ranges)]) => {
                let value = self.value(value)?;
                let ranges = ranges
                    .iter()
                    .map(|range| match range {
                        Expr::Text(range) => prefix(range),
                        _ => None,
                    })
                    .map(|prefix| {
                        let pattern = string_literal(&format!("{}%", prefix?));
                        Some(format!("{} LIKE {pattern}", value.text))
                    })
                    .collect::<Option<Vec<_>>>()
                    .filter(|ranges| !ranges.is_empty())
                    .ok_or("uses an address range that is not supported")?;
                Ok(Sql {
                    text: format!("({})", ranges.join(" OR ")),
                    known: value.known,
                })
            }
            ("next", [Expr::Name(column)] | [Expr::Name(column), Expr::Number(1)]) => {
                if self.order.is_empty() {
                    return Err("uses next on rows that are not sorted".into());
                }
                let order: Vec<String> = self
                    .order
                    .iter()
                    .map(|(name, up)| {
                        let direction = if *up { "ASC" } else { "DESC" };
                        format!("{} {direction}", quote(name))
                    })
                    .collect();
                if column == "TimeGenerated" {
                    self.regular.set(true);
                }
                let destination = match self.counting {
                    Counting::AsWritten => String::new(),
                    Counting::PerDay => {
                        for name in CONNECTION {
                            self.known(&Expr::Name(name.into()))?;
                        }
                        format!("PARTITION BY {} ", CONNECTION.map(quote).join(", "))
                    }
                };
                let column = self.value(&Expr::Name(column.clone()))?;
                Ok(Sql {
                    text: format!(
                        "LEAD({}, 1) OVER ({destination}ORDER BY {})",
                        column.text,
                        order.join(", ")
                    ),
                    known: column.known,
                })
            }
            _ => Err(format!("uses the function {name}")),
        }
    }
}

/// Whether a value is a time before or at the run, such as `ago(1h)`.
fn is_time(value: &Expr) -> bool {
    let Expr::Call(function, arguments) = value else {
        return false;
    };
    matches!(
        (function.as_str(), arguments.as_slice()),
        ("now", []) | ("ago", [(None, Expr::Time(_))])
    )
}

/// The length of the periods in `bin(TimeGenerated, 1h)`.
fn time_bin(value: &Expr) -> Option<i64> {
    let Expr::Call(function, arguments) = value else {
        return None;
    };
    match (function.as_str(), arguments.as_slice()) {
        ("bin", [(None, Expr::Name(name)), (None, Expr::Time(size))])
            if name == "TimeGenerated" =>
        {
            Some(*size)
        }
        _ => None,
    }
}

fn check_size(sql: &str) -> Result<(), String> {
    if sql.len() > MAX_SQL {
        return Err("gives a very long search".into());
    }
    Ok(())
}

/// The start of every address in a range that ends at a dot, such as
/// `169.254.0.0/16`.
fn prefix(range: &str) -> Option<String> {
    let (address, bits) = range.split_once('/')?;
    let address: std::net::Ipv4Addr = address.parse().ok()?;
    let count = match bits {
        "8" => 1,
        "16" => 2,
        "24" => 3,
        _ => return None,
    };
    let parts = address.octets().map(|part| format!("{part}."));
    Some(parts.get(..count)?.concat())
}

/// A name that only has letters, digits and underscores.
fn quote(name: &str) -> String {
    format!("\"{name}\"")
}
