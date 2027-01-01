use std::cell::Cell;

use log_sentry_detection::{
    Details, SentinelSearch,
    kql::{Counting, Expr, Item, Program, Stage},
};
use rsigma_convert::backends::postgres::string_literal;

use crate::{
    dns::Lookups,
    sigma::{constants, firewall_events, one_line},
};

/// Microsoft's name for all network connections in one form.
const CONNECTIONS: &str = "_Im_NetworkSession";
/// The same for all lookups in DNS.
const LOOKUPS: &str = "_Im_Dns";
const SESSIONS: &str = include_str!("../sql/network_sessions.sql");
const SUMMARY: &str = include_str!("../sql/firewall_summary.sql");
/// The columns of `network_sessions.sql`, and whether UniFi has the value.
///
/// A rule can show a value that is missing, but not search for it, because it
/// would then never match.
const CONNECTION_COLUMNS: &[(&str, bool)] = &[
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
/// The same for `dns_sessions.sql`.
const LOOKUP_COLUMNS: &[(&str, bool)] = &[
    ("TimeGenerated", true),
    ("EventStartTime", true),
    ("EventEndTime", true),
    ("SrcIpAddr", true),
    ("DnsQuery", true),
    ("Domain", true),
    ("DnsQueryTypeName", true),
    ("EventResultDetails", true),
    ("DnsResponseCodeName", true),
    ("EventResult", true),
    ("EventCount", true),
    ("EventVendor", true),
    ("EventProduct", true),
    ("Dvc", true),
    ("_ResourceId", true),
    ("DnsResponseName", false),
];
/// Addresses on a home network.
pub(crate) const PRIVATE: &str =
    r"^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|[fF][cCdD]|[fF][eE][89aAbB]|::1$)";
/// What a match already says elsewhere, or what is the same for every device.
const NOT_DETAILS: &[&str] = &[
    "TimeGenerated",
    "SrcIpAddr",
    "DstIpAddr",
    "EventVendor",
    "EventProduct",
];
const NOT_LOOKUP_DETAILS: &[&str] = &[
    "TimeGenerated",
    "SrcIpAddr",
    "SrcIP",
    "SrcIPs",
    "DnsQuery",
    "Domain",
    "DomainName",
    "Dvc",
    "HostName",
    "HostNameDomain",
    "DomainIndex",
    "ResourceId",
    "Start",
    "End",
    "Starttime",
    "Endtime",
    "StartTimeUtc",
    "EndTimeUtc",
];
/// The most characters of one value.
const MAX_DETAIL: usize = 100;
/// More, because names are longer than ports and the model needs a few of them.
const MAX_LOOKUP_DETAIL: usize = 600;
const MAX_STAGES: usize = 50;
const MAX_SQL: usize = 50_000;
const SECOND: i64 = 1_000_000;
const DAY: i64 = 24 * 60 * 60 * SECOND;
/// The time of the run. Matches get it because the review reads the newest ones.
const NOW: &str = "CAST(to_unixtime(now()) * 1000000 AS BIGINT)";
const CONNECTION: [&str; 3] = ["SrcIpAddr", "DstIpAddr", "DstPortNumber"];

/// Stands for the end of the time that a run searches, in a rule that compares
/// different times. The clock of the log store would be wrong for past logs.
const END: &str = "{{end}}";

/// The search of a rule for a run that ends at `end`.
pub(crate) fn ending_at(search: &str, end: i64) -> String {
    search.replace(END, &end.to_string())
}

/// Turns one of Microsoft's rules into SQL.
pub(crate) fn convert(
    program: &Program,
    counting: Counting,
    details: &Details,
    lookups: &Lookups,
) -> Result<SentinelSearch, String> {
    let table = Table::of(&program.table, lookups)?;
    let compares = program.compares_times();
    let query = translate(program, counting, &table, lookups, compares)?;
    Ok(SentinelSearch {
        search: matches_sql(&query, &table, &constants(details, table.stream))?,
        span: query.span,
        regular: query.regular,
    })
}

/// What Microsoft calls a table, made from the logs.
struct Table<'a> {
    name: &'static str,
    sql: String,
    columns: &'static [(&'static str, bool)],
    /// Where a match says that it comes from.
    stream: &'static str,
    /// What makes the logs, for messages.
    source: &'static str,
    /// The errors of a lookup that the logs can show.
    errors: &'a [&'static str],
    not_details: &'static [&'static str],
    max_detail: usize,
}

impl<'a> Table<'a> {
    fn of(name: &str, lookups: &'a Lookups) -> Result<Self, String> {
        match name {
            CONNECTIONS => Ok(Self {
                name: CONNECTIONS,
                sql: sessions(),
                columns: CONNECTION_COLUMNS,
                stream: "unifi",
                source: "UniFi",
                errors: &[],
                not_details: NOT_DETAILS,
                max_detail: MAX_DETAIL,
            }),
            LOOKUPS => Ok(Self {
                name: LOOKUPS,
                sql: lookups.sessions(),
                columns: LOOKUP_COLUMNS,
                stream: lookups.stream(),
                source: "Pi-hole",
                errors: lookups.errors(),
                not_details: NOT_LOOKUP_DETAILS,
                max_detail: MAX_LOOKUP_DETAIL,
            }),
            _ => Err(format!("reads {name}")),
        }
    }
}

/// Gives the results of a rule the same columns as the matches of Sigma rules.
fn matches_sql(query: &Query, table: &Table<'_>, constants: &str) -> Result<String, String> {
    if !query.has("SrcIpAddr") {
        return Err("does not say which device it is about".into());
    }
    let column = |name: &str| {
        if query.has(name) {
            quote(name)
        } else {
            "CAST(NULL AS VARCHAR)".into()
        }
    };
    let seen = if query.has("TimeGenerated") {
        "\"TimeGenerated\""
    } else if query.has("EndTimeUtc") {
        "\"EndTimeUtc\""
    } else {
        NOW
    };
    let (first, last) = match query.span {
        // The row has the start of its day, and the review needs the whole day.
        Some(span) if span >= DAY && seen == "\"TimeGenerated\"" => {
            ("min(seen)", format!("max(seen) + {span}"))
        }
        _ if query.has("StartTimeUtc") => ("min(began)", "max(seen)".to_owned()),
        _ => ("min(seen)", "max(seen)".to_owned()),
    };
    let began = if query.has("StartTimeUtc") {
        "\"StartTimeUtc\""
    } else {
        seen
    };
    let (device, target) = if table.name == LOOKUPS {
        ("\"SrcIpAddr\"".into(), column("DnsQuery"))
    } else {
        // The device is the side that is on the home network.
        let other = column("DstIpAddr");
        let home = is_private("\"SrcIpAddr\"");
        (
            format!("CASE WHEN {home} THEN \"SrcIpAddr\" ELSE {other} END"),
            format!("CASE WHEN {home} THEN {other} ELSE \"SrcIpAddr\" END"),
        )
    };
    let detail = query.detail(table);
    Ok(format!(
        "SELECT {NOW} AS _timestamp, {last} AS last_seen, {first} AS first_seen, \
         device, target, max(detail) AS detail, count(*) AS matches, {constants} \
         FROM (SELECT {device} AS device, {target} AS target, \
         {began} AS began, {seen} AS seen, {detail} AS detail FROM ({})) \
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
    fn detail(&self, table: &Table<'_>) -> String {
        let length = table.max_detail;
        let parts: Vec<String> = self
            .columns
            .iter()
            .filter(|column| column.known && !table.not_details.contains(&column.name.as_str()))
            .map(|column| {
                format!(
                    "'{0}=' || coalesce(substr(CAST(\"{0}\" AS VARCHAR), 1, {length}), '')",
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

/// Part of a query. `known` is false if it needs a value that the logs do not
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

fn translate(
    program: &Program,
    counting: Counting,
    table: &Table<'_>,
    lookups: &Lookups,
    compares: bool,
) -> Result<Query, String> {
    if program.stages.len() > MAX_STAGES {
        return Err("has too many steps".into());
    }
    let mut state = Translator {
        table,
        lookups,
        sql: table.sql.clone(),
        columns: table
            .columns
            .iter()
            .map(|(name, known)| Column {
                name: (*name).to_owned(),
                known: *known,
            })
            .collect(),
        order: Vec::new(),
        compares,
        span: Some(0),
        regular: Cell::new(false),
        counting,
    };
    for (name, value) in &program.arguments {
        state.argument(name.as_deref().unwrap_or_default(), value)?;
    }
    for stage in &program.stages {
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

struct Translator<'a> {
    table: &'a Table<'a>,
    lookups: &'a Lookups,
    sql: String,
    columns: Vec<Column>,
    /// How the rows are sorted, which is what `next` goes by.
    order: Vec<(String, bool)>,
    /// Whether the parts of the query are about different times. If not, the run
    /// chooses the time.
    compares: bool,
    span: Option<i64>,
    regular: Cell<bool>,
    counting: Counting,
}

impl Translator<'_> {
    /// How long a part of the time is that the query counts in.
    fn period(&self, written: i64) -> i64 {
        match self.counting {
            Counting::AsWritten => written,
            Counting::PerDay => DAY.max(written),
        }
    }

    fn argument(&mut self, name: &str, value: &Expr) -> Result<(), String> {
        let compare = |column: &str, operator| {
            Expr::Operator(
                operator,
                Box::new(Expr::Name(column.into())),
                Box::new(value.clone()),
            )
        };
        let condition = match name.to_ascii_lowercase().as_str() {
            "starttime" | "endtime" if is_time(value) => {
                self.limit_time(name, value);
                return Ok(());
            }
            "eventresult" if self.table.name == CONNECTIONS => compare("EventResult", "=="),
            "responsecodename" if self.table.name == LOOKUPS => {
                match value {
                    Expr::Text(code) if self.table.errors.contains(&code.as_str()) => {}
                    _ => return Err("looks for a result that these logs do not have".into()),
                }
                compare("EventResultDetails", "==")
            }
            "domain_has_any" if self.table.name == LOOKUPS => compare("DnsQuery", "has_any"),
            _ => return Err(format!("uses the argument {name} of {}", self.table.name)),
        };
        self.stage(&Stage::Where(condition))
    }

    fn limit_time(&mut self, name: &str, value: &Expr) {
        // The end of the run is the end of the logs that it gets.
        let Some(before) = ago(value).filter(|_| self.compares) else {
            return;
        };
        let sign = if name.eq_ignore_ascii_case("starttime") {
            ">="
        } else {
            "<"
        };
        self.sql = format!(
            "SELECT * FROM ({}) WHERE \"TimeGenerated\" {sign} {END} - {before}",
            self.sql
        );
    }

    fn stage(&mut self, stage: &Stage) -> Result<(), String> {
        match stage {
            Stage::Serialize => {}
            Stage::Where(condition) => {
                let condition = self.known(condition)?;
                self.sql = format!("SELECT * FROM ({}) WHERE {condition}", self.sql);
            }
            Stage::Sort(order) => {
                for (column, _) in order {
                    self.known(&Expr::Name(column.clone()))?;
                }
                self.order.clone_from(order);
            }
            Stage::Extend(items) => {
                let mut results = Vec::new();
                for item in items {
                    results.push(self.single(item)?);
                }
                // A result replaces a column with the same name.
                let kept = self.kept(|name| results.iter().all(|(new, _)| new != name));
                self.select(kept.into_iter().chain(results).collect(), "")?;
            }
            Stage::ProjectAway(names) => {
                for name in names {
                    self.value(&Expr::Name(name.clone()))?;
                }
                let kept = self.kept(|name| names.iter().all(|away| away != name));
                self.select(kept, "")?;
            }
            Stage::Expand(name) => {
                self.known(&Expr::Name(name.clone()))?;
                let mut columns = self.kept(|_| true);
                for (column, value) in &mut columns {
                    if column == name {
                        value.text = format!("unnest({})", value.text);
                    }
                }
                self.select(columns, "")?;
                self.order.clear();
            }
            Stage::InnerJoin(other, on) => self.join(other, on, false)?,
            Stage::AntiJoin(other, on) => self.join(other, on, true)?,
            Stage::Project(items) => {
                let mut results = Vec::new();
                for item in items {
                    results.push(self.single(item)?);
                }
                self.select(results, "")?;
            }
            Stage::Summarize(values, by) => {
                let mut results = Vec::new();
                let mut groups = Vec::new();
                let spans = by.iter().filter_map(|item| time_bin(&item.value));
                let span = spans.map(|size| self.period(size)).min();
                self.span = self.span.zip(span).map(|(old, new)| old.max(new));
                for item in by {
                    let (name, value) = self.single(item)?;
                    if !value.known {
                        return Err(format!(
                            "groups by {name}, which {} does not log",
                            self.table.source
                        ));
                    }
                    // SQL would read a number here as the place of a column.
                    if !is_constant(&item.value) {
                        groups.push(value.text.clone());
                    }
                    results.push((name, value));
                }
                for item in values {
                    results.extend(self.aggregate(item)?);
                }
                if groups.is_empty() && !by.is_empty() {
                    return Err("groups by nothing that changes".into());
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

    /// The columns that stay as they are.
    fn kept(&self, keep: impl Fn(&str) -> bool) -> Vec<(String, Sql)> {
        self.columns
            .iter()
            .filter(|column| keep(&column.name))
            .map(|column| {
                let value = Sql {
                    text: quote(&column.name),
                    known: column.known,
                };
                (column.name.clone(), value)
            })
            .collect()
    }

    /// With `without`, keeps the rows that the other query has no match for.
    fn join(&mut self, other: &Program, on: &[String], without: bool) -> Result<(), String> {
        let table = Table::of(&other.table, self.lookups)?;
        let other = translate(other, self.counting, &table, self.lookups, self.compares)?;
        let mut columns: Vec<(String, Sql)> = self.kept(|_| true);
        for (_, value) in &mut columns {
            value.text = format!("one.{}", value.text);
        }
        let added = if without {
            &[]
        } else {
            other.columns.as_slice()
        };
        for column in added {
            let mut name = column.name.clone();
            if self.columns.iter().any(|known| known.name == name) {
                name.push('1');
            }
            let value = Sql {
                text: format!("other.{}", quote(&column.name)),
                known: column.known,
            };
            columns.push((name, value));
        }
        let mut conditions = Vec::new();
        for name in on {
            for columns in [&self.columns, &other.columns] {
                let column = columns.iter().find(|column| column.name == *name);
                if !column
                    .ok_or_else(|| format!("uses the column {name}"))?
                    .known
                {
                    return Err(format!(
                        "joins by {name}, which {} does not log",
                        self.table.source
                    ));
                }
            }
            conditions.push(format!("one.{0} = other.{0}", quote(name)));
        }
        let end = format!(
            " AS one {} JOIN ({}) AS other ON {}",
            if without { "LEFT ANTI" } else { "INNER" },
            other.sql,
            conditions.join(" AND ")
        );
        self.select(columns, &end)?;
        self.order.clear();
        self.span = self
            .span
            .zip(other.span)
            .map(|(left, right)| left.max(right));
        self.regular.set(self.regular.get() || other.regular);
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
    fn aggregate(&self, item: &Item) -> Result<Vec<(String, Sql)>, String> {
        let Expr::Call(function, arguments) = &item.value else {
            return Err("summarizes in a way that is not supported".into());
        };
        let arguments: Vec<&Expr> = arguments.iter().map(|(_, value)| value).collect();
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
            "make_set" | "makeset" => one("array_agg(DISTINCT ", "set")?,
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
            Err(format!(
                "searches for a value that {} does not log",
                self.table.source
            ))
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
            // In brackets, because two of these signs would start a comment.
            Expr::Number(number) if *number < 0 => Sql::new(format!("({number})")),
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
            Expr::Item(list, index) => self.item(list, *index)?,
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
            "contains" | "!contains" => return self.contains(operator, left, right),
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
        let number = matches!(left, Expr::Call(name, _) if name == "tostring");
        if operator == "has_any" && !number {
            return self.has_any(left, right);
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

    /// Whether text has this text anywhere in it, in capitals or not.
    fn contains(&self, operator: &str, left: &Expr, right: &Expr) -> Result<Sql, String> {
        let Expr::Text(part) = right else {
            return Err("looks for text that is not supported".into());
        };
        let left = self.value(left)?;
        let sign = if operator == "!contains" { "=" } else { ">" };
        Ok(Sql {
            text: format!(
                "(strpos(lower(coalesce(CAST({} AS VARCHAR), '')), {}) {sign} 0)",
                left.text,
                string_literal(&part.to_lowercase())
            ),
            known: left.known,
        })
    }

    /// Whether text has any of these words. A letter or a digit next to it would
    /// make it another word, so `ngrok` is in `a.ngrok-b.example`.
    fn has_any(&self, left: &Expr, right: &Expr) -> Result<Sql, String> {
        let unknown = "looks for words that are not supported";
        let words = match right {
            Expr::List(words) => words.as_slice(),
            _ => std::slice::from_ref(right),
        };
        let words = words
            .iter()
            .map(|word| match word {
                Expr::Text(word) if !word.is_empty() => word
                    .chars()
                    .map(|letter| match letter {
                        '.' => Some("[.]".to_owned()),
                        '-' | '_' => Some(letter.to_string()),
                        _ => letter.is_ascii_alphanumeric().then(|| letter.to_string()),
                    })
                    .collect::<Option<String>>(),
                _ => None,
            })
            .collect::<Option<Vec<_>>>()
            .filter(|words| !words.is_empty())
            .ok_or(unknown)?;
        let left = self.value(left)?;
        let pattern = format!("(?i)(^|[^a-z0-9])({})([^a-z0-9]|$)", words.join("|"));
        Ok(Sql {
            text: format!("re_match({}, {})", left.text, string_literal(&pattern)),
            known: left.known,
        })
    }

    /// A part of a text that `split` takes apart. It is empty if there are fewer.
    fn item(&self, list: &Expr, index: usize) -> Result<Sql, String> {
        let parts = match list {
            Expr::Call(name, arguments) if name == "split" => arguments.as_slice(),
            _ => &[],
        };
        let [(None, text), (None, Expr::Text(separator))] = parts else {
            return Err("uses a place in a list that is not supported".into());
        };
        if separator.is_empty() {
            return Err("splits text in a way that is not supported".into());
        }
        let text = self.value(text)?;
        Ok(Sql {
            text: format!(
                "split_part({}, {}, {})",
                text.text,
                string_literal(separator),
                index.saturating_add(1)
            ),
            known: text.known,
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
            ("toint" | "tolong", [value]) => wrap("CAST(", value, " AS BIGINT)"),
            ("isnotempty", [value]) => wrap("(coalesce(CAST(", value, " AS VARCHAR), '') <> '')"),
            // KQL counts the characters from zero, and SQL from one.
            ("indexof", [text, word]) => {
                let (text, word) = (self.value(text)?, self.value(word)?);
                Ok(Sql {
                    text: format!("(strpos({}, {}) - 1)", text.text, word.text),
                    known: text.known && word.known,
                })
            }
            ("substring", [text, start]) => {
                let (text, start) = (self.value(text)?, self.value(start)?);
                Ok(Sql {
                    text: format!("substr({}, {} + 1)", text.text, start.text),
                    known: text.known && start.known,
                })
            }
            ("iff" | "iif", [test, yes, no]) => {
                let (test, yes, no) = (self.value(test)?, self.value(yes)?, self.value(no)?);
                Ok(Sql {
                    text: format!(
                        "(CASE WHEN {} THEN {} ELSE {} END)",
                        test.text, yes.text, no.text
                    ),
                    known: test.known && yes.known && no.known,
                })
            }
            ("array_length", [value]) => wrap("array_length(", value, ")"),
            ("now" | "ago", _) => Err("compares with the time of the run".into()),
            ("bin", [value, Expr::Time(size) | Expr::Number(size)]) if *size > 0 => {
                let time = matches!(value, Expr::Name(name) if name == "TimeGenerated");
                let size = if time { self.period(*size) } else { *size };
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
            // Without a range, only the same address matches. KQL also leaves out
            // every IPv6 address here, which would hide those devices.
            ("ipv4_is_match", [left, right]) => {
                let range = |value: &Expr| matches!(value, Expr::Text(text) if text.contains('/'));
                if range(left) || range(right) {
                    return Err("uses an address range that is not supported".into());
                }
                self.operator("==", left, right)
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
    ago(value).is_some()
        || matches!(value, Expr::Call(name, arguments) if name == "now" && arguments.is_empty())
}

/// The time in `ago(1h)`.
fn ago(value: &Expr) -> Option<i64> {
    match value {
        Expr::Call(name, arguments) if name == "ago" => match arguments.as_slice() {
            [(None, Expr::Time(time))] => Some(*time),
            _ => None,
        },
        _ => None,
    }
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

/// Whether a value is the same in every row.
fn is_constant(value: &Expr) -> bool {
    matches!(
        value,
        Expr::Text(_) | Expr::Number(_) | Expr::Time(_) | Expr::Bool(_)
    )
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
