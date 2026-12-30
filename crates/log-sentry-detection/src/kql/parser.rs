use std::collections::HashMap;

use super::token::{Token, tokens};

/// How deep expressions can be nested.
const MAX_DEPTH: usize = 40;
/// How often a query can use functions of its own.
const MAX_CALLS: usize = 10;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Expr {
    Name(String),
    Text(String),
    Number(i64),
    /// A length of time in microseconds.
    Time(i64),
    Bool(bool),
    List(Vec<Expr>),
    Call(String, Vec<(Option<String>, Expr)>),
    Operator(&'static str, Box<Expr>, Box<Expr>),
    /// One value of a list, counted from zero, such as `split(name, ".")[1]`.
    Item(Box<Expr>, usize),
}

/// A result with the names that a query gives it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    pub names: Vec<String>,
    pub value: Expr,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stage {
    Where(Expr),
    Extend(Vec<Item>),
    Project(Vec<Item>),
    Summarize(Vec<Item>, Vec<Item>),
    /// Columns, and whether each one goes up.
    Sort(Vec<(String, bool)>),
    /// The columns to leave out.
    ProjectAway(Vec<String>),
    /// Gives each value of the list in this column a row of its own.
    Expand(String),
    /// Every pair of rows from both queries that have the same values in these
    /// columns. A column of the second query whose name is taken gets a `1` at
    /// the end.
    InnerJoin(Box<Program>, Vec<String>),
    /// The rows of the first query that have no such pair, with only its columns.
    /// Other kinds of join are not read.
    AntiJoin(Box<Program>, Vec<String>),
    /// Fixes the order of the rows, which every stage here does anyway.
    Serialize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Program {
    pub table: String,
    pub arguments: Vec<(Option<String>, Expr)>,
    pub stages: Vec<Stage>,
}

impl Program {
    /// The part of the time that the query asks for: its `starttime` and
    /// `endtime`. There is none if it is all the time, or if it ends at the run.
    pub fn times(&self) -> [Option<&Expr>; 2] {
        ["starttime", "endtime"].map(|wanted| {
            self.arguments
                .iter()
                .find(|(name, _)| {
                    name.as_deref()
                        .is_some_and(|name| name.eq_ignore_ascii_case(wanted))
                })
                .map(|(_, value)| value)
                .filter(|value| !matches!(value, Expr::Call(name, _) if name == "now"))
        })
    }

    /// Whether it joins queries about different times. If not, a run can simply
    /// give all of them the same logs.
    pub fn compares_times(&self) -> bool {
        self.joined()
            .any(|other| other.times() != self.times() || other.compares_times())
    }

    fn joined(&self) -> impl Iterator<Item = &Self> {
        self.stages.iter().filter_map(|stage| match stage {
            Stage::InnerJoin(other, _) | Stage::AntiJoin(other, _) => Some(other.as_ref()),
            _ => None,
        })
    }
}

pub fn parse(text: &str) -> Result<Program, String> {
    let mut parser = Parser {
        tokens: tokens(text)?.into_iter().peekable(),
        constants: HashMap::new(),
        functions: HashMap::new(),
        calls: 0,
        depth: 0,
    };
    let program = parser.program()?;
    match parser.tokens.next() {
        None => Ok(program),
        Some(token) => Err(unexpected(&token)),
    }
}

struct Parser {
    tokens: std::iter::Peekable<std::vec::IntoIter<Token>>,
    /// The values of `let`. They are only ever single values, so using one
    /// many times cannot make the query huge.
    constants: HashMap<String, Expr>,
    /// Queries that `let` gives a name. One cannot use another, so that using
    /// them cannot make the query huge.
    functions: HashMap<String, Function>,
    calls: usize,
    depth: usize,
}

/// A query with values that are filled in where it is used.
struct Function {
    parameters: Vec<String>,
    body: Vec<Token>,
}

impl Parser {
    fn program(&mut self) -> Result<Program, String> {
        while self.take_word("let") {
            let name = self.name()?;
            self.expect("=")?;
            if self.starts_function() {
                let function = self.function()?;
                self.expect(";")?;
                self.functions.insert(name, function);
                continue;
            }
            let value = self.expression()?;
            if !is_constant(&value) {
                return Err(format!("builds {name} from other data"));
            }
            self.expect(";")?;
            self.constants.insert(name, value);
        }
        let program = self.pipeline()?;
        self.take(";");
        Ok(program)
    }

    /// Whether `(name:` comes next, which starts the parameters of a function.
    fn starts_function(&self) -> bool {
        let mut next = self.tokens.clone();
        next.next() == Some(Token::Symbol("("))
            && matches!(next.next(), Some(Token::Name(_)))
            && next.next() == Some(Token::Symbol(":"))
    }

    fn function(&mut self) -> Result<Function, String> {
        self.expect("(")?;
        let mut parameters = Vec::new();
        loop {
            parameters.push(self.name()?);
            self.expect(":")?;
            // The type, which the values show as well.
            self.name()?;
            if self.take(")") {
                break;
            }
            self.expect(",")?;
        }
        self.expect("{")?;
        let mut body = Vec::new();
        loop {
            match self.tokens.next() {
                Some(Token::Symbol("}")) => return Ok(Function { parameters, body }),
                Some(token) => body.push(token),
                None => return Err("ends too early".into()),
            }
        }
    }

    /// A table and the stages after it.
    fn pipeline(&mut self) -> Result<Program, String> {
        let table = self.name()?;
        let arguments = if self.take("(") {
            self.arguments()?
        } else {
            Vec::new()
        };
        let Program {
            table,
            arguments,
            mut stages,
        } = match self.functions.get(&table) {
            Some(function) => {
                self.calls += 1;
                if self.calls > MAX_CALLS {
                    return Err(format!("uses {table} too many times"));
                }
                function.fill_in(arguments, &self.constants)?
            }
            None => Program {
                table,
                arguments,
                stages: Vec::new(),
            },
        };
        while self.take("|") {
            stages.push(self.stage()?);
        }
        Ok(Program {
            table,
            arguments,
            stages,
        })
    }

    fn stage(&mut self) -> Result<Stage, String> {
        let mut name = self.name()?;
        // Such as `project-away`.
        if self.take("-") {
            name = format!("{name}-{}", self.name()?);
        }
        Ok(match name.as_str() {
            "where" => Stage::Where(self.expression()?),
            "extend" => Stage::Extend(self.items()?),
            "project" => Stage::Project(self.items()?),
            "project-away" => Stage::ProjectAway(self.names()?),
            "mv-expand" => Stage::Expand(self.name()?),
            "join" => self.join()?,
            "serialize" => Stage::Serialize,
            "summarize" => {
                let values = if self.is_word("by") {
                    Vec::new()
                } else {
                    self.items()?
                };
                let by = if self.take_word("by") {
                    self.items()?
                } else {
                    Vec::new()
                };
                Stage::Summarize(values, by)
            }
            "sort" | "order" => {
                if !self.take_word("by") {
                    return Err(format!("uses {name} without by"));
                }
                let mut columns = Vec::new();
                loop {
                    let column = self.name()?;
                    // Without a word, KQL sorts down.
                    let up = self.take_word("asc") || {
                        self.take_word("desc");
                        false
                    };
                    columns.push((column, up));
                    if !self.take(",") {
                        break;
                    }
                }
                Stage::Sort(columns)
            }
            _ => return Err(format!("uses the operator {name}")),
        })
    }

    fn join(&mut self) -> Result<Stage, String> {
        // Without a kind, KQL drops rows of the first query that look the same.
        let kind = if self.take_word("kind") {
            self.expect("=")?;
            self.name()?
        } else {
            "innerunique".into()
        };
        let stage = match kind.as_str() {
            "inner" => Stage::InnerJoin,
            "leftanti" | "anti" | "leftantisemi" => Stage::AntiJoin,
            _ => return Err(format!("uses a join of the kind {kind}")),
        };
        self.expect("(")?;
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return Err("is nested too deeply".into());
        }
        let other = self.pipeline()?;
        self.depth -= 1;
        self.expect(")")?;
        if !self.take_word("on") {
            return Err("uses join without on".into());
        }
        Ok(stage(Box::new(other), self.names()?))
    }

    fn names(&mut self) -> Result<Vec<String>, String> {
        let mut names = vec![self.name()?];
        while self.take(",") {
            names.push(self.name()?);
        }
        Ok(names)
    }

    fn items(&mut self) -> Result<Vec<Item>, String> {
        let mut items = Vec::new();
        loop {
            items.push(self.item()?);
            if !self.take(",") {
                return Ok(items);
            }
        }
    }

    fn item(&mut self) -> Result<Item, String> {
        let first = match self.tokens.peek() {
            Some(Token::Name(name)) => Some(name.clone()),
            _ => None,
        };
        let value = self.expression()?;
        if !self.take("=") {
            // A constant on its own gives a column with its name.
            let names = first.filter(|name| self.constants.get(name) == Some(&value));
            return Ok(Item {
                names: names.into_iter().collect(),
                value,
            });
        }
        let names = match value {
            Expr::Name(name) => vec![name],
            // `(a, b) = ...` is read as a list.
            Expr::List(names) => names
                .into_iter()
                .map(|name| match name {
                    Expr::Name(name) => Ok(name),
                    _ => Err("gives a result a name that is not supported".to_owned()),
                })
                .collect::<Result<_, _>>()?,
            _ => return Err("gives a result a name that is not supported".into()),
        };
        Ok(Item {
            names,
            value: self.expression()?,
        })
    }

    fn arguments(&mut self) -> Result<Vec<(Option<String>, Expr)>, String> {
        let mut arguments = Vec::new();
        if self.take(")") {
            return Ok(arguments);
        }
        loop {
            let value = self.expression()?;
            arguments.push(if self.take("=") {
                let Expr::Name(name) = value else {
                    return Err("has an argument that is not supported".into());
                };
                (Some(name), self.expression()?)
            } else {
                (None, value)
            });
            if self.take(")") {
                return Ok(arguments);
            }
            self.expect(",")?;
        }
    }

    fn expression(&mut self) -> Result<Expr, String> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return Err("is nested too deeply".into());
        }
        let result = self.binary(0);
        self.depth -= 1;
        result
    }

    /// Operators from weak to strong.
    fn binary(&mut self, level: usize) -> Result<Expr, String> {
        const LEVELS: [&[&str]; 5] = [
            &["or"],
            &["and"],
            &[
                "==",
                "!=",
                "<=",
                ">=",
                "<",
                ">",
                "in",
                "!in",
                "has_any",
                "contains",
                "!contains",
            ],
            &["+", "-"],
            &["*", "/"],
        ];
        let Some(operators) = LEVELS.get(level) else {
            return self.value();
        };
        let mut left = self.binary(level + 1)?;
        let mut count = 0;
        while let Some(operator) = self.operator(operators)? {
            // Each one nests the result deeper.
            count += 1;
            if count > MAX_DEPTH {
                return Err("is nested too deeply".into());
            }
            let right = self.binary(level + 1)?;
            left = Expr::Operator(operator, Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn operator(&mut self, operators: &[&'static str]) -> Result<Option<&'static str>, String> {
        if operators.contains(&"!in") && self.tokens.peek() == Some(&Token::Symbol("!")) {
            self.tokens.next();
            let word = self.name()?;
            return match word.as_str() {
                "in" => Ok(Some("!in")),
                "contains" => Ok(Some("!contains")),
                _ => Err(format!("uses the operator !{word}")),
            };
        }
        let found = operators.iter().find(|operator| {
            self.tokens.peek().is_some_and(|token| match token {
                Token::Symbol(symbol) => symbol == *operator,
                Token::Name(name) => name == *operator,
                _ => false,
            })
        });
        if found.is_some() {
            self.tokens.next();
        }
        Ok(found.copied())
    }

    fn value(&mut self) -> Result<Expr, String> {
        let token = self.tokens.next().ok_or("ends too early")?;
        Ok(match token {
            Token::Number(number) => Expr::Number(number),
            Token::Time(time) => Expr::Time(time),
            Token::Text(text) => Expr::Text(text),
            Token::Symbol("-") => match self.tokens.next() {
                Some(Token::Number(number)) => Expr::Number(-number),
                _ => return Err("has - where it is not supported".into()),
            },
            Token::Symbol("(") => {
                let mut values = self.list(")")?;
                match values.pop() {
                    Some(value) if values.is_empty() => value,
                    Some(value) => {
                        values.push(value);
                        Expr::List(values)
                    }
                    None => return Err("has empty brackets".into()),
                }
            }
            Token::Symbol("[") => Expr::List(self.list("]")?),
            Token::Name(name) if self.take("(") => {
                let mut arguments = self.arguments()?;
                let value = match (name.as_str(), arguments.pop()) {
                    ("dynamic", Some((None, list @ Expr::List(_)))) if arguments.is_empty() => list,
                    (_, last) => {
                        arguments.extend(last);
                        Expr::Call(name, arguments)
                    }
                };
                if !self.take("[") {
                    return Ok(value);
                }
                let index = match self.tokens.next() {
                    Some(Token::Number(index)) => usize::try_from(index).ok(),
                    _ => None,
                };
                self.expect("]")?;
                let index = index.ok_or("uses a place in a list that is not supported")?;
                Expr::Item(Box::new(value), index)
            }
            Token::Name(name) => match name.to_ascii_lowercase().as_str() {
                "true" => Expr::Bool(true),
                "false" => Expr::Bool(false),
                _ => match self.constants.get(&name) {
                    // A name before "=" is a new name and not the constant.
                    Some(value) if self.tokens.peek() != Some(&Token::Symbol("=")) => value.clone(),
                    _ => Expr::Name(name),
                },
            },
            token @ Token::Symbol(_) => return Err(unexpected(&token)),
        })
    }

    fn list(&mut self, end: &'static str) -> Result<Vec<Expr>, String> {
        let mut values = Vec::new();
        if self.take(end) {
            return Ok(values);
        }
        loop {
            values.push(self.expression()?);
            if self.take(end) {
                return Ok(values);
            }
            self.expect(",")?;
        }
    }

    fn name(&mut self) -> Result<String, String> {
        match self.tokens.next() {
            Some(Token::Name(name)) => Ok(name),
            Some(token) => Err(unexpected(&token)),
            None => Err("ends too early".into()),
        }
    }

    fn take(&mut self, symbol: &'static str) -> bool {
        self.tokens.next_if_eq(&Token::Symbol(symbol)).is_some()
    }

    fn expect(&mut self, symbol: &'static str) -> Result<(), String> {
        match self.tokens.next() {
            Some(Token::Symbol(found)) if found == symbol => Ok(()),
            Some(token) => Err(unexpected(&token)),
            None => Err("ends too early".into()),
        }
    }

    fn is_word(&mut self, word: &str) -> bool {
        matches!(self.tokens.peek(), Some(Token::Name(name)) if name == word)
    }

    fn take_word(&mut self, word: &str) -> bool {
        let found = self.is_word(word);
        if found {
            self.tokens.next();
        }
        found
    }
}

impl Function {
    fn fill_in(
        &self,
        arguments: Vec<(Option<String>, Expr)>,
        constants: &HashMap<String, Expr>,
    ) -> Result<Program, String> {
        if arguments.len() != self.parameters.len() {
            return Err("does not give a function all its values".into());
        }
        let mut constants = constants.clone();
        for (parameter, (name, value)) in self.parameters.iter().zip(arguments) {
            if name.is_some_and(|name| name != *parameter) {
                return Err("gives a function its values in another order".into());
            }
            constants.insert(parameter.clone(), value);
        }
        let mut parser = Parser {
            tokens: self.body.clone().into_iter().peekable(),
            constants,
            functions: HashMap::new(),
            calls: 0,
            depth: 0,
        };
        let program = parser.pipeline()?;
        parser.take(";");
        match parser.tokens.next() {
            None => Ok(program),
            Some(token) => Err(unexpected(&token)),
        }
    }
}

fn is_constant(value: &Expr) -> bool {
    match value {
        Expr::Text(_) | Expr::Number(_) | Expr::Time(_) | Expr::Bool(_) => true,
        Expr::List(values) => values
            .iter()
            .all(|value| !matches!(value, Expr::List(_)) && is_constant(value)),
        _ => false,
    }
}

fn unexpected(token: &Token) -> String {
    match token {
        Token::Name(text) => format!("has {text} where it is not supported"),
        Token::Symbol(text) => format!("has {text} where it is not supported"),
        _ => "has a value where it is not supported".into(),
    }
}
