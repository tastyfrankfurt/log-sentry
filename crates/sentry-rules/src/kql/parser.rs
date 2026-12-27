use std::collections::HashMap;

use super::token::{Token, tokens};

/// How deep expressions can be nested.
const MAX_DEPTH: usize = 40;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Expr {
    Name(String),
    Text(String),
    Number(i64),
    /// A length of time in microseconds.
    Time(i64),
    Bool(bool),
    List(Vec<Expr>),
    Call(String, Vec<(Option<String>, Expr)>),
    Operator(&'static str, Box<Expr>, Box<Expr>),
}

/// A result with the names that a query gives it.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Item {
    pub(super) names: Vec<String>,
    pub(super) value: Expr,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Stage {
    Where(Expr),
    Extend(Vec<Item>),
    Project(Vec<Item>),
    Summarize(Vec<Item>, Vec<Item>),
    /// Columns, and whether each one goes up.
    Sort(Vec<(String, bool)>),
    /// Fixes the order of the rows, which every stage here does anyway.
    Serialize,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Program {
    pub(super) table: String,
    pub(super) arguments: Vec<(Option<String>, Expr)>,
    pub(super) stages: Vec<Stage>,
}

pub(super) fn parse(text: &str) -> Result<Program, String> {
    let mut parser = Parser {
        tokens: tokens(text)?.into_iter().peekable(),
        constants: HashMap::new(),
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
    depth: usize,
}

impl Parser {
    fn program(&mut self) -> Result<Program, String> {
        while self.take_word("let") {
            let name = self.name()?;
            self.expect("=")?;
            let value = self.expression()?;
            if !is_constant(&value) {
                return Err(format!("builds {name} from other data"));
            }
            self.expect(";")?;
            self.constants.insert(name, value);
        }
        let table = self.name()?;
        let arguments = if self.take("(") {
            self.arguments()?
        } else {
            Vec::new()
        };
        let mut stages = Vec::new();
        while self.take("|") {
            stages.push(self.stage()?);
        }
        self.take(";");
        Ok(Program {
            table,
            arguments,
            stages,
        })
    }

    fn stage(&mut self) -> Result<Stage, String> {
        let name = self.name()?;
        Ok(match name.as_str() {
            "where" => Stage::Where(self.expression()?),
            "extend" => Stage::Extend(self.items()?),
            "project" => Stage::Project(self.items()?),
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
            &["==", "!=", "<=", ">=", "<", ">", "in", "!in", "has_any"],
            &["+", "-"],
            &["*", "/"],
        ];
        let Some(operators) = LEVELS.get(level) else {
            return self.value();
        };
        let mut left = self.binary(level + 1)?;
        let mut count = 0;
        while let Some(operator) = self.operator(operators) {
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

    fn operator(&mut self, operators: &[&'static str]) -> Option<&'static str> {
        if operators.contains(&"!in") && self.tokens.peek() == Some(&Token::Symbol("!")) {
            self.tokens.next();
            // Anything else after "!" is an error when the value is read.
            self.take_word("in");
            return Some("!in");
        }
        let found = operators.iter().find(|operator| {
            self.tokens.peek().is_some_and(|token| match token {
                Token::Symbol(symbol) => symbol == *operator,
                Token::Name(name) => name == *operator,
                _ => false,
            })
        })?;
        self.tokens.next();
        Some(found)
    }

    fn value(&mut self) -> Result<Expr, String> {
        let token = self.tokens.next().ok_or("ends too early")?;
        Ok(match token {
            Token::Number(number) => Expr::Number(number),
            Token::Time(time) => Expr::Time(time),
            Token::Text(text) => Expr::Text(text),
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
                match (name.as_str(), arguments.pop()) {
                    ("dynamic", Some((None, list @ Expr::List(_)))) if arguments.is_empty() => list,
                    (_, last) => {
                        arguments.extend(last);
                        Expr::Call(name, arguments)
                    }
                }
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
