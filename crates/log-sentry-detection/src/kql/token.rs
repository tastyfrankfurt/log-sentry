use super::MAX_BYTES;

const SECOND: i64 = 1_000_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Token {
    Name(String),
    Text(String),
    Number(i64),
    /// A length of time in microseconds, such as `5m`.
    Time(i64),
    Symbol(&'static str),
}

/// Longer ones come first, so that `<=` is not read as `<`.
const SYMBOLS: [&str; 23] = [
    "==", "!=", "<=", ">=", "<", ">", "=", "|", "(", ")", "[", "]", ",", ";", "+", "-", "*", "/",
    ".", "!", ":", "{", "}",
];

pub(super) fn tokens(text: &str) -> Result<Vec<Token>, String> {
    if text.len() > MAX_BYTES {
        return Err("has a very long query".into());
    }
    let mut tokens = Vec::new();
    let mut rest = text.trim_start();
    while let Some(first) = rest.chars().next() {
        if let Some(comment) = rest.strip_prefix("//") {
            rest = comment.split_once('\n').map_or("", |(_, after)| after);
        } else if first == '"' || first == '\'' {
            let (text, after) = rest[1..]
                .split_once(first)
                .filter(|(text, _)| !text.contains(['\\', '\n']))
                .ok_or("has text in quotes that is not supported")?;
            tokens.push(Token::Text(text.to_owned()));
            rest = after;
        } else if first.is_ascii_digit() {
            let (word, after) = split(rest, |c| c.is_ascii_alphanumeric());
            tokens.push(number(word).ok_or_else(|| format!("uses the number {word}"))?);
            rest = after;
        } else if first.is_ascii_alphabetic() || first == '_' {
            let (word, after) = split(rest, |c| c.is_ascii_alphanumeric() || c == '_');
            tokens.push(Token::Name(word.to_owned()));
            rest = after;
        } else {
            let symbol = SYMBOLS
                .into_iter()
                .find(|symbol| rest.starts_with(symbol))
                .ok_or_else(|| format!("uses the character {first:?}"))?;
            tokens.push(Token::Symbol(symbol));
            rest = &rest[symbol.len()..];
        }
        rest = rest.trim_start();
    }
    Ok(tokens)
}

fn split(text: &str, belongs: impl Fn(char) -> bool) -> (&str, &str) {
    text.split_at(text.find(|c| !belongs(c)).unwrap_or(text.len()))
}

fn number(word: &str) -> Option<Token> {
    if let Ok(number) = word.parse() {
        return Some(Token::Number(number));
    }
    let (count, unit) = word.split_at(word.find(|c: char| !c.is_ascii_digit())?);
    let unit = match unit {
        "s" => SECOND,
        "m" | "min" => 60 * SECOND,
        "h" => 60 * 60 * SECOND,
        "d" => 24 * 60 * 60 * SECOND,
        _ => return None,
    };
    let count: i64 = count.parse().ok()?;
    count.checked_mul(unit).map(Token::Time)
}
