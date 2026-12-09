use std::sync::LazyLock;

use regex::Regex;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogToken {
    pub value: String,
    pub kind: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HighlightedLogLine {
    pub raw: String,
    pub level: Option<String>,
    pub tokens: Vec<LogToken>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TomlToken {
    pub value: String,
    pub kind: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HighlightedTomlLine {
    pub raw: String,
    pub tokens: Vec<TomlToken>,
}

static LOG_LEVEL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(TRACE|DEBUG|INFO|WARN|ERROR)\b").expect("valid log level regex")
});

static LOG_TOKEN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"([0-9]{4}-[0-9]{2}-[0-9]{2}T[^ \t\n\r\x0b\x0c]+|\b(?:TRACE|DEBUG|INFO|WARN|ERROR)\b|ThreadId\([^)]+\)|\b[a-zA-Z_][0-9A-Za-z_:.-]*(?:\.rs)?:[0-9]+:[0-9]+:|\b[a-zA-Z_][0-9A-Za-z_.-]*=|"(?:[^"\\]|\\.)*"|\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?::[0-9]+)?\b|\b[0-9]+(?:\.[0-9]+)?\b)"#,
    )
    .expect("valid log token regex")
});

static TARGET_SUFFIX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\.rs:[0-9]+:[0-9]+:$").expect("valid target suffix regex"));
static TARGET_BARE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-zA-Z_][0-9A-Za-z_:.-]+:$").expect("valid target regex"));
static FIELD: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-zA-Z_][0-9A-Za-z_.-]*=$").expect("valid field regex"));
static ADDRESS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?::[0-9]+)?$").expect("valid address regex")
});

static TOML_SECTION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(\s*)(\[\[?)([^\]]+)(\]\]?)(\s*)$").expect("valid section regex")
});
static WHITESPACE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s+").expect("valid whitespace regex"));
static TOML_BOOL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(true|false)\b").expect("valid boolean regex"));
static TOML_DATE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}(?:[Tt ][0-9:.+-Zz]+)?").expect("valid date regex")
});
static TOML_NUMBER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^[+-]?(?:0x[0-9a-fA-F_]+|0o[0-7_]+|0b[01_]+|[0-9][0-9_]*(?:\.[0-9][0-9_]*)?(?:[eE][+-]?[0-9][0-9_]*)?)",
    )
    .expect("valid number regex")
});

pub fn tokenize_log_line(line: &str) -> HighlightedLogLine {
    let level = LOG_LEVEL
        .captures(line)
        .and_then(|captures| captures.get(1))
        .map(|value| value.as_str().to_lowercase());
    let mut tokens = Vec::new();
    let mut cursor = 0;

    for found in LOG_TOKEN.find_iter(line) {
        if found.start() > cursor {
            tokens.push(LogToken {
                value: line[cursor..found.start()].to_string(),
                kind: "plain".to_string(),
            });
        }
        tokens.push(LogToken {
            value: found.as_str().to_string(),
            kind: log_token_kind(found.as_str()).to_string(),
        });
        cursor = found.end();
    }

    if cursor < line.len() {
        tokens.push(LogToken {
            value: line[cursor..].to_string(),
            kind: "plain".to_string(),
        });
    }

    let tokens = if tokens.is_empty() {
        vec![LogToken {
            value: line.to_string(),
            kind: "plain".to_string(),
        }]
    } else {
        tokens
    };

    HighlightedLogLine {
        raw: line.to_string(),
        level,
        tokens,
    }
}

pub fn tokenize_toml(raw: &str) -> Vec<HighlightedTomlLine> {
    raw.split('\n')
        .map(|line| HighlightedTomlLine {
            raw: line.to_string(),
            tokens: tokenize_toml_line(line),
        })
        .collect()
}

fn log_token_kind(value: &str) -> &'static str {
    if value.len() >= 11
        && value.as_bytes()[..4].iter().all(u8::is_ascii_digit)
        && value.as_bytes()[4] == b'-'
        && value.as_bytes()[7] == b'-'
        && value.as_bytes()[10] == b'T'
    {
        return "timestamp";
    }
    match value {
        "TRACE" => return "level-trace",
        "DEBUG" => return "level-debug",
        "INFO" => return "level-info",
        "WARN" => return "level-warn",
        "ERROR" => return "level-error",
        _ => {}
    }
    if value.starts_with("ThreadId(") {
        return "thread";
    }
    if TARGET_SUFFIX.is_match(value) || TARGET_BARE.is_match(value) {
        return "target";
    }
    if FIELD.is_match(value) {
        return "field";
    }
    if value.starts_with('"') {
        return "string";
    }
    if ADDRESS.is_match(value) {
        return "address";
    }
    if value.starts_with(|c: char| c.is_ascii_digit()) {
        return "number";
    }
    "plain"
}

fn tokenize_toml_line(line: &str) -> Vec<TomlToken> {
    if line.is_empty() {
        return vec![TomlToken {
            value: String::new(),
            kind: "plain".to_string(),
        }];
    }

    let (code, comment) = match find_toml_delimiter(line, '#') {
        Some(index) => (&line[..index], &line[index..]),
        None => (line, ""),
    };
    let mut tokens = Vec::new();

    if let Some(captures) = TOML_SECTION.captures(code) {
        push_toml_token(&mut tokens, captures.get(1).map(|m| m.as_str()), "plain");
        let section = format!(
            "{}{}{}",
            captures.get(2).map_or("", |m| m.as_str()),
            captures.get(3).map_or("", |m| m.as_str()),
            captures.get(4).map_or("", |m| m.as_str())
        );
        push_toml_token(&mut tokens, Some(section.as_str()), "section");
        push_toml_token(&mut tokens, captures.get(5).map(|m| m.as_str()), "plain");
        push_toml_token(&mut tokens, Some(comment), "comment");
        return if tokens.is_empty() {
            vec![plain_toml(line)]
        } else {
            tokens
        };
    }

    if let Some(equals_index) = find_toml_delimiter(code, '=') {
        tokenize_toml_key(&code[..equals_index], &mut tokens);
        push_toml_token(&mut tokens, Some("="), "equals");
        tokenize_toml_value(&code[equals_index + 1..], &mut tokens);
    } else {
        tokenize_toml_value(code, &mut tokens);
    }

    push_toml_token(&mut tokens, Some(comment), "comment");
    if tokens.is_empty() {
        vec![plain_toml(line)]
    } else {
        tokens
    }
}

fn plain_toml(line: &str) -> TomlToken {
    TomlToken {
        value: line.to_string(),
        kind: "plain".to_string(),
    }
}

fn tokenize_toml_key(key_part: &str, tokens: &mut Vec<TomlToken>) {
    let leading = key_part.len() - key_part.trim_start().len();
    let trailing = key_part.len() - key_part.trim_end().len();
    let key_end = key_part.len().saturating_sub(trailing);
    push_toml_token(tokens, Some(&key_part[..leading]), "plain");
    let key = if key_end >= leading {
        &key_part[leading..key_end]
    } else {
        ""
    };
    push_toml_token(tokens, Some(key), "key");
    push_toml_token(tokens, Some(&key_part[key_end..]), "plain");
}

fn tokenize_toml_value(value: &str, tokens: &mut Vec<TomlToken>) {
    let mut cursor = 0;
    while cursor < value.len() {
        let rest = &value[cursor..];
        if let Some(whitespace) = WHITESPACE.find(rest) {
            push_toml_token(tokens, Some(whitespace.as_str()), "plain");
            cursor += whitespace.end();
            continue;
        }

        let character = rest.chars().next().expect("non-empty rest");
        if character == '"' || character == '\'' {
            let string_end = find_toml_string_end(value, cursor, character);
            push_toml_token(tokens, Some(&value[cursor..string_end]), "string");
            cursor = string_end;
            continue;
        }

        if let Some(found) = TOML_BOOL.find(rest) {
            push_toml_token(tokens, Some(found.as_str()), "boolean");
            cursor += found.end();
            continue;
        }

        if let Some(found) = TOML_DATE.find(rest) {
            push_toml_token(tokens, Some(found.as_str()), "date");
            cursor += found.end();
            continue;
        }

        if let Some(found) = TOML_NUMBER.find(rest) {
            push_toml_token(tokens, Some(found.as_str()), "number");
            cursor += found.end();
            continue;
        }

        if "[]{}.,=".contains(character) {
            push_toml_token(tokens, Some(&character.to_string()), "punctuation");
            cursor += character.len_utf8();
            continue;
        }

        push_toml_token(tokens, Some(&character.to_string()), "plain");
        cursor += character.len_utf8();
    }
}

fn find_toml_delimiter(line: &str, delimiter: char) -> Option<usize> {
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for (index, character) in line.char_indices() {
        if let Some(active_quote) = quote {
            if active_quote == '"' && character == '\\' && !escaped {
                escaped = true;
                continue;
            }
            if character == active_quote && !escaped {
                quote = None;
            }
            escaped = false;
            continue;
        }
        if character == '"' || character == '\'' {
            quote = Some(character);
            continue;
        }
        if character == delimiter {
            return Some(index);
        }
    }
    None
}

fn find_toml_string_end(value: &str, start: usize, quote: char) -> usize {
    let mut escaped = false;
    let mut iterator = value[start..].char_indices();
    iterator.next();
    for (offset, character) in iterator {
        let index = start + offset;
        if quote == '"' && character == '\\' && !escaped {
            escaped = true;
            continue;
        }
        if character == quote && !escaped {
            return index + character.len_utf8();
        }
        escaped = false;
    }
    value.len()
}

fn push_toml_token(tokens: &mut Vec<TomlToken>, value: Option<&str>, kind: &str) {
    if let Some(value) = value {
        if !value.is_empty() {
            tokens.push(TomlToken {
                value: value.to_string(),
                kind: kind.to_string(),
            });
        }
    }
}
