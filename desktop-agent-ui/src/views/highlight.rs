use std::sync::LazyLock;

use crate::reactive::prelude::*;
use regex::Regex;

static LOG: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?x)
          (?P<timestamp>\d{4}-\d{2}-\d{2}T\S+)
        | (?P<level>\b(?:TRACE|DEBUG|INFO|WARN|ERROR)\b)
        | (?P<thread>ThreadId\([^)]+\))
        | (?P<target>\b[A-Za-z_][\w:.-]*\.rs:\d+:\d+:)
        | (?P<field>\b[A-Za-z_][\w.-]*=)
        | (?P<string>"(?:[^"\\]|\\.)*")
        | (?P<address>\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b)
        | (?P<number>\b\d+(?:\.\d+)?\b)
        "#,
    )
    .expect("valid log pattern")
});

static TOML: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?xm)
          (?P<section>^[^\S\n]*\[\[?[^\]\n]+\]\]?)
        | (?P<key>^[^\S\n]*(?:[^\s\#="'\[\{]+|"[^"\n]*"|'[^'\n]*')[^\S\n]*=)
        | (?P<comment>\#[^\n]*)
        | (?P<string>"(?:[^"\\\n]|\\.)*(?:"|$)|'[^'\n]*(?:'|$))
        | (?P<boolean>\b(?:true|false)\b)
        | (?P<date>\b\d{4}-\d{2}-\d{2}(?:[Tt][0-9:.+Zz-]+)?)
        | (?P<number>[+-]?(?:0x[0-9a-fA-F_]+|0o[0-7_]+|0b[01_]+|\d[\d_]*(?:\.\d[\d_]*)?(?:[eE][+-]?\d[\d_]*)?))
        | (?P<equals>=)
        | (?P<punctuation>[\[\]{}.,])
        "#,
    )
    .expect("valid TOML pattern")
});

pub(super) fn log_line(line: String) -> Element {
    let level = LOG.captures_iter(&line).find_map(|capture| {
        capture
            .name("level")
            .map(|level| level.as_str().to_ascii_lowercase())
    });
    let class = level.map_or_else(
        || "log-line".to_string(),
        |level| format!("log-line log-line-{level}"),
    );
    let tokens = tokens(&line, &LOG, "log");
    rsx! {
        div { title: line, class, {tokens.into_iter()} }
    }
}

pub(super) fn toml_source(raw: &str) -> Element {
    let tokens = tokens(raw, &TOML, "toml");
    rsx! {
        code {

            {tokens.into_iter()}
            {"\n"}
        }
    }
}

fn tokens(raw: &str, pattern: &Regex, prefix: &str) -> Vec<Element> {
    let mut cursor = 0;
    let mut tokens = Vec::new();
    for capture in pattern.captures_iter(raw) {
        let Some((kind, matched)) = pattern
            .capture_names()
            .flatten()
            .find_map(|kind| capture.name(kind).map(|matched| (kind, matched)))
        else {
            continue;
        };
        if cursor < matched.start() {
            let text = &raw[cursor..matched.start()];
            tokens.push(rsx! { "{text}" });
        }
        let value = matched.as_str().to_string();
        let class = if kind == "level" {
            format!("log-token log-level-{}", value.to_ascii_lowercase())
        } else {
            format!("{prefix}-token {prefix}-{kind}")
        };
        tokens.push(rsx! {
            span { class, {value} }
        });
        cursor = matched.end();
    }
    if cursor < raw.len() {
        let text = &raw[cursor..];
        tokens.push(rsx! { "{text}" });
    }
    tokens
}
