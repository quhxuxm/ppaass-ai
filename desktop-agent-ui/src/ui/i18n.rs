use std::sync::LazyLock;

use regex::Regex;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Locale {
    #[default]
    ZhCn,
    En,
}

impl Locale {
    pub fn from_code(code: &str) -> Self {
        if code == "en" {
            Self::En
        } else {
            Self::ZhCn
        }
    }

    pub fn code(self) -> &'static str {
        match self {
            Self::ZhCn => "zh-CN",
            Self::En => "en",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::ZhCn => "中文",
            Self::En => "English",
        }
    }
}

use super::i18n_messages::MESSAGES;

static SORTED_MESSAGES: LazyLock<Vec<(&'static str, &'static str)>> = LazyLock::new(|| {
    let mut messages = MESSAGES.to_vec();
    messages.sort_by_key(|(source, _)| std::cmp::Reverse(source.chars().count()));
    messages
});

static ITEM_COUNT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(\d+) 条").expect("valid item count regex"));
static PACKET_COUNT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(\d+) 包").expect("valid packet count regex"));
static NODE_COUNT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(\d+) 个节点").expect("valid node count regex"));
static EXTRA_SPACES: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\s{2,}").expect("valid spaces regex"));

pub fn tr(locale: Locale, source: &str) -> String {
    if locale == Locale::ZhCn {
        return source.to_string();
    }
    if let Some((_, translation)) = MESSAGES.iter().find(|(key, _)| *key == source) {
        return (*translation).to_string();
    }
    let mut result = source.to_string();
    for (chinese, english) in SORTED_MESSAGES.iter() {
        if result.contains(chinese) {
            result = result.replace(chinese, english);
        }
    }
    let result = ITEM_COUNT.replace_all(&result, "$1 items");
    let result = PACKET_COUNT.replace_all(&result, "$1 packets");
    let result = NODE_COUNT.replace_all(&result, "$1 nodes");
    EXTRA_SPACES.replace_all(&result, " ").into_owned()
}
