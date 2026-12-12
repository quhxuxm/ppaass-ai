use std::sync::LazyLock;

use crate::reactive::prelude::*;
use regex::Regex;

use crate::components::icon::icon;
use crate::desktop::{normalize_rules, set_direct_rules};
use crate::state::{AppState, ToastKind, expect_state};

use super::{direct_mode_label, presets::PRESETS};

struct RuleGroup {
    label: &'static str,
    glyph: &'static str,
    modes: &'static [&'static str],
}

const GROUPS: [RuleGroup; 4] = [
    RuleGroup {
        label: "通配符",
        glyph: "asterisk",
        modes: &["HTTP/SOCKS5", "TUN + DNS 缓存"],
    },
    RuleGroup {
        label: "IP / CIDR",
        glyph: "hash",
        modes: &["TUN", "已解析 IP 目标"],
    },
    RuleGroup {
        label: "域名",
        glyph: "globe",
        modes: &["HTTP/SOCKS5", "TUN + DNS 缓存"],
    },
    RuleGroup {
        label: "其他",
        glyph: "ellipsis",
        modes: &["按规则内容匹配"],
    },
];

static NETWORK: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?:/[0-9]{1,2})?$|^(?:[0-9a-f]{0,4}:){1,7}[0-9a-f]{0,4}(?:/[0-9]{1,3})?$")
        .expect("valid network rule pattern")
});
static DOMAIN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-z0-9._-]+$").expect("valid domain rule pattern"));

fn group_index(rule: &str) -> usize {
    let rule = rule.trim().to_ascii_lowercase();
    if rule.contains('*') {
        0
    } else if NETWORK.is_match(&rule) {
        1
    } else if DOMAIN.is_match(&rule) {
        2
    } else {
        3
    }
}

fn add_rules(state: AppState, items: impl IntoIterator<Item = String>) {
    if state.config_locked() || state.config.with_untracked(Option::is_none) {
        return;
    }
    let mut current = state.summary().direct_rules;
    current.extend(items);
    if set_direct_rules(state, current) {
        state.rule_draft.set(String::new());
        state.show_toast(ToastKind::Success, "规则已更新");
    }
}

pub(super) fn rule_manager() -> Element {
    rsx! {
        RuleManager {}
    }
}

#[component]
fn RuleManager() -> Element {
    let state = expect_state();
    let add_draft = move |event: web_sys::Event| {
        event.prevent_default();
        let draft = state.rule_draft.get_untracked();
        add_rules(
            state,
            draft
                .split(|c: char| c.is_whitespace() || matches!(c, ',' | '，' | ';' | '；'))
                .map(str::to_owned),
        );
    };
    rsx! {
        div { class: "rule-manager",
            div { class: "rule-editor-grid",
                section { class: "rule-presets",
                    div { class: "section-heading",
                        span { "快捷预设" }
                        strong { {format!("{} 项", PRESETS.len())} }
                    }
                    div { class: "preset-list compact",
                        {PRESETS.iter().map(|&(label, glyph, rules)| rsx! {
                            button {
                                r#type: "button",
                                disabled: state.config_locked(),
                                onclick: move |_| { add_rules(state, rules.iter().map(|rule| (*rule).to_owned())) },
                                class: "p-button p-button-outlined p-button-secondary",
                                {icon(glyph, "p-button-icon")}
                                span { class: "p-button-label", {label} }
                            }
                        }).into_iter()}
                    }
                }
                section { class: "rule-create",
                    div { class: "section-heading",
                        span { "添加规则" }
                        strong { {direct_mode_label(&state.summary().direct_mode)} }
                    }
                    div { class: "rule-scope-note",
                        {icon("info", "")}
                        span {

                            "HTTP / SOCKS5 可填域名；TUN 优先填 IP/CIDR；TUN 域名规则需开启代理 DNS。"
                        }
                    }
                    form {
                        onsubmit: move |event: FormEvent| (add_draft)(event.data().as_web_event()),
                        class: "rule-compose",
                        label { class: "field rule-input-field",
                            span {

                                {icon("circle-plus", "")}
                                "规则值"
                            }
                            input {
                                placeholder: "example.com / *.example.com / 10.0.0.0/8",
                                value: state.rule_draft.get(),
                                disabled: state.config_locked(),
                                oninput: move |event: FormEvent| {
                                    let event = event.data().as_web_event();
                                    state.rule_draft.set(event_target_value(&event))
                                },
                                class: "p-inputtext",

                            }
                        }
                        button {
                            r#type: "submit",
                            disabled: state.config_locked(),
                            class: "p-button p-button-primary",
                            {icon("plus", "p-button-icon")}
                            span { class: "p-button-label", "添加" }
                        }
                    }
                }
            }
            {rule_inventory(state)}
        }
    }
}

type RuleRows = Vec<(usize, String)>;

fn rule_inventory(state: AppState) -> Element {
    rsx! {
        RuleInventory { state }
    }
}

#[component]
fn RuleInventory(state: AppState) -> Element {
    let active = UiSignal::use_value(|| 0usize);
    let rows: Memo<[RuleRows; 4]> = use_memo(move || {
        let mut by_group = std::array::from_fn(|_| Vec::new());
        for (index, rule) in normalize_rules(state.summary().direct_rules)
            .into_iter()
            .enumerate()
        {
            by_group[group_index(&rule)].push((index, rule));
        }
        by_group
    });
    let total = move || rows.with(|rows| rows.iter().map(Vec::len).sum::<usize>());
    rsx! {
        section { class: "rule-inventory",
            div { class: "section-heading",
                span { "当前规则" }
                strong {

                    {
                        format!(
                            "{} 组 · {} 条",
                            rows.with(|groups| groups.iter().filter(|group| !group.is_empty()).count()),
                            total(),
                        )
                    }
                }
            }
            if total() != 0 {
                div {
                    role: "tablist",
                    "aria-label": "直连规则类型",
                    class: "rule-type-tabs",
                    {GROUPS.iter().enumerate().map(|(index, group)| rsx! {
                        button {
                            r#type: "button",
                            role: "tab",
                            "aria-selected": (active.get() == index).to_string(),
                            onclick: move |_| { active.set(index) },
                            class: classes("", &[("active", active.get() == index)]),
                            {icon(group.glyph, "")}
                            span { {group.label} }
                            strong { "{rows.with(|rows| rows[index].len())}" }
                        }
                    }).into_iter()}
                }
                {rule_table(active.get(), rows, state)}
            } else {
                {
                    rsx! {
                        div { class: "empty-rules", "未配置" }
                    }
                }
            }
        }
    }
}

fn rule_table(index: usize, rows: Memo<[RuleRows; 4]>, state: AppState) -> Element {
    let group = &GROUPS[index];
    let modes = group.modes.join(" / ");
    let remove = move |index| {
        if state.config_locked() {
            return;
        }
        let mut rules = normalize_rules(state.summary().direct_rules);
        if index < rules.len() {
            rules.remove(index);
            set_direct_rules(state, rules);
        }
    };
    rsx! {
        div {
            role: "table",
            tabindex: "0",
            "aria-label": format!("{}直连规则", group.label),
            class: "rule-table",
            section { role: "rowgroup", class: "rule-table-group",
                div { class: "rule-table-group-heading",
                    div { class: "rule-table-group-title",
                        {icon(group.glyph, "")}
                        span { {group.label} }
                        strong { "{rows.with(|rows| rows[index].len())}" }
                    }
                    span { {group.modes.join(" · ")} }
                }
                if rows.with(|rows| rows[index].is_empty()) {
                    div { class: "rule-table-empty", {format!("暂无{}规则", group.label)} }
                }
                for item in rows.with(|rows| rows[index].clone()) {
                    Fragment { key: "{item:?}",
                        {
                            (|(rule_index, rule): (usize, String)| {
                                let scope = modes.clone();
                                let title = rule.clone();
                                let label = format!("删除规则 {rule}");
                                rsx! {
                                    div { role: "row", class: "rule-table-row",
                                        code { role: "cell", title, {rule} }
                                        span { role: "cell", class: "rule-table-scope", {scope} }
                                        div { role: "cell", class: "rule-table-action",
                                            button {
                                                r#type: "button",
                                                "aria-label": label,
                                                disabled: state.config_locked(),
                                                onclick: move |_| { remove(rule_index) },
                                                class: "rule-table-remove",
                                                span { "aria-hidden": "true", class: "rule-chip-remove-mark" }
                                            }
                                        }
                                    }
                                }
                            })(item)
                        }
                    }
                }
            }
        }
    }
}
