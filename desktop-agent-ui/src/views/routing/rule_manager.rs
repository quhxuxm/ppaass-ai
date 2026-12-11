use std::sync::LazyLock;

use leptos::prelude::*;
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
    set_direct_rules(state, current, false);
    state.rule_draft.set(String::new());
    state.show_toast(ToastKind::Success, "规则已更新");
}

pub(super) fn rule_manager() -> impl IntoView {
    let state = expect_state();
    let add_draft = move |event: leptos::ev::SubmitEvent| {
        event.prevent_default();
        let draft = state.rule_draft.get_untracked();
        add_rules(
            state,
            draft
                .split(|c: char| c.is_whitespace() || matches!(c, ',' | '，' | ';' | '；'))
                .map(str::to_owned),
        );
    };
    view! {
        <div class="rule-manager">
            <div class="rule-editor-grid">
                <section class="rule-presets">
                    <div class="section-heading">
                        <span>"快捷预设"</span><strong>{format!("{} 项", PRESETS.len())}</strong>
                    </div>
                    <div class="preset-list compact">
                        {PRESETS.iter().map(|&(label, glyph, rules)| view! {
                            <button type="button" class="p-button p-button-outlined p-button-secondary"
                                disabled=move || state.config_locked()
                                on:click=move |_| add_rules(state, rules.iter().map(|rule| (*rule).to_owned()))
                            >
                                {icon(glyph, "p-button-icon")}
                                <span class="p-button-label">{label}</span>
                            </button>
                        }).collect_view()}
                    </div>
                </section>
                <section class="rule-create">
                    <div class="section-heading">
                        <span>"添加规则"</span><strong>{move || direct_mode_label(&state.summary().direct_mode)}</strong>
                    </div>
                    <div class="rule-scope-note">
                        {icon("info", "")}
                        <span>"HTTP / SOCKS5 可填域名；TUN 优先填 IP/CIDR；TUN 域名规则需开启代理 DNS。"</span>
                    </div>
                    <form class="rule-compose" on:submit=add_draft>
                        <label class="field rule-input-field">
                            <span>{icon("circle-plus", "")}"规则值"</span>
                            <input
                                class="p-inputtext"
                                placeholder="example.com / *.example.com / 10.0.0.0/8"
                                prop:value=state.rule_draft
                                disabled=move || state.config_locked()
                                on:input=move |event| state.rule_draft.set(event_target_value(&event))
                            />
                        </label>
                        <button class="p-button p-button-primary" type="submit" disabled=move || state.config_locked()>
                            {icon("plus", "p-button-icon")}
                            <span class="p-button-label">"添加"</span>
                        </button>
                    </form>
                </section>
            </div>
            {rule_inventory(state)}
        </div>
    }
}

type RuleRows = Vec<(usize, String)>;

fn rule_inventory(state: AppState) -> impl IntoView {
    let active = RwSignal::new(0usize);
    let rows: Memo<[RuleRows; 4]> = Memo::new(move |_| {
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
    view! {
        <section class="rule-inventory">
            <div class="section-heading">
                <span>"当前规则"</span>
                <strong>{move || format!("{} 组 · {} 条", rows.with(|groups| groups.iter().filter(|group| !group.is_empty()).count()), total())}</strong>
            </div>
            <Show when=move || total() != 0 fallback=|| view! { <div class="empty-rules">"未配置"</div> }>
                <div class="rule-type-tabs" role="tablist" aria-label="直连规则类型">
                    {GROUPS.iter().enumerate().map(|(index, group)| view! {
                        <button type="button" role="tab" class:active=move || active.get() == index
                            aria-selected=move || (active.get() == index).to_string()
                            on:click=move |_| active.set(index)
                        >
                            {icon(group.glyph, "")}
                            <span>{group.label}</span>
                            <strong>{move || rows.with(|rows| rows[index].len())}</strong>
                        </button>
                    }).collect_view()}
                </div>
                {move || rule_table(active.get(), rows, state)}
            </Show>
        </section>
    }
}

fn rule_table(index: usize, rows: Memo<[RuleRows; 4]>, state: AppState) -> impl IntoView {
    let group = &GROUPS[index];
    let modes = group.modes.join(" / ");
    let remove = move |index| {
        if state.config_locked() {
            return;
        }
        let mut rules = normalize_rules(state.summary().direct_rules);
        if index < rules.len() {
            rules.remove(index);
            set_direct_rules(state, rules, false);
        }
    };
    view! {
        <div class="rule-table" role="table" tabindex="0" aria-label=format!("{}直连规则", group.label)>
            <section class="rule-table-group" role="rowgroup">
                <div class="rule-table-group-heading">
                    <div class="rule-table-group-title">
                        {icon(group.glyph, "")}
                        <span>{group.label}</span>
                        <strong>{move || rows.with(|rows| rows[index].len())}</strong>
                    </div>
                    <span>{group.modes.join(" · ")}</span>
                </div>
                <Show when=move || rows.with(|rows| rows[index].is_empty())>
                    <div class="rule-table-empty">{format!("暂无{}规则", group.label)}</div>
                </Show>
                <For
                    each=move || rows.with(|rows| rows[index].clone())
                    key=|(index, rule)| (*index, rule.clone())
                    children=move |(rule_index, rule): (usize, String)| {
                        let scope = modes.clone();
                        let title = rule.clone();
                        let label = format!("删除规则 {rule}");
                        view! {
                            <div class="rule-table-row" role="row">
                                <code role="cell" title=title>{rule}</code>
                                <span role="cell" class="rule-table-scope">{scope}</span>
                                <div role="cell" class="rule-table-action">
                                    <button type="button" class="rule-table-remove" aria-label=label
                                        disabled=move || state.config_locked() on:click=move |_| remove(rule_index)
                                    >
                                        <span class="rule-chip-remove-mark" aria-hidden="true"></span>
                                    </button>
                                </div>
                            </div>
                        }
                    }
                />
            </section>
        </div>
    }
}
