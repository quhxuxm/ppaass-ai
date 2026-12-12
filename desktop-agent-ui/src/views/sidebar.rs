use crate::reactive::prelude::*;

use crate::auth_actions;
use crate::components::icon::icon;
use crate::models::TabKey;
use crate::state::expect_state;

pub const TABS: [(TabKey, &str, &str); 9] = [
    (TabKey::Overview, "总览", "layout-dashboard"),
    (TabKey::AdminRequests, "密钥申请", "key"),
    (TabKey::Forwarding, "转发", "network"),
    (TabKey::Egress, "出口", "waypoints"),
    (TabKey::Routing, "系统", "settings"),
    (TabKey::Capture, "抓包", "file-down"),
    (TabKey::Diagnostics, "诊断", "activity"),
    (TabKey::Logs, "日志", "scroll-text"),
    (TabKey::Toml, "TOML", "code"),
];

pub fn visible_tabs(
    state: crate::state::AppState,
) -> impl Iterator<Item = (TabKey, &'static str, &'static str)> {
    TABS.iter()
        .filter(move |(key, _, _)| match key {
            TabKey::AdminRequests => state.is_admin() && state.active_account(),
            TabKey::Capture => state.can_capture(),
            TabKey::Egress => state.can_edit_egress(),
            TabKey::Toml => state.can_view_raw_config(),
            _ => true,
        })
        .copied()
}

pub fn sidebar() -> Element {
    rsx! {
        Sidebar {}
    }
}

#[component]
fn Sidebar() -> Element {
    let state = expect_state();
    let collapsed = state.sidebar_collapsed;

    let manage = move |_| {
        crate::bridge::spawn(auth_actions::open_account_management(state, None));
    };
    let rotate = move |_| state.rotate_dialog.set(true);
    let logout = move |_| {
        crate::bridge::spawn(auth_actions::logout(state));
    };

    rsx! {
        aside { class: if collapsed.get() { "sidebar collapsed" } else { "sidebar" },
            div { class: "brand",
                div { class: "brand-mark",
                    img {
                        src: "/app-icon.png",
                        alt: "",
                        "aria-hidden": "true",

                    }
                }
                div { class: "brand-copy",
                    div { class: "brand-title", "PPAASS" }
                    div { class: "brand-subtitle", "桌面代理" }
                }
                button {
                    "aria-label": if collapsed.get() { "展开导航" } else { "收起导航" },
                    onclick: move |_| { collapsed.update(|value| *value = !*value) },
                    class: "sidebar-toggle p-button p-button-text p-button-rounded",
                    {icon(if collapsed.get() { "chevron-right" } else { "chevron-left" }, "")}
                }
            }
            nav { class: "nav",
                {
                    {
                        let current = state.active_tab.get();
                        let pending = state.admin_inbox.get().requests.len();
                        visible_tabs(state)
                            .map(move |(key, label, icon_name)| {
                                let counted = key == TabKey::AdminRequests && pending > 0;
                                rsx! {
                                    button {
                                        key: "{key:?}",
                                        "aria-current": (key == current).then_some("page"),
                                        title: label,
                                        onclick: move |_| { state.active_tab.set(key) },
                                        class: classes(
                                            "nav-button p-button p-button-text",
                                            &[
                                                ("active", key == current),
                                                ("nav-button-count-badge", counted),
                                                ("nav-button-count-badge-wide", (counted && pending > 9)),
                                            ],
                                        ),
                                        {icon(icon_name, "p-button-icon nav-icon-plate")}
                                        span { class: "p-button-label", {label} }
                                        {
                                            {
                                                (key == TabKey::AdminRequests && pending > 0)
                                                    .then(|| {
                                                        rsx! {
                                                            span {
                                                                class: classes(
                                                                    "nav-request-badge p-badge p-badge-danger",
                                                                    &[
                                                                        ("nav-request-badge-circle", (pending < 10)),
                                                                        ("nav-request-badge-wide", (pending > 9)),
                                                                    ],
                                                                ),
                                                                "{pending}"
                                                            }
                                                        }
                                                    })
                                            }
                                        }
                                    }
                                }
                            })
                            .into_iter()
                    }
                }
            }
            section {
                title: {
                    format!(
                        "当前账户：{}",
                        state.account().map(|account| account.username).unwrap_or_default(),
                    )
                },
                class: "sidebar-account",
                div { class: "sidebar-account-identity",
                    span {
                        "aria-hidden": "true",
                        class: "sidebar-account-avatar",
                        {
                            {
                                state
                                    .account()
                                    .and_then(|account| account.avatar_url)
                                    .map(|url| rsx! {
                                        img { src: url, alt: "" }
                                    })
                                    .unwrap_or_else(|| icon("user", ""))
                            }
                        }
                    }
                    span { class: "sidebar-account-copy",
                        small { {if state.is_admin() { "管理员" } else { "普通用户" }} }
                        strong {

                            {
                                {
                                    state
                                        .account()
                                        .map(|account| account.display_name.unwrap_or(account.username))
                                        .unwrap_or_default()
                                }
                            }
                        }
                    }
                }
                button {
                    "aria-label": if state.is_admin() { "管理用户" } else { "账户管理" },
                    onclick: move |event: MouseEvent| (manage)(event.data().as_web_event()),
                    disabled: state.busy.get() || state.account_management_loading.get(),
                    class: "sidebar-account-action p-button p-button-text p-button-secondary",
                    {icon("user", "p-button-icon")}
                    span { class: "p-button-label",
                        {if state.is_admin() { "管理用户" } else { "账户管理" }}
                    }
                }
                if state.active_account()
                    && state
                        .account()
                        .is_some_and(|account| {
                            account.permissions.iter().any(|permission| permission == "key.rotate")
                        })
                {
                    button {
                        "aria-label": "生成新密钥",
                        onclick: move |event: MouseEvent| (rotate)(event.data().as_web_event()),
                        disabled: state.busy.get() || state.key_rotation_loading.get(),
                        class: "sidebar-account-action p-button p-button-text p-button-secondary",
                        {icon("key", "p-button-icon")}
                        span { class: "p-button-label", "生成新密钥" }
                    }
                }
                button {
                    "aria-label": "退出当前账户",
                    onclick: move |event: MouseEvent| (logout)(event.data().as_web_event()),
                    disabled: state.busy.get() || state.logging_out.get(),
                    class: "sidebar-logout p-button p-button-text p-button-secondary",
                    {icon("log-out", "p-button-icon")}
                    span { class: "p-button-label", "退出" }
                }
            }
        }
    }
}
