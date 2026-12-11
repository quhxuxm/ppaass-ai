use leptos::prelude::*;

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

pub fn sidebar() -> impl IntoView {
    let state = expect_state();
    let collapsed = state.sidebar_collapsed;

    let manage = move |_| {
        leptos::task::spawn_local(auth_actions::open_account_management(state));
    };
    let rotate = move |_| state.rotate_dialog.set(true);
    let logout = move |_| {
        leptos::task::spawn_local(auth_actions::logout(state));
    };

    view! {
        <aside class=move || {
            if collapsed.get() { "sidebar collapsed" } else { "sidebar" }
        }>
            <div class="brand">
                <div class="brand-mark">
                    <img src="/app-icon.png" alt="" aria-hidden="true" />
                </div>
                <div class="brand-copy">
                    <div class="brand-title">"PPAASS"</div>
                    <div class="brand-subtitle">"桌面代理"</div>
                </div>
                <button
                    class="sidebar-toggle p-button p-button-text p-button-rounded"
                    aria-label=move || if collapsed.get() { "展开导航" } else { "收起导航" }
                    on:click=move |_| collapsed.update(|value| *value = !*value)
                >
                    {move || icon(if collapsed.get() { "chevron-right" } else { "chevron-left" }, "")}
                </button>
            </div>

            <nav class="nav">
                {move || {
                    let current = state.active_tab.get();
                    let pending = state.admin_inbox.get().requests.len();
                    visible_tabs(state)
                        .map(|(key, label, icon_name)| {
                            let counted = key == TabKey::AdminRequests && pending > 0;
                            view! {
                                <button
                                    class="nav-button p-button p-button-text"
                                    class:active=key == current
                                    class:nav-button-count-badge=counted
                                    class:nav-button-count-badge-wide=(counted && pending > 9)
                                    aria-current=(key == current).then_some("page")
                                    title=label
                                    on:click=move |_| state.active_tab.set(key)
                                >
                                    {icon(icon_name, "p-button-icon nav-icon-plate")}
                                    <span class="p-button-label">{label}</span>
                                    {move || {
                                        (key == TabKey::AdminRequests && pending > 0)
                                            .then(|| {
                                                view! {
                                                    <span class="nav-request-badge p-badge p-badge-danger"
                                                        class:nav-request-badge-circle=(pending < 10)
                                                        class:nav-request-badge-wide=(pending > 9)>
                                                        {pending}
                                                    </span>
                                                }
                                            })
                                    }}
                                </button>
                            }
                        })
                        .collect_view()
                }}
            </nav>

            <section class="sidebar-account" title=move || {
                format!("当前账户：{}", state.account().map(|account| account.username).unwrap_or_default())
            }>
                <div class="sidebar-account-identity">
                    <span class="sidebar-account-avatar" aria-hidden="true">
                        {move || {
                            state
                                .account()
                                .and_then(|account| account.avatar_url)
                                .map(|url| view! { <img src=url alt="" /> }.into_any())
                                .unwrap_or_else(|| icon("user", "").into_any())
                        }}
                    </span>
                    <span class="sidebar-account-copy">
                        <small>{move || if state.is_admin() { "管理员" } else { "普通用户" }}</small>
                        <strong>{move || {
                            state
                                .account()
                                .map(|account| account.display_name.unwrap_or(account.username))
                                .unwrap_or_default()
                        }}</strong>
                    </span>
                </div>
                <button
                    class="sidebar-account-action p-button p-button-text p-button-secondary"
                    on:click=manage
                    disabled=move || state.busy.get() || state.account_management_loading.get()
                >
                    {icon("user", "p-button-icon")}
                    <span class="p-button-label">{move || if state.is_admin() { "管理用户" } else { "账户管理" }}</span>
                </button>
                <Show when=move || state.active_account() && state.account().is_some_and(|account| account.permissions.iter().any(|permission| permission == "key.rotate"))>
                <button
                    class="sidebar-account-action p-button p-button-text p-button-secondary"
                    on:click=rotate
                    disabled=move || state.busy.get() || state.key_rotation_loading.get()
                >
                    {icon("key", "p-button-icon")}
                    <span class="p-button-label">"生成新密钥"</span>
                </button>
                </Show>
                <button
                    class="sidebar-logout p-button p-button-text p-button-secondary"
                    aria-label="退出当前账户"
                    on:click=logout
                    disabled=move || state.busy.get() || state.logging_out.get()
                >
                    {icon("log-out", "p-button-icon")}
                    <span class="p-button-label">"退出"</span>
                </button>
            </section>
        </aside>
    }
}
