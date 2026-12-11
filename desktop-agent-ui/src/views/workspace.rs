use leptos::prelude::*;

use crate::components::toast::toast_stack;
use crate::models::TabKey;
use crate::state::expect_state;

use super::admin::admin_view;
use super::capture::capture_view;
use super::diagnostics::diagnostics_view;
use super::egress::egress_view;
use super::forwarding::forwarding_view;
use super::logs::logs_view;
use super::overview::overview_view;
use super::rotate_dialog::rotate_dialog;
use super::routing::routing_view;
use super::sidebar::{sidebar, visible_tabs};
use super::toml::toml_view;
use super::topbar::topbar;

pub fn workspace() -> impl IntoView {
    let state = expect_state();
    let active_tab = Memo::new(move |_| {
        let active = state.active_tab.get();
        visible_tabs(state)
            .find_map(|(tab, _, _)| (tab == active).then_some(tab))
            .unwrap_or(TabKey::Overview)
    });
    let has_config = Memo::new(move |_| state.config.with(Option::is_some));
    view! {
        <main class="app-frame">
            <div class=move || {
                if state.sidebar_collapsed.get() {
                    "shell sidebar-collapsed"
                } else {
                    "shell"
                }
            }>
                {sidebar()}
                <section class="workspace">
                    {topbar()}
                    {move || {
                        if state.loading.get() {
                            return view! {
                                <section class="loading">
                                    {crate::components::icon::icon("loader", "app-icon-spin")}
                                    <span>"加载中"</span>
                                </section>
                            }.into_any();
                        }
                        if !has_config.get() {
                            return view! {
                                <section class="empty-state">
                                    {crate::components::icon::icon("triangle-alert", "semantic-warning")}
                                    <h2>"未载入配置"</h2>
                                </section>
                            }.into_any();
                        }
                        match active_tab.get() {
                            TabKey::Overview => overview_view().into_any(),
                            TabKey::AdminRequests => admin_view().into_any(),
                            TabKey::Forwarding => forwarding_view().into_any(),
                            TabKey::Egress => egress_view().into_any(),
                            TabKey::Routing => routing_view().into_any(),
                            TabKey::Capture => capture_view().into_any(),
                            TabKey::Diagnostics => diagnostics_view().into_any(),
                            TabKey::Logs => logs_view().into_any(),
                            TabKey::Toml => toml_view().into_any(),
                        }
                    }}
                </section>
                {toast_stack()}
                {move || state.rotate_dialog.get().then(|| rotate_dialog())}
            </div>
        </main>
    }
}
