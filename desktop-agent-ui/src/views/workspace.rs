use crate::reactive::prelude::*;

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
use super::update::update_banner;

pub fn workspace() -> Element {
    rsx! {
        Workspace {}
    }
}

#[component]
fn Workspace() -> Element {
    let state = expect_state();
    let active_tab = use_memo(move || {
        let active = state.active_tab.get();
        visible_tabs(state)
            .find_map(|(tab, _, _)| (tab == active).then_some(tab))
            .unwrap_or(TabKey::Overview)
    });
    let has_config = use_memo(move || state.config.with(Option::is_some));
    rsx! {
        main { class: "app-frame",
            div { class: if state.sidebar_collapsed.get() { "shell sidebar-collapsed" } else { "shell" },
                {sidebar()}
                section { class: "workspace",
                    {topbar()}
                    {update_banner()}
                    {
                        (|| {
                            if state.loading.get() {
                                return rsx! {
                                    section { class: "loading",
                                        {crate::components::icon::icon("loader", "app-icon-spin")}
                                        span { "加载中" }
                                    }
                                };
                            }
                            if !has_config() {
                                return rsx! {
                                    section { class: "empty-state",
                                        {crate::components::icon::icon("triangle-alert", "semantic-warning")}
                                        h2 { "未载入配置" }
                                    }
                                };
                            }
                            match active_tab() {
                                TabKey::Overview => overview_view(),
                                TabKey::AdminRequests => admin_view(),
                                TabKey::Forwarding => forwarding_view(),
                                TabKey::Egress => egress_view(),
                                TabKey::Routing => routing_view(),
                                TabKey::Capture => capture_view(),
                                TabKey::Diagnostics => diagnostics_view(),
                                TabKey::Logs => logs_view(),
                                TabKey::Toml => toml_view(),
                            }
                        })()
                    }
                }
                {toast_stack()}
                {state.rotate_dialog.get().then(|| rotate_dialog())}
            }
        }
    }
}
