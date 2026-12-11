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
use super::sidebar::sidebar;
use super::toml::toml_view;
use super::topbar::topbar;

pub fn workspace() -> impl IntoView {
    let state = expect_state();
    view! {
        <div class=move || {
            if state.sidebar_collapsed.get() {
                "shell sidebar-collapsed"
            } else {
                "shell"
            }
        }>
            {sidebar()}
            <main class="content">
                {topbar()}
                <div class="content-scroll">
                    {move || match state.active_tab.get() {
                        TabKey::Overview => overview_view().into_any(),
                        TabKey::AdminRequests => admin_view().into_any(),
                        TabKey::Forwarding => forwarding_view().into_any(),
                        TabKey::Egress => egress_view().into_any(),
                        TabKey::Routing => routing_view().into_any(),
                        TabKey::Capture => capture_view().into_any(),
                        TabKey::Diagnostics => diagnostics_view().into_any(),
                        TabKey::Logs => logs_view().into_any(),
                        TabKey::Toml => toml_view().into_any(),
                    }}
                </div>
            </main>
            {toast_stack()}
            {move || state.rotate_dialog.get().then(|| rotate_dialog())}
        </div>
    }
}
