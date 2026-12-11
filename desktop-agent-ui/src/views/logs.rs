use leptos::prelude::*;

use crate::components::icon::icon;
use crate::desktop;
use crate::state::expect_state;

pub fn logs_view() -> impl IntoView {
    let state = expect_state();
    let view_ref = NodeRef::<leptos::html::Div>::new();

    Effect::new(move |_| {
        let logs = state.agent.get().logs;
        let _ = logs;
        if let Some(element) = view_ref.get() {
            element.set_scroll_top(element.scroll_height());
        }
    });

    view! {
        <section class="panel p-card full-height">
            <div class="panel-heading inline">
                <h2>"日志"</h2>
                <button
                    class="p-button p-button-secondary p-button-outlined p-button-small"
                    on:click=move |_| {
                        leptos::task::spawn_local(desktop::refresh_agent(state));
                    }
                >
                    {icon("refresh", "p-button-icon")}
                    <span>"刷新"</span>
                </button>
            </div>
            <div class="log-view" node_ref=view_ref>
                {move || {
                    let logs = state.agent.get().logs;
                    if logs.is_empty() {
                        view! { <div class="log-empty">"暂无日志"</div> }.into_any()
                    } else {
                        logs
                            .into_iter()
                            .map(super::highlight::log_line)
                            .collect_view()
                            .into_any()
                    }
                }}
            </div>
        </section>
    }
}
