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
        <section class="panel full-height">
            <div class="panel-heading inline">
                <h2>"日志"</h2>
                <button
                    class="p-button p-button-secondary p-button-outlined p-button-small"
                    on:click=move |_| {
                        leptos::task::spawn_local(desktop::refresh_agent(state));
                    }
                >
                    {icon("refresh", "")}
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
                            .map(|line| {
                                let level = log_level(&line);
                                let raw = line.clone();
                                view! {
                                    <div class=format!("log-line log-line-{level}") title=raw>
                                        {line}
                                    </div>
                                }
                            })
                            .collect_view()
                            .into_any()
                    }
                }}
            </div>
        </section>
    }
}

fn log_level(line: &str) -> &'static str {
    let lower = line.to_lowercase();
    if lower.contains(" error ") || lower.contains("] error") {
        "error"
    } else if lower.contains(" warn ") || lower.contains("] warn") {
        "warn"
    } else if lower.contains(" debug ") || lower.contains("] debug") {
        "debug"
    } else if lower.contains(" trace ") || lower.contains("] trace") {
        "trace"
    } else {
        "info"
    }
}
