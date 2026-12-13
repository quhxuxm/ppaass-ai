use crate::reactive::prelude::*;

use crate::components::icon::icon;
use crate::desktop;
use crate::state::expect_state;

pub fn logs_view() -> Element {
    rsx! {
        LogsView {}
    }
}

#[component]
fn LogsView() -> Element {
    let state = expect_state();
    let logs = use_memo(move || state.agent.with(|agent| agent.logs.clone()));
    let view_ref = DomRef::<web_sys::HtmlDivElement>::use_ref();

    use_effect(move || {
        logs.with(|_| ());
        if let Some(element) = view_ref.get() {
            element.set_scroll_top(element.scroll_height());
        }
    });

    rsx! {
        section { class: "panel p-card full-height",
            div { class: "panel-heading inline",
                h2 { "日志" }
                button {
                    onclick: move |_| {
                        {
                            crate::bridge::spawn(desktop::refresh_agent(state));
                        }
                    },
                    class: "p-button p-button-secondary p-button-outlined p-button-small",
                    {icon("refresh", "p-button-icon")}
                    span { "刷新" }
                }
            }
            div {
                onmounted: move |event: MountedEvent| (view_ref).mount(event.data().as_web_event()),
                class: "log-view",
                if logs.with(Vec::is_empty) {
                    div { class: "log-empty", "暂无日志" }
                } else {
                    {logs().into_iter().map(super::highlight::log_line)}
                }
            }
        }
    }
}
