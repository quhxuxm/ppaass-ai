use crate::reactive::prelude::*;
use wasm_bindgen::JsCast;

use crate::components::icon::icon;
use crate::formatters::short_path;
use crate::state::expect_state;
use crate::{desktop, i18n, theme};

use super::update::update_section;

pub fn topbar() -> Element {
    rsx! {
        Topbar {}
    }
}

#[component]
fn Topbar() -> Element {
    let state = expect_state();
    let more = DomRef::<web_sys::HtmlDetailsElement>::use_ref();
    let outside = use_hook(|| {
        std::rc::Rc::new(web_sys::window().map(|window| {
            gloo_events::EventListener::new(&window, "pointerdown", move |event| {
                if let Some(details) = more.get_untracked()
                    && details.open()
                    && let Some(target) = event
                        .target()
                        .and_then(|target| target.dyn_into::<web_sys::Element>().ok())
                    && !details.contains(Some(&target))
                    && target
                        .closest(".desktop-select-overlay")
                        .ok()
                        .flatten()
                        .is_none()
                {
                    details.set_open(false);
                }
            })
        }))
    });
    let escape = use_hook(|| {
        std::rc::Rc::new(web_sys::window().map(|window| {
            gloo_events::EventListener::new(&window, "keydown", move |event| {
                let event = event.unchecked_ref::<web_sys::KeyboardEvent>();
                if event.key() == "Escape"
                    && let Some(details) = more.get_untracked()
                    && web_sys::window()
                        .and_then(|window| window.document())
                        .is_none_or(|document| {
                            document
                                .query_selector(".desktop-select-overlay")
                                .ok()
                                .flatten()
                                .is_none()
                        })
                {
                    details.set_open(false);
                }
            })
        }))
    });
    let _listeners = (outside, escape);

    let save = move |_| {
        crate::bridge::spawn(async move {
            desktop::save_config(state).await;
        });
    };
    let reload = move |_| {
        crate::bridge::spawn(desktop::reload_all(state));
    };
    let restore = move |_| {
        crate::bridge::spawn(desktop::restore_default_config(state));
    };
    let start = move |_| {
        crate::bridge::spawn(desktop::start_agent(state));
    };
    let stop = move |_| {
        crate::bridge::spawn(desktop::stop_agent(state));
    };

    rsx! {
        header { class: "topbar",
            div { class: "topbar-identity",
                h1 { "桌面代理" }
                p {

                    {
                        {
                            let listen = state.summary().listen_addr;
                            if listen.is_empty() { state.status_text.get() } else { listen }
                        }
                    }
                }
            }
            div { class: "toolbar topbar-primary-actions",
                if state.can_select_proxy_entry() && state.active_account() {
                    {crate::components::proxy_entry::proxy_entry_selector()}
                }
                div { class: "topbar-runtime-control",
                    div { class: "topbar-runtime-copy",
                        span { "代理服务" }
                        strong { class: classes("", &[("running", state.agent.get().running)]),
                            i { "aria-hidden": "true" }
                            {if state.agent.get().running { "运行中" } else { "已停止" }}
                        }
                    }
                    {
                        {
                            if state.agent.get().running {
                                rsx! {
                                    button {
                                        "aria-label": "停止代理",
                                        title: "停止代理",
                                        disabled: state.busy.get(),
                                        onclick: move |event: MouseEvent| (stop)(event.data().as_web_event()),
                                        class: "topbar-power p-button p-button-icon-only p-button-rounded p-button-danger",
                                        {icon("stop", "p-button-icon")}
                                    }
                                }
                            } else {
                                rsx! {
                                    button {
                                        "aria-label": "启动代理",
                                        title: "启动代理",
                                        disabled: state.busy.get(),
                                        onclick: move |event: MouseEvent| (start)(event.data().as_web_event()),
                                        class: "topbar-power p-button p-button-icon-only p-button-rounded p-button-primary",
                                        {icon("play", "p-button-icon")}
                                    }
                                }
                            }
                        }
                    }
                }
                details {
                    onmounted: move |event: MountedEvent| (more).mount(event.data().as_web_event()),
                    class: "topbar-more",
                    summary { title: "更多", "aria-label": "更多",
                        {icon("ellipsis", "")}
                        {state.dirty.get().then(|| rsx! {
                            i { class: "topbar-more-alert" }
                        })}
                    }
                    div { class: "topbar-more-panel",
                        div { class: "topbar-menu-col",
                            section { class: "topbar-more-section topbar-runtime-info",
                                div { class: "topbar-more-heading",
                                    div {

                                        strong { "运行信息" }
                                        span { "当前代理进程与配置" }
                                    }
                                    i { class: classes("", &[("running", state.agent.get().running)]) }
                                }
                                dl { class: "topbar-runtime-facts",
                                    div {
                                        dt { "服务状态" }
                                        dd { class: classes("", &[("running", state.agent.get().running)]),
                                            {if state.agent.get().running { "运行中" } else { "已停止" }}
                                        }
                                    }
                                    div {
                                        dt { "进程 ID" }
                                        dd {

                                            {
                                                {
                                                    let agent = state.agent.get();
                                                    if agent.running {
                                                        agent.pid.map(|pid| pid.to_string()).unwrap_or_else(|| "—".to_string())
                                                    } else {
                                                        "—".to_string()
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    div { class: "wide",
                                        dt { "配置文件" }
                                        dd {

                                            {
                                                {
                                                    let path = state.config.get().map(|config| config.path);
                                                    short_path(path.as_deref())
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            section { class: "topbar-more-section",
                                div { class: "topbar-more-heading",
                                    div {

                                        strong { "配置管理" }
                                        span {

                                            {if state.dirty.get() { "有未保存的更改" } else { "配置已同步" }}
                                        }
                                    }
                                    i { class: classes("", &[("dirty", state.dirty.get())]) }
                                }
                                div { class: "topbar-config-actions",
                                    div { class: "topbar-config-primary",
                                        button {
                                            disabled: {state.config_locked() || !state.dirty.get() || state.busy.get()},
                                            onclick: move |event: MouseEvent| (save)(event.data().as_web_event()),
                                            class: classes("p-button", &[("p-button-outlined", !state.dirty.get())]),
                                            {icon("save", "")}
                                            span { "保存更改" }
                                        }
                                    }
                                    div { class: "topbar-config-secondary",
                                        button {
                                            disabled: state.busy.get(),
                                            onclick: move |event: MouseEvent| (reload)(event.data().as_web_event()),
                                            class: "p-button p-button-text p-button-secondary",
                                            {icon("refresh", "")}
                                            span { "重新载入" }
                                        }
                                        button {
                                            title: "恢复默认",
                                            disabled: {
                                                !state.can_view_raw_config() || state.config.with(Option::is_none)
                                                    || state.config_locked() || state.busy.get()
                                            },
                                            onclick: move |event: MouseEvent| (restore)(event.data().as_web_event()),
                                            class: "p-button p-button-text p-button-secondary",
                                            {icon("restore", "")}
                                            span { "恢复默认" }
                                        }
                                    }
                                }
                            }
                        }
                        div { class: "topbar-menu-col",
                            {update_section()}
                            section { class: "topbar-more-section",
                                div { class: "topbar-more-heading",
                                    div {

                                        strong { "界面设置" }
                                        span { "语言与外观" }
                                    }
                                }
                                div { class: "topbar-settings-fields",
                                    label {
                                        title: "选择界面配色",
                                        class: "theme-picker",
                                        span {
                                            "aria-hidden": "true",
                                            class: "theme-picker-dot",

                                        }
                                        {
                                            crate::components::ui::select_input(
                                                "配色风格",
                                                move || state.theme.get(),
                                                theme::THEMES
                                                    .iter()
                                                    .map(|theme| (theme.value.into(), theme.label.into()))
                                                    .collect(),
                                                Callback::new(move |value: String| {
                                                    theme::apply_theme(&value);
                                                    state.theme.set(value);
                                                }),
                                                || false,
                                            )
                                        }
                                    }
                                    label {
                                        title: "选择界面语言",
                                        class: "theme-picker",
                                        {icon("languages", "")}
                                        {
                                            crate::components::ui::select_input(
                                                "选择界面语言",
                                                move || state.locale.get(),
                                                vec![("zh-CN".into(), "中文".into()), ("en".into(), "English".into())],
                                                Callback::new(move |value: String| {
                                                    i18n::set_locale(&value);
                                                    state.locale.set(value);
                                                }),
                                                || false,
                                            )
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
