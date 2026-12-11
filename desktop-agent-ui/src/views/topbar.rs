use leptos::prelude::*;

use crate::components::icon::icon;
use crate::formatters::short_path;
use crate::state::expect_state;
use crate::{desktop, i18n, theme};

pub fn topbar() -> impl IntoView {
    let state = expect_state();

    let save = move |_| {
        leptos::task::spawn_local(async move {
            desktop::save_config(state).await;
        });
    };
    let reload = move |_| {
        leptos::task::spawn_local(desktop::reload_all(state));
    };
    let restore = move |_| {
        leptos::task::spawn_local(desktop::restore_default_config(state));
    };
    let start = move |_| {
        leptos::task::spawn_local(desktop::start_agent(state));
    };
    let stop = move |_| {
        leptos::task::spawn_local(desktop::stop_agent(state));
    };

    let subtitle = move || {
        let key = state.active_tab.get();
        super::sidebar::TABS
            .iter()
            .find(|(tab, _, _)| *tab == key)
            .map(|(_, label, _)| *label)
            .unwrap_or("总览")
            .to_string()
    };

    view! {
        <header class="topbar">
            <div class="topbar-identity">
                <h1>"桌面代理"</h1>
                <p>{subtitle}</p>
            </div>
            <div class="toolbar topbar-primary-actions">
                <div class="topbar-runtime-control">
                    <div class="topbar-runtime-copy">
                        <span>"代理服务"</span>
                        <strong class:running=move || state.agent.get().running>
                            <i aria-hidden="true"></i>
                            {move || if state.agent.get().running { "运行中" } else { "已停止" }}
                        </strong>
                    </div>
                    {move || {
                        if state.agent.get().running {
                            view! {
                                <button
                                    class="topbar-power p-button p-button-rounded p-button-danger"
                                    aria-label="停止代理"
                                    title="停止代理"
                                    disabled=move || state.busy.get()
                                    on:click=stop
                                >
                                    {icon("stop", "")}
                                </button>
                            }
                                .into_any()
                        } else {
                            view! {
                                <button
                                    class="topbar-power p-button p-button-rounded"
                                    aria-label="启动代理"
                                    title="启动代理"
                                    disabled=move || state.busy.get()
                                    on:click=start
                                >
                                    {icon("play", "")}
                                </button>
                            }
                                .into_any()
                        }
                    }}
                </div>
                <details class="topbar-more">
                    <summary title="更多" aria-label="更多">
                        {icon("ellipsis", "")}
                        {move || state.dirty.get().then(|| view! { <i class="topbar-more-alert"></i> })}
                    </summary>
                    <div class="topbar-more-panel">
                        <section class="topbar-more-section topbar-runtime-info">
                            <div class="topbar-more-heading">
                                <div>
                                    <strong>"运行信息"</strong>
                                    <span>"当前代理进程与配置"</span>
                                </div>
                                <i class:running=move || state.agent.get().running></i>
                            </div>
                            <dl class="topbar-runtime-facts">
                                <div>
                                    <dt>"服务状态"</dt>
                                    <dd class:running=move || state.agent.get().running>
                                        {move || if state.agent.get().running { "运行中" } else { "已停止" }}
                                    </dd>
                                </div>
                                <div>
                                    <dt>"进程 ID"</dt>
                                    <dd>{move || {
                                        let agent = state.agent.get();
                                        if agent.running {
                                            agent.pid.map(|pid| pid.to_string()).unwrap_or_else(|| "—".to_string())
                                        } else {
                                            "—".to_string()
                                        }
                                    }}</dd>
                                </div>
                                <div>
                                    <dt>"配置文件"</dt>
                                    <dd>{move || {
                                        let path = state.config.get().map(|config| config.path);
                                        short_path(path.as_deref())
                                    }}</dd>
                                </div>
                            </dl>
                        </section>
                        <section class="topbar-more-section">
                            <div class="topbar-more-heading">
                                <div>
                                    <strong>"配置管理"</strong>
                                    <span>{move || if state.dirty.get() { "有未保存的更改" } else { "配置已同步" }}</span>
                                </div>
                                <i class:dirty=move || state.dirty.get()></i>
                            </div>
                            <div class="topbar-config-primary">
                                <button
                                    class="p-button"
                                    class:p-button-outlined=move || !state.dirty.get()
                                    disabled=move || {
                                        state.config_locked() || !state.dirty.get() || state.busy.get()
                                    }
                                    on:click=save
                                >
                                    {icon("save", "")}
                                    <span>"保存更改"</span>
                                </button>
                            </div>
                            <div class="topbar-config-secondary">
                                <button
                                    class="p-button p-button-text p-button-secondary"
                                    disabled=move || state.busy.get()
                                    on:click=reload
                                >
                                    {icon("refresh", "")}
                                    <span>"重新载入"</span>
                                </button>
                                <button
                                    class="p-button p-button-text p-button-secondary"
                                    title="恢复默认"
                                    disabled=move || {
                                        !state.can_view_raw_config() || state.config_locked() || state.busy.get()
                                    }
                                    on:click=restore
                                >
                                    {icon("restore", "")}
                                    <span>"恢复默认"</span>
                                </button>
                            </div>
                        </section>
                        <section class="topbar-more-section">
                            <div class="topbar-more-heading">
                                <div>
                                    <strong>"界面设置"</strong>
                                    <span>"语言与外观"</span>
                                </div>
                            </div>
                            <div class="topbar-settings-fields">
                                <label class="theme-picker" title="选择界面配色">
                                    <span class="theme-picker-dot" aria-hidden="true"></span>
                                    <span class="theme-picker-label">"配色"</span>
                                    <select
                                        class="app-select-native"
                                        aria-label="配色风格"
                                        prop:value=move || state.theme.get()
                                        on:change=move |event| {
                                            let value = event_target_value(&event);
                                            theme::apply_theme(&value);
                                            state.theme.set(value);
                                        }
                                    >
                                        {theme::THEMES
                                            .iter()
                                            .map(|item| {
                                                view! { <option value=item.value>{item.label}</option> }
                                            })
                                            .collect_view()}
                                    </select>
                                </label>
                                <label class="theme-picker" title="选择界面语言">
                                    {icon("languages", "")}
                                    <span class="theme-picker-label">"语言"</span>
                                    <select
                                        class="app-select-native"
                                        aria-label="选择界面语言"
                                        prop:value=move || state.locale.get()
                                        on:change=move |event| {
                                            let value = event_target_value(&event);
                                            i18n::set_locale(&value);
                                            state.locale.set(value);
                                        }
                                    >
                                        <option value="zh-CN">"简体中文"</option>
                                        <option value="en">"English"</option>
                                    </select>
                                </label>
                            </div>
                        </section>
                    </div>
                </details>
            </div>
        </header>
    }
}
