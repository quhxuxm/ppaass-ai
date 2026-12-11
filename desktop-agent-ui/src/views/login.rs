use leptos::prelude::*;

use crate::components::icon::icon;
use crate::state::expect_state;
use crate::{auth_actions, bridge, desktop};

const REMEMBERED_KEY: &str = "ppaass-agent-login";

fn load_remembered() -> Option<(String, String)> {
    let raw = bridge::storage_get(REMEMBERED_KEY)?;
    let value: serde_json::Value = serde_json::from_str(&raw).ok()?;
    let username = value.get("username")?.as_str()?.trim().to_string();
    let password = value.get("password")?.as_str()?.to_string();
    if username.is_empty() || password.len() < 8 {
        return None;
    }
    Some((username, password))
}

pub fn login_view() -> impl IntoView {
    let state = expect_state();
    let remembered = load_remembered();
    let (username, set_username) = signal(
        remembered
            .as_ref()
            .map(|(username, _)| username.clone())
            .unwrap_or_default(),
    );
    let (password, set_password) = signal(
        remembered
            .as_ref()
            .map(|(_, password)| password.clone())
            .unwrap_or_default(),
    );
    let show_password = RwSignal::new(false);
    let (remember, set_remember) = signal(remembered.is_some());

    let submit = move |event: leptos::ev::SubmitEvent| {
        event.prevent_default();
        let account = username.get_untracked();
        let secret = password.get_untracked();
        if account.trim().is_empty() || secret.len() < 8 || state.logging_in.get_untracked() {
            return;
        }
        let keep = remember.get_untracked();
        leptos::task::spawn_local(async move {
            let success = auth_actions::login(state, account.clone(), secret.clone()).await;
            if success {
                if keep {
                    let payload = serde_json::json!({
                        "username": account,
                        "password": secret,
                    });
                    bridge::storage_set(REMEMBERED_KEY, &payload.to_string());
                } else {
                    bridge::storage_remove(REMEMBERED_KEY);
                }
                desktop::boot(state).await;
                desktop::start_polling(state);
            }
        });
    };

    let manage = move |_| {
        leptos::task::spawn_local(auth_actions::open_account_management(state));
    };

    let can_submit = move || {
        !state.logging_in.get() && !username.get().trim().is_empty() && password.get().len() >= 8
    };

    view! {
        <main class="auth-gate">
            <div class="auth-orb auth-orb-primary" aria-hidden="true"></div>
            <div class="auth-orb auth-orb-secondary" aria-hidden="true"></div>
            <section class="auth-card" aria-labelledby="agent-login-title">
                <header class="auth-brand">
                    <span class="auth-brand-mark">
                        <img src="/app-icon.png" alt="" aria-hidden="true" />
                    </span>
                    <span>
                        <strong>"PPAASS"</strong>
                        <small>"桌面代理"</small>
                    </span>
                </header>
                <div class="auth-heading">
                    <span class="auth-eyebrow">"Agent 登录"</span>
                    <h1 id="agent-login-title">"连接你的代理账户"</h1>
                    <p>"登录后才能进入桌面 Agent，并使用为当前账户批准的代理凭据。"</p>
                </div>
                {move || {
                    let error = state.error.get();
                    (!error.is_empty())
                        .then(|| {
                            view! {
                                <div class="auth-error p-message p-message-error" role="alert">
                                    {icon("alert-circle", "")}
                                    <span>{error}</span>
                                </div>
                            }
                        })
                }}
                <form class="auth-form" on:submit=submit>
                    <label class="auth-field" for="agent-login-username">
                        <span>"用户名"</span>
                        <input
                            id="agent-login-username"
                            autofocus
                            class="p-inputtext"
                            type="text"
                            autocomplete="username"
                            autocapitalize="none"
                            spellcheck="false"
                            placeholder="输入 Proxy Registry 用户名"
                            prop:value=username
                            disabled=move || state.logging_in.get()
                            on:input=move |event| set_username.set(event_target_value(&event))
                        />
                    </label>
                    <label class="auth-field" for="agent-login-password">
                        <span>"密码"</span>
                        <span class="p-password app-password">
                        <input
                            id="agent-login-password"
                            class="p-inputtext p-password-input"
                            type=move || if show_password.get() { "text" } else { "password" }
                            autocomplete="current-password"
                            placeholder="至少 8 位"
                            minlength="8"
                            prop:value=password
                            disabled=move || state.logging_in.get()
                            on:input=move |event| set_password.set(event_target_value(&event))
                        />
                        <button
                            type="button"
                            class="app-password-toggle"
                            aria-label=move || if show_password.get() { "隐藏密码" } else { "显示密码" }
                            on:click=move |_| show_password.update(|visible| *visible = !*visible)
                        >
                            {move || icon(if show_password.get() { "eye-off" } else { "eye" }, "")}
                        </button>
                        </span>
                    </label>
                    <div class="auth-login-options">
                        <input
                            id="agent-login-remember"
                            type="checkbox"
                            prop:checked=remember
                            disabled=move || state.logging_in.get()
                            on:change=move |event| {
                                set_remember.set(event_target_checked(&event))
                            }
                        />
                        <label for="agent-login-remember">"记住用户名和密码"</label>
                    </div>
                    <button
                        class="p-button auth-submit"
                        type="submit"
                        disabled=move || !can_submit()
                    >
                        {icon("key", "p-button-icon")}
                        <span class="p-button-label">"登录并配置 Agent"</span>
                    </button>
                    <button
                        class="p-button p-button-outlined p-button-secondary auth-register"
                        type="button"
                        on:click=manage
                        disabled=move || {
                            state.logging_in.get() || state.account_management_loading.get()
                        }
                    >
                        {icon("user", "p-button-icon")}
                        <span class="p-button-label">"注册和账户管理"</span>
                    </button>
                </form>
                <aside class="auth-security-note">
                    {icon("shield-check", "")}
                    <p>
                        <strong>"凭据由本机安全处理"</strong>
                        <span>"私钥会从 Proxy Registry 自动下载并应用到 Agent，不会显示在界面中。"</span>
                    </p>
                </aside>
            </section>
        </main>
    }
}
