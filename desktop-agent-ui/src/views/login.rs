use crate::reactive::prelude::*;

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

pub fn login_view() -> Element {
    rsx! {
        LoginView {}
    }
}

#[component]
fn LoginView() -> Element {
    let state = expect_state();
    let remembered = load_remembered();
    let username = UiSignal::use_value(|| {
        remembered
            .as_ref()
            .map(|(username, _)| username.clone())
            .unwrap_or_default()
    });
    let password = UiSignal::use_value(|| {
        remembered
            .as_ref()
            .map(|(_, password)| password.clone())
            .unwrap_or_default()
    });
    let show_password = UiSignal::use_value(|| false);
    let remember = UiSignal::use_value(|| remembered.is_some());

    let submit = move |event: web_sys::Event| {
        event.prevent_default();
        let account = username.get_untracked();
        let secret = password.get_untracked();
        if account.trim().is_empty() || secret.len() < 8 || state.logging_in.get_untracked() {
            return;
        }
        let keep = remember.get_untracked();
        crate::bridge::spawn(async move {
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
        crate::bridge::spawn(auth_actions::open_account_management(state));
    };

    let can_submit = move || {
        !state.logging_in.get() && !username.get().trim().is_empty() && password.get().len() >= 8
    };

    rsx! {
        main { class: "auth-gate",
            section { "aria-labelledby": "agent-login-title", class: "auth-card",
                header { class: "auth-brand",
                    span { class: "auth-brand-mark",
                        img {
                            src: "/app-icon.png",
                            alt: "",
                            "aria-hidden": "true",

                        }
                    }
                    span {

                        strong { "PPAASS" }
                        small { "桌面代理" }
                    }
                }
                div { class: "auth-heading",
                    span { class: "auth-eyebrow", "Agent 登录" }
                    h1 { id: "agent-login-title", "连接你的代理账户" }
                    p {

                        "登录后才能进入桌面 Agent，并使用为当前账户批准的代理凭据。"
                    }
                }
                {
                    {
                        let error = state.error.get();
                        (!error.is_empty())
                            .then(|| {
                                rsx! {
                                    div { role: "alert", class: "auth-error p-message p-message-error",
                                        {icon("alert-circle", "")}
                                        span { {error} }
                                    }
                                }
                            })
                    }
                }
                form {
                    onsubmit: move |event: FormEvent| (submit)(event.data().as_web_event()),
                    class: "auth-form",
                    label { r#for: "agent-login-username", class: "auth-field",
                        span { "用户名" }
                        input {
                            id: "agent-login-username",
                            autofocus: true,
                            r#type: "text",
                            autocomplete: "username",
                            autocapitalize: "none",
                            spellcheck: "false",
                            placeholder: "输入 Proxy Registry 用户名",
                            value: username.get(),
                            disabled: state.logging_in.get(),
                            oninput: move |event: FormEvent| {
                                let event = event.data().as_web_event();
                                username.set(event_target_value(&event))
                            },
                            class: "p-inputtext",

                        }
                    }
                    label { r#for: "agent-login-password", class: "auth-field",
                        span { "密码" }
                        span { class: "p-password app-password",
                            input {
                                id: "agent-login-password",
                                r#type: if show_password.get() { "text" } else { "password" },
                                autocomplete: "current-password",
                                placeholder: "至少 8 位",
                                minlength: "8",
                                value: password.get(),
                                disabled: state.logging_in.get(),
                                oninput: move |event: FormEvent| {
                                    let event = event.data().as_web_event();
                                    password.set(event_target_value(&event))
                                },
                                class: "p-inputtext p-password-input",

                            }
                            button {
                                r#type: "button",
                                "aria-label": if show_password.get() { "隐藏密码" } else { "显示密码" },
                                onclick: move |_| { show_password.update(|visible| *visible = !*visible) },
                                class: "app-password-toggle",
                                {icon(if show_password.get() { "eye-off" } else { "eye" }, "")}
                            }
                        }
                    }
                    div { class: "auth-login-options",
                        input {
                            id: "agent-login-remember",
                            r#type: "checkbox",
                            checked: remember.get(),
                            disabled: state.logging_in.get(),
                            onchange: move |event: FormEvent| {
                                let event = event.data().as_web_event();
                                remember.set(event_target_checked(&event))
                            },

                        }
                        label { r#for: "agent-login-remember", "记住用户名和密码" }
                    }
                    button {
                        r#type: "submit",
                        disabled: !can_submit(),
                        class: "p-button auth-submit",
                        {icon("key", "p-button-icon")}
                        span { class: "p-button-label", "登录并配置 Agent" }
                    }
                    button {
                        r#type: "button",
                        onclick: move |event: MouseEvent| (manage)(event.data().as_web_event()),
                        disabled: {state.logging_in.get() || state.account_management_loading.get()},
                        class: "p-button p-button-outlined p-button-secondary auth-register",
                        {icon("user", "p-button-icon")}
                        span { class: "p-button-label", "注册和账户管理" }
                    }
                }
                aside { class: "auth-security-note",
                    {icon("shield-check", "")}
                    p {

                        strong { "凭据由本机安全处理" }
                        span {

                            "私钥会从 Proxy Registry 自动下载并应用到 Agent，不会显示在界面中。"
                        }
                    }
                }
            }
        }
    }
}
