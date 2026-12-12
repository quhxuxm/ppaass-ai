use crate::reactive::prelude::*;

use crate::components::icon::icon;
use crate::state::expect_state;
use crate::{auth_actions, bridge, desktop};

const REMEMBERED_KEY: &str = "ppaass-agent-login";
const DEFAULT_REGISTRY_URL: &str = "https://140.82.30.214:443";

fn load_remembered(registry: &str) -> Option<(String, String)> {
    let raw = bridge::storage_get(REMEMBERED_KEY)?;
    let value: serde_json::Value = serde_json::from_str(&raw).ok()?;
    if value
        .get("registryUrl")
        .and_then(|value| value.as_str())
        .is_some_and(|saved| saved != registry)
    {
        return None;
    }
    let username = value.get("username")?.as_str()?.trim().to_string();
    let password = value.get("password")?.as_str()?.to_string();
    if username.is_empty() || password.len() < 8 {
        return None;
    }
    Some((username, password))
}

fn focus_login_input(input: &web_sys::HtmlInputElement) {
    if let Some(document) = web_sys::window().and_then(|window| window.document())
        && document.active_element().is_none_or(|element| {
            matches!(element.tag_name().as_str(), "BODY" | "HTML")
                || element.id() == "agent-login-submit"
        })
    {
        let _ = input.focus();
    }
}

pub fn login_view() -> Element {
    rsx! {
        LoginView {}
    }
}

#[component]
fn LoginView() -> Element {
    let state = expect_state();
    let registry = UiSignal::use_value(|| DEFAULT_REGISTRY_URL.to_string());
    let registry_override = UiSignal::use_value(|| None::<String>);
    let loading_registry = UiSignal::use_value(|| true);
    let username = UiSignal::use_value(String::new);
    let password = UiSignal::use_value(String::new);
    let prefilled_password = UiSignal::use_value(|| None::<String>);
    let show_password = UiSignal::use_value(|| false);
    let remember = UiSignal::use_value(|| false);
    let username_input = DomRef::<web_sys::HtmlInputElement>::use_ref();
    let password_input = DomRef::<web_sys::HtmlInputElement>::use_ref();
    let remember_input = DomRef::<web_sys::HtmlInputElement>::use_ref();
    use_hook(|| {
        bridge::spawn(async move {
            let configured =
                bridge::invoke::<String>("get_login_registry_url", serde_json::json!({}))
                    .await
                    .unwrap_or_else(|_| DEFAULT_REGISTRY_URL.to_string());
            if let Some((account, secret)) = load_remembered(configured.as_str()) {
                username.set(account);
                prefilled_password.set(Some(secret.clone()));
                password.set(secret);
                remember.set(true);
            }
            registry.set(configured);
            loading_registry.set(false);
        });
    });

    use_effect(move || {
        if !loading_registry.get()
            && let Some(input) = username_input.get()
        {
            focus_login_input(&input);
        }
    });

    let fields_locked = move || loading_registry.get() || state.logging_in.get();
    let busy = move || fields_locked() || state.account_management_loading.get();
    let selected_registry = move || registry_override.get().unwrap_or_else(|| registry.get());

    let submit = move |event: web_sys::Event| {
        event.prevent_default();
        let account = username.get_untracked();
        let secret = password.get_untracked();
        let address = selected_registry().trim().to_string();
        if address.is_empty() || account.trim().is_empty() || secret.len() < 8 || busy() {
            return;
        }
        let keep = remember.get_untracked();
        crate::bridge::spawn(async move {
            let success =
                auth_actions::login(state, account.clone(), secret.clone(), address.clone()).await;
            if success {
                if keep {
                    let payload = serde_json::json!({
                        "username": account,
                        "password": secret,
                        "registryUrl": address.trim_end_matches('/'),
                    });
                    bridge::storage_set(REMEMBERED_KEY, &payload.to_string());
                } else {
                    bridge::storage_remove(REMEMBERED_KEY);
                }
                desktop::boot(state).await;
                desktop::start_polling(state);
            } else if let Some(input) = password_input.get_untracked() {
                focus_login_input(&input);
            }
        });
    };

    let manage = move |_| {
        crate::bridge::spawn(auth_actions::open_account_management(
            state,
            Some(selected_registry()),
        ));
    };

    let can_submit = move || {
        !busy()
            && !selected_registry().trim().is_empty()
            && !username.get().trim().is_empty()
            && password.get().len() >= 8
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
                            onmounted: move |event: MountedEvent| username_input.mount(event.data().as_web_event()),
                            r#type: "text",
                            autocomplete: "username",
                            autocapitalize: "none",
                            spellcheck: "false",
                            placeholder: "输入 Proxy Registry 用户名",
                            value: username.get(),
                            readonly: fields_locked(),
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
                                onmounted: move |event: MountedEvent| password_input.mount(event.data().as_web_event()),
                                r#type: if show_password.get() { "text" } else { "password" },
                                autocomplete: "current-password",
                                placeholder: "至少 8 位",
                                minlength: "8",
                                value: password.get(),
                                readonly: fields_locked(),
                                oninput: move |event: FormEvent| {
                                    let event = event.data().as_web_event();
                                    password.set(event_target_value(&event))
                                },
                                class: "p-inputtext p-password-input",

                            }
                            button {
                                r#type: "button",
                                "aria-label": if show_password.get() { "隐藏密码" } else { "显示密码" },
                                onmousedown: move |event: MouseEvent| event.prevent_default(),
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
                            disabled: loading_registry.get(),
                            "aria-disabled": state.logging_in.get(),
                            onmounted: move |event: MountedEvent| remember_input.mount(event.data().as_web_event()),
                            onclick: move |event: MouseEvent| {
                                if state.logging_in.get_untracked() {
                                    event.prevent_default();
                                } else if let Some(input) = remember_input.get_untracked() {
                                    let _ = input.focus();
                                }
                            },
                            onchange: move |event: FormEvent| {
                                let event = event.data().as_web_event();
                                remember.set(event_target_checked(&event))
                            },

                        }
                        label { r#for: "agent-login-remember", "记住用户名和密码" }
                        button {
                            r#type: "button",
                            class: "p-button p-button-text auth-registry-toggle",
                            "aria-expanded": registry_override.get().is_some(),
                            disabled: busy(),
                            onclick: move |_| {
                                let editing = registry_override.get_untracked().is_some();
                                registry_override.set((!editing).then(String::new));
                                state.error.set(String::new());
                            },
                            if registry_override.get().is_some() { "取消" } else { "更改 Registry 地址" }
                        }
                    }
                    if let Some(value) = registry_override.get() {
                        label { r#for: "agent-login-registry", class: "auth-field",
                            span { "Proxy Registry 地址" }
                            input {
                                id: "agent-login-registry",
                                r#type: "url",
                                autocomplete: "off",
                                autocapitalize: "none",
                                spellcheck: "false",
                                value: value,
                                readonly: busy(),
                                onmounted: move |event: MountedEvent| async move {
                                    let _ = event.data().set_focus(true).await;
                                },
                                oninput: move |event: FormEvent| {
                                    let value = event_target_value(&event.data().as_web_event());
                                    if value != registry.get_untracked()
                                        && prefilled_password.take().flatten().is_some_and(|saved| password.get_untracked() == saved)
                                    {
                                        username.set(String::new());
                                        password.set(String::new());
                                        remember.set(false);
                                    }
                                    registry_override.set(Some(value));
                                },
                                class: "p-inputtext",
                            }
                        }
                    }
                    button {
                        id: "agent-login-submit",
                        r#type: "submit",
                        disabled: !can_submit(),
                        class: "p-button auth-submit",
                        {icon("key", "p-button-icon")}
                        span { class: "p-button-label", "登录并配置 Agent" }
                    }
                    button {
                        r#type: "button",
                        onclick: move |event: MouseEvent| (manage)(event.data().as_web_event()),
                        disabled: busy() || selected_registry().trim().is_empty(),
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
