use crate::reactive::prelude::*;

use crate::components::{icon::icon, ui::use_modal_dialog};
use crate::state::expect_state;
use crate::{auth_actions, desktop};

pub fn rotate_dialog() -> Element {
    rsx! {
        RotateDialog {}
    }
}

#[component]
fn RotateDialog() -> Element {
    let state = expect_state();
    let password = UiSignal::use_value(|| String::new());
    let reason = UiSignal::use_value(|| String::new());
    let admin = state.is_admin();
    let show_password = UiSignal::use_value(|| false);
    let dialog = use_modal_dialog();

    let close = move |_| {
        if !state.key_rotation_loading.get() {
            state.rotate_dialog.set(false);
        }
    };

    let confirm = move |()| {
        let secret = password.get_untracked();
        let note = reason.get_untracked();
        if state.key_rotation_loading.get_untracked()
            || secret.len() < 8
            || (admin && note.trim().is_empty())
        {
            return;
        }
        crate::bridge::spawn(async move {
            let reason = if admin {
                Some(note.trim().to_string())
            } else {
                None
            };
            if auth_actions::rotate_key(state, secret, reason).await {
                state.rotate_dialog.set(false);
                state.show_toast(crate::state::ToastKind::Success, "新密钥已生成并应用");
                desktop::refresh_agent(state).await;
            }
        });
    };

    rsx! {
        dialog {
            class: "p-dialog rotate-key-dialog",
            "aria-label": "生成新密钥",
            onmounted: move |event: MountedEvent| dialog.mount(event.data().as_web_event()),
            oncancel: move |event: CancelEvent| {
                event.prevent_default();
                state.rotate_dialog.set(state.key_rotation_loading.get_untracked());
            },
            header { class: "p-dialog-header",
                strong { "生成新密钥" }
                if !state.key_rotation_loading.get() {
                    button {
                        "aria-label": "关闭",
                        onclick: move |event: MouseEvent| close(event.data().as_web_event()),
                        class: "p-button p-button-text p-button-icon-only dialog-close",
                        {icon("close", "p-button-icon")}
                    }
                }
            }
            div { class: "p-dialog-content",
                form {
                    id: "rotate-key-form",
                    onsubmit: move |event: FormEvent| {
                        let event = event.data().as_web_event();
                        {
                            event.prevent_default();
                            confirm(());
                        }
                    },
                    class: "rotate-key-form",
                    p {

                        "新密钥会直接下载并应用到 Agent，私钥不会显示。若 Agent 正在运行，应用后会自动重启。"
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
                    label { r#for: "rotate-key-password", "当前密码" }
                    span { class: "p-password app-password",
                        input {
                            id: "rotate-key-password",
                            r#type: if show_password.get() { "text" } else { "password" },
                            autocomplete: "current-password",
                            placeholder: "输入当前密码",
                            value: password.get(),
                            disabled: state.key_rotation_loading.get(),
                            oninput: move |event: FormEvent| {
                                password.set(event_target_value(&event.data().as_web_event()))
                            },
                            class: "p-inputtext p-password-input",
                        }
                        button {
                            r#type: "button",
                            "aria-label": if show_password.get() { "隐藏密码" } else { "显示密码" },
                            disabled: state.key_rotation_loading.get(),
                                onclick: move |_| show_password.update(|visible| *visible = !*visible),
                            class: "app-password-toggle",
                            {icon(if show_password.get() { "eye-off" } else { "eye" }, "")}
                        }
                    }
                    if admin {
                        label { r#for: "rotate-key-reason", "操作原因" }
                        textarea {
                            id: "rotate-key-reason",
                            rows: "4",
                            maxlength: "500",
                            placeholder: "说明为什么需要重新生成密钥",
                            value: reason.get(),
                            disabled: state.key_rotation_loading.get(),
                            oninput: move |event: FormEvent| {
                                let event = event.data().as_web_event();
                                reason.set(event_target_value(&event))
                            },
                            class: "p-textarea",

                        }
                        small {

                            {
                                format!(
                                    "{} / 500，管理员操作必填。",
                                    reason.with(|text| text.chars().count()),
                                )
                            }
                        }
                    }
                }
            }
            footer { class: "p-dialog-footer",
                button {
                    disabled: state.key_rotation_loading.get(),
                    onclick: move |event: MouseEvent| (close)(event.data().as_web_event()),
                    class: "p-button p-button-text p-button-secondary",
                    "取消"
                }
                button {
                    r#type: "submit",
                    form: "rotate-key-form",
                    disabled: {
                        state.key_rotation_loading.get() || password.get().len() < 8
                            || (admin && reason.get().trim().is_empty())
                    },
                    class: "p-button",
                    "确认生成并应用"
                }
            }
        }
    }
}
