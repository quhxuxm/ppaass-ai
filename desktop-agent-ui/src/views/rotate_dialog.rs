use leptos::prelude::*;

use crate::components::icon::icon;
use crate::state::expect_state;
use crate::{auth_actions, desktop};

pub fn rotate_dialog() -> impl IntoView {
    let state = expect_state();
    let (password, set_password) = signal(String::new());
    let (reason, set_reason) = signal(String::new());
    let admin = state.is_admin();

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
        leptos::task::spawn_local(async move {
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

    view! {
        <div class="app-dialog-backdrop">
            <div class="app-dialog p-dialog rotate-key-dialog">
                <div class="app-dialog-header">
                    <h3>"生成新密钥"</h3>
                    <button
                        class="p-button p-button-text"
                        disabled=move || state.key_rotation_loading.get()
                        on:click=close
                    >
                        {icon("close", "")}
                    </button>
                </div>
                <form class="app-dialog-body rotate-key-form" id="rotate-key-form" on:submit=move |event| { event.prevent_default(); confirm(()); }>
                    <p>"新密钥会直接下载并应用到 Agent，私钥不会显示。若 Agent 正在运行，应用后会自动重启。"</p>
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
                    <label for="rotate-key-password">"当前密码"</label>
                        <input
                            id="rotate-key-password"
                            class="p-inputtext"
                            type="password"
                            autocomplete="current-password"
                            placeholder="输入当前密码"
                            prop:value=password
                            disabled=move || state.key_rotation_loading.get()
                            on:input=move |event| set_password.set(event_target_value(&event))
                        />
                    <Show when=move || admin>
                        <label for="rotate-key-reason">"操作原因"</label>
                            <textarea
                                id="rotate-key-reason"
                                class="p-textarea"
                                rows="4"
                                maxlength="500"
                                placeholder="说明为什么需要重新生成密钥"
                                prop:value=reason
                                disabled=move || state.key_rotation_loading.get()
                                on:input=move |event| set_reason.set(event_target_value(&event))
                            ></textarea>
                        <small>{move || format!("{} / 500，管理员操作必填。", reason.with(|text| text.chars().count()))}</small>
                    </Show>
                </form>
                <div class="app-dialog-footer">
                    <button
                        class="p-button p-button-text p-button-secondary"
                        disabled=move || state.key_rotation_loading.get()
                        on:click=close
                    >
                        "取消"
                    </button>
                    <button
                        class="p-button"
                        type="submit"
                        form="rotate-key-form"
                        disabled=move || {
                            state.key_rotation_loading.get()
                                || password.get().len() < 8
                                || (admin && reason.get().trim().is_empty())
                        }
                    >
                        "确认生成并应用"
                    </button>
                </div>
            </div>
        </div>
    }
}
