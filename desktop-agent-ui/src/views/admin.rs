use leptos::prelude::*;

use crate::admin;
use crate::bridge::spawn;
use crate::components::icon::icon;
use crate::models::{AdminKeyRequest, AdminProxyAddress};
use crate::state::expect_state;

fn default_expiry() -> String {
    let now = js_sys::Date::now() + 30.0 * 86_400_000.0;
    let date = js_sys::Date::new(&wasm_bindgen::JsValue::from_f64(now));
    let iso = date.to_iso_string().as_string().unwrap_or_default();
    iso.get(..10).unwrap_or_default().to_string()
}

fn parse_date_seconds(date: &str) -> i64 {
    let parsed = js_sys::Date::new(&wasm_bindgen::JsValue::from_str(date));
    let value = parsed.get_time();
    if value.is_nan() {
        0
    } else {
        (value / 1000.0) as i64
    }
}

pub fn admin_view() -> impl IntoView {
    let state = expect_state();
    let (approval, set_approval) = signal(Option::<AdminKeyRequest>::None);
    let (expiry, set_expiry) = signal(String::new());
    let (selected_ids, set_selected_ids) = signal(Vec::<String>::new());
    let (reason, set_reason) = signal(String::new());
    let (rejection, set_rejection) = signal(Option::<AdminKeyRequest>::None);
    let (reject_reason, set_reject_reason) = signal(String::new());

    let refresh = move |_| {
        spawn(admin::refresh_inbox(state));
    };

    let open_approval = move |request: AdminKeyRequest| {
        let enabled: Vec<String> = state
            .admin_inbox
            .get_untracked()
            .proxy_addresses
            .iter()
            .filter(|address| address.enabled)
            .map(|address| address.proxy_address_id.clone())
            .collect();
        let ids = request
            .proxy_address_ids
            .iter()
            .filter(|id| enabled.contains(id))
            .cloned()
            .collect();
        set_selected_ids.set(ids);
        set_expiry.set(default_expiry());
        set_reason.set(String::new());
        set_approval.set(Some(request));
    };

    let submit_approval = move |_| {
        let Some(request) = approval.get_untracked() else {
            return;
        };
        let expires_at = parse_date_seconds(&expiry.get_untracked());
        let ids = selected_ids.get_untracked();
        let note = reason.get_untracked();
        if expires_at <= 0 || ids.is_empty() || note.trim().is_empty() {
            return;
        }
        set_approval.set(None);
        spawn(admin::approve(
            state,
            request.request_id,
            expires_at,
            ids,
            note.trim().to_string(),
        ));
    };

    let submit_rejection = move |_| {
        let Some(request) = rejection.get_untracked() else {
            return;
        };
        let note = reject_reason.get_untracked();
        if note.trim().is_empty() {
            return;
        }
        set_rejection.set(None);
        set_reject_reason.set(String::new());
        spawn(admin::reject(
            state,
            request.request_id,
            note.trim().to_string(),
        ));
    };

    let toggle_id = move |id: String| {
        set_selected_ids.update(|ids| {
            if let Some(index) = ids.iter().position(|item| item == &id) {
                ids.remove(index);
            } else {
                ids.push(id);
            }
        });
    };

    view! {
        <section class="admin-request-page">
            <header class="admin-request-heading">
                <div>
                    <span class="eyebrow">"管理员待办"</span>
                    <h2>"密钥申请"</h2>
                    <p>"直接审批用户的首次生成和过期更新申请。"</p>
                </div>
                <button
                    class="p-button p-button-secondary p-button-outlined"
                    disabled=move || state.admin_loading.get()
                    on:click=refresh
                >
                    {icon("refresh", "")}
                    <span>"刷新"</span>
                </button>
            </header>

            {move || {
                let error = state.admin_error.get();
                (!error.is_empty())
                    .then(|| {
                        view! {
                            <div class="admin-request-error" role="alert">
                                {icon("triangle-alert", "")}
                                <span>{error}</span>
                            </div>
                        }
                    })
            }}
            {move || {
                let notice = state.admin_notice.get();
                (!notice.is_empty())
                    .then(|| view! { <div class="admin-request-notice">{notice}</div> })
            }}

            <div class="admin-request-list">
                <Show
                    when=move || !(state.admin_loading.get() && state.admin_inbox.get().requests.is_empty())
                    fallback=move || {
                        view! {
                            <div class="admin-request-loading">
                                {icon("loader", "app-icon-spin")}
                                <span>"正在读取待审批申请"</span>
                            </div>
                        }
                    }
                >
                    {move || {
                        let requests = state.admin_inbox.get().requests;
                        if requests.is_empty() {
                            return view! { <div class="empty-state">"暂无待审批的密钥申请"</div> }
                                .into_any();
                        }
                        requests
                            .into_iter()
                            .map(|request| {
                                let request_for_approve = request.clone();
                                let request_for_reject = request.clone();
                                let busy = state
                                    .admin_busy
                                    .get()
                                    .map(|id| id == request.request_id)
                                    .unwrap_or(false);
                                view! {
                                    <article class="admin-request-card">
                                        <div class="admin-request-identity">
                                            {request
                                                .avatar_url
                                                .clone()
                                                .map(|url| {
                                                    view! { <img class="admin-request-avatar" src=url alt="" /> }
                                                        .into_any()
                                                })
                                                .unwrap_or_else(|| {
                                                    view! {
                                                        <span class="admin-request-avatar" aria-hidden="true">
                                                            {request.username.chars().next().unwrap_or('?').to_uppercase().to_string()}
                                                        </span>
                                                    }
                                                        .into_any()
                                                })}
                                            <div>
                                                <strong>{request.display_name.clone().unwrap_or_else(|| request.username.clone())}</strong>
                                                <span>{request.username.clone()}</span>
                                                {request.email.clone().map(|email| view! { <small>{email}</small> })}
                                            </div>
                                            <span class=format!(
                                                "admin-request-kind {}",
                                                if request.kind == "rotate" { "rotate" } else { "initial" },
                                            )>
                                                {if request.kind == "rotate" { "更新密钥" } else { "首次生成" }}
                                            </span>
                                        </div>
                                        {request.request_message.clone().map(|message| view! { <p class="admin-request-message">{message}</p> })}
                                        <div class="admin-request-meta">
                                            <span>{format!("申请 ID：{}", request.request_id)}</span>
                                            {(!request.proxy_address_ids.is_empty())
                                                .then(|| view! { <span>{format!("申请 {} 个入口", request.proxy_address_ids.len())}</span> })}
                                        </div>
                                        <div class="admin-request-actions">
                                            <button
                                                class="p-button p-button-success"
                                                disabled=move || busy
                                                on:click=move |_| open_approval(request_for_approve.clone())
                                            >
                                                {icon("check-circle", "")}
                                                <span>"批准"</span>
                                            </button>
                                            <button
                                                class="p-button p-button-danger p-button-outlined"
                                                disabled=move || busy
                                                on:click=move |_| {
                                                    set_reject_reason.set(String::new());
                                                    set_rejection.set(Some(request_for_reject.clone()));
                                                }
                                            >
                                                {icon("close", "")}
                                                <span>"拒绝"</span>
                                            </button>
                                        </div>
                                    </article>
                                }
                            })
                            .collect_view()
                            .into_any()
                    }}
                </Show>
            </div>

            {move || {
                approval
                    .get()
                    .map(|request| {
                        view! {
                            <div class="app-dialog-backdrop">
                                <div class="app-dialog p-dialog">
                                    <div class="app-dialog-header">
                                        <h3>{format!("批准 {}", request.username)}</h3>
                                        <button class="p-button p-button-text" on:click=move |_| set_approval.set(None)>
                                            {icon("close", "")}
                                        </button>
                                    </div>
                                    <div class="app-dialog-body">
                                        <label class="field">
                                            <span>"到期时间"</span>
                                            <input
                                                class="p-inputtext"
                                                type="date"
                                                prop:value=expiry
                                                on:input=move |event| set_expiry.set(event_target_value(&event))
                                            />
                                        </label>
                                        <div class="field">
                                            <span>"授权 Proxy Entry"</span>
                                            <div class="admin-proxy-address-list">
                                                {move || {
                                                    state
                                                        .admin_inbox
                                                        .get()
                                                        .proxy_addresses
                                                        .into_iter()
                                                        .filter(|address| address.enabled)
                                                        .map(|address| address_row(address, selected_ids.get(), toggle_id))
                                                        .collect_view()
                                                }}
                                            </div>
                                        </div>
                                        <label class="field">
                                            <span>"批准理由"</span>
                                            <textarea
                                                class="p-textarea"
                                                prop:value=reason
                                                on:input=move |event| set_reason.set(event_target_value(&event))
                                            ></textarea>
                                        </label>
                                    </div>
                                    <div class="app-dialog-footer">
                                        <button class="p-button p-button-text" on:click=move |_| set_approval.set(None)>
                                            "取消"
                                        </button>
                                        <button
                                            class="p-button"
                                            disabled=move || {
                                                selected_ids.get().is_empty()
                                                    || reason.get().trim().is_empty()
                                                    || expiry.get().is_empty()
                                            }
                                            on:click=submit_approval
                                        >
                                            "确认批准"
                                        </button>
                                    </div>
                                </div>
                            </div>
                        }
                    })
            }}

            {move || {
                rejection
                    .get()
                    .map(|request| {
                        view! {
                            <div class="app-dialog-backdrop">
                                <div class="app-dialog p-dialog">
                                    <div class="app-dialog-header">
                                        <h3>{format!("拒绝 {}", request.username)}</h3>
                                    </div>
                                    <div class="app-dialog-body">
                                        <label class="field">
                                            <span>"拒绝理由"</span>
                                            <textarea
                                                class="p-textarea"
                                                prop:value=reject_reason
                                                on:input=move |event| set_reject_reason.set(event_target_value(&event))
                                            ></textarea>
                                        </label>
                                    </div>
                                    <div class="app-dialog-footer">
                                        <button class="p-button p-button-text" on:click=move |_| set_rejection.set(None)>
                                            "取消"
                                        </button>
                                        <button
                                            class="p-button p-button-danger"
                                            disabled=move || reject_reason.get().trim().is_empty()
                                            on:click=submit_rejection
                                        >
                                            "确认拒绝"
                                        </button>
                                    </div>
                                </div>
                            </div>
                        }
                    })
            }}
        </section>
    }
}

fn address_row(
    address: AdminProxyAddress,
    selected: Vec<String>,
    toggle: impl Fn(String) + Copy + 'static,
) -> impl IntoView {
    let id = address.proxy_address_id.clone();
    let checked = selected.contains(&id);
    let id_for_click = id.clone();
    let label = address.label;
    let value = address.address;
    view! {
        <label class="admin-proxy-address">
            <input
                type="checkbox"
                prop:checked=checked
                on:change=move |_| toggle(id_for_click.clone())
            />
            <span>{label}</span>
            <small>{value}</small>
        </label>
    }
}
