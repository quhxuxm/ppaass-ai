use leptos::{html, prelude::*};

use crate::{
    admin, bridge::spawn, components::icon::icon, models::AdminKeyRequest, state::AppState,
};

use super::{Decision, kind_label};

pub(super) fn approval(
    request: AdminKeyRequest,
    decision: RwSignal<Option<Decision>>,
    state: AppState,
) -> impl IntoView {
    let enabled = Signal::derive(move || {
        state.admin_inbox.with(|inbox| {
            inbox
                .proxy_addresses
                .iter()
                .filter(|address| address.enabled)
                .cloned()
                .collect::<Vec<_>>()
        })
    });
    let selected = RwSignal::new(
        request
            .proxy_address_ids
            .iter()
            .filter(|id| {
                enabled.with_untracked(|enabled| {
                    enabled
                        .iter()
                        .any(|address| &address.proxy_address_id == *id)
                })
            })
            .cloned()
            .collect::<Vec<_>>(),
    );
    let expiry = RwSignal::new(default_expiry());
    let reason = RwSignal::new(String::new());
    let request_id = StoredValue::new(request.request_id.clone());
    let busy = move || state.admin_busy.with(Option::is_some);
    let enabled_selection = move || {
        selected.with(|ids| {
            enabled.with(|enabled| {
                ids.iter()
                    .filter(|id| {
                        enabled
                            .iter()
                            .any(|address| &address.proxy_address_id == *id)
                    })
                    .cloned()
                    .collect::<Vec<_>>()
            })
        })
    };
    let valid = move || {
        !enabled_selection().is_empty()
            && !reason.with(|value| value.trim().is_empty())
            && expiry.with(|value| expiry_timestamp(value) as f64 > js_sys::Date::now() / 1000.0)
    };
    let label = kind_label(&request);
    let name = request.display_name.unwrap_or(request.username);
    let submit = move |_| {
        if !busy() && valid() {
            spawn(admin::approve(
                state,
                request_id.get_value(),
                expiry.with_untracked(|value| expiry_timestamp(value)),
                enabled_selection(),
                reason.get_untracked().trim().to_string(),
            ));
        }
    };
    let dialog = open_dialog();
    view! {
        <dialog node_ref=dialog class="p-dialog admin-approval-dialog" aria-label="批准密钥申请"
            on:cancel=move |event: web_sys::Event| { event.prevent_default(); if !busy() { decision.set(None); } }>
            {header("批准密钥申请", decision, state)}
            <div class="p-dialog-content approval-dialog-content">
                <div class="approval-user-summary">
                    {request.avatar_url.map(|url| view! { <img class="admin-request-avatar" src=url alt="" /> })}
                    <strong>{name}</strong><span>{label}</span>
                </div>
                <fieldset class="approval-proxy-list">
                    <legend>"分配 Proxy 地址"</legend>
                    <small>"至少选择一个；更新申请已预选该用户当前可用的地址。"</small>
                    <Show when=move || enabled.with(Vec::is_empty)>
                        <div class="approval-proxy-empty">"当前没有启用的 Proxy 地址，请先在 Proxy Registry 中配置。"</div>
                    </Show>
                    {move || enabled.get().into_iter().map(|address| {
                        let id = StoredValue::new(address.proxy_address_id);
                        view! {
                            <label class="approval-proxy-row">
                                <input type="checkbox" prop:checked=move || id.with_value(|id| selected.with(|ids| ids.contains(id)))
                                    disabled=busy on:change=move |event| {
                                        let checked = event_target_checked(&event);
                                        let id = id.get_value();
                                        selected.update(|selected| {
                                            selected.retain(|candidate| candidate != &id);
                                            if checked { selected.push(id); }
                                        });
                                    } />
                                <span>
                                    <strong>{if address.label.is_empty() { "未命名 Proxy".into() } else { address.label }}</strong>
                                    <small>{address.address}</small>
                                </span>
                            </label>
                        }
                    }).collect_view()}
                </fieldset>
                <div class="approval-expiry">
                    <span>"新密钥有效期"</span>
                    {super::calendar::expiry_picker(expiry, busy)}
                </div>
                <label class="approval-expiry">
                    <span>"批准原因"</span>
                    <textarea class="p-textarea" rows="4" maxlength="500"
                        placeholder="说明批准本次密钥申请的原因" prop:value=reason disabled=busy
                        on:input=move |event| reason.set(event_target_value(&event))></textarea>
                    <small>{move || format!("{} / 500，必填，仅管理员可见", reason.with(|reason| reason.chars().count()))}</small>
                </label>
            </div>
            <footer class="p-dialog-footer">
                <button class="p-button p-button-secondary p-button-text" disabled=busy on:click=move |_| decision.set(None)>"取消"</button>
                <button class="p-button" disabled=move || busy() || !valid() on:click=submit>
                    {icon("check-circle", "p-button-icon")}<span class="p-button-label">"批准并生成密钥"</span>
                </button>
            </footer>
        </dialog>
    }
}

pub(super) fn rejection(
    request: AdminKeyRequest,
    decision: RwSignal<Option<Decision>>,
    state: AppState,
) -> impl IntoView {
    let reason = RwSignal::new(String::new());
    let busy = move || state.admin_busy.with(Option::is_some);
    let request_id = StoredValue::new(request.request_id.clone());
    let kind = kind_label(&request);
    let dialog = open_dialog();
    view! {
        <dialog node_ref=dialog class="p-dialog admin-rejection-dialog" aria-label="拒绝密钥申请"
            on:cancel=move |event: web_sys::Event| { event.prevent_default(); if !busy() { decision.set(None); } }>
            {header("拒绝密钥申请", decision, state)}
            <div class="p-dialog-content rejection-dialog-content">
                <p class="rejection-copy">"拒绝 "<strong>{request.username}</strong>{format!(" 的{kind}申请后，用户可以查看理由并重新提交。")}</p>
                <label class="rejection-reason">
                    <span>"拒绝理由（用户可见）"</span>
                    <textarea class="p-textarea" rows="5" maxlength="500" prop:value=reason disabled=busy
                        placeholder="例如：请补充业务用途和需要的有效期后重新申请。"
                        on:input=move |event| reason.set(event_target_value(&event))></textarea>
                    <small>{move || format!("{} / 500，必填", reason.with(|reason| reason.chars().count()))}</small>
                </label>
            </div>
            <footer class="p-dialog-footer">
                <button class="p-button p-button-secondary p-button-text" disabled=busy on:click=move |_| decision.set(None)>"取消"</button>
                <button class="p-button p-button-danger" disabled=move || busy() || reason.with(|reason| reason.trim().is_empty())
                    on:click=move |_| spawn(admin::reject(state, request_id.get_value(), reason.get_untracked().trim().to_string()))>
                    "确认拒绝"
                </button>
            </footer>
        </dialog>
    }
}

fn header(
    label: &'static str,
    decision: RwSignal<Option<Decision>>,
    state: AppState,
) -> impl IntoView {
    view! {
        <header class="p-dialog-header">
            <strong>{label}</strong>
            <button class="p-button p-button-text p-button-icon-only dialog-close" aria-label="关闭"
                disabled=move || state.admin_busy.with(Option::is_some) on:click=move |_| decision.set(None)>
                {icon("close", "p-button-icon")}
            </button>
        </header>
    }
}

fn open_dialog() -> NodeRef<html::Dialog> {
    let dialog = NodeRef::<html::Dialog>::new();
    Effect::new(move |_| {
        if let Some(dialog) = dialog.get() {
            let _ = dialog.show_modal();
        }
    });
    dialog
}

fn default_expiry() -> String {
    let date = js_sys::Date::new_0();
    date.set_date(date.get_date() + 30);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}",
        date.get_full_year(),
        date.get_month() + 1,
        date.get_date(),
        date.get_hours(),
        date.get_minutes()
    )
}

fn expiry_timestamp(value: &str) -> i64 {
    (js_sys::Date::parse(value) / 1000.0) as i64
}
