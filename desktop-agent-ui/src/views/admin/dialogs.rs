use crate::reactive::prelude::*;

use crate::{
    admin, bridge::spawn, components::icon::icon, models::AdminKeyRequest, state::AppState,
};

use super::{Decision, kind_label};

pub(super) fn approval(
    request: AdminKeyRequest,
    decision: UiSignal<Option<Decision>>,
    state: AppState,
) -> Element {
    rsx! {
        ApprovalDialog { request, decision, state }
    }
}

#[component]
fn ApprovalDialog(
    request: AdminKeyRequest,
    decision: UiSignal<Option<Decision>>,
    state: AppState,
) -> Element {
    let enabled = use_memo(move || {
        state.admin_inbox.with(|inbox| {
            inbox
                .proxy_addresses
                .iter()
                .filter(|address| address.enabled)
                .cloned()
                .collect::<Vec<_>>()
        })
    });
    let selected = UiSignal::use_value(|| {
        request
            .proxy_address_ids
            .iter()
            .filter(|id| {
                enabled.with_peek(|enabled| {
                    enabled
                        .iter()
                        .any(|address| &address.proxy_address_id == *id)
                })
            })
            .cloned()
            .collect::<Vec<_>>()
    });
    let expiry = UiSignal::use_value(|| default_expiry());
    let reason = UiSignal::use_value(|| String::new());
    let request_id = request.request_id.clone();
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
                request_id.clone(),
                expiry.with_untracked(|value| expiry_timestamp(value)),
                enabled_selection(),
                reason.get_untracked().trim().to_string(),
            ));
        }
    };
    let dialog = crate::components::ui::use_modal_dialog();
    rsx! {
        dialog {
            onmounted: move |event: MountedEvent| (dialog).mount(event.data().as_web_event()),
            "aria-label": "批准密钥申请",
            oncancel: move |event: CancelEvent| {
                let event: web_sys::Event = event.data().as_web_event();
                {
                    event.prevent_default();
                    if !busy() {
                        decision.set(None);
                    }
                }
            },
            class: "p-dialog admin-approval-dialog",
            {header("批准密钥申请", decision, state)}
            div { class: "p-dialog-content approval-dialog-content",
                div { class: "approval-user-summary",
                    {request.avatar_url.map(|url| rsx! {
                        img { src: url, alt: "", class: "admin-request-avatar" }
                    })}
                    strong { {name} }
                    span { {label} }
                }
                fieldset { class: "approval-proxy-list",
                    legend { "分配 Proxy 地址" }
                    small { "至少选择一个；更新申请已预选该用户当前可用的地址。" }
                    if enabled.with(Vec::is_empty) {
                        div { class: "approval-proxy-empty",
                            "当前没有启用的 Proxy 地址，请先在 Proxy Registry 中配置。"
                        }
                    }
                    {
                        enabled()
                            .into_iter()
                            .map(|address| {
                                let id = address.proxy_address_id;
                                let checked = selected.with(|ids| ids.contains(&id));
                                rsx! {
                                    label { class: "approval-proxy-row",
                                        input {
                                            r#type: "checkbox",
                                            checked,
                                            disabled: busy(),
                                            onchange: move |event: FormEvent| {
                                                let event = event.data().as_web_event();
                                                {
                                                    let checked = event_target_checked(&event);
                                                    let id = id.clone();
                                                    selected
                                                        .update(|selected| {
                                                            selected.retain(|candidate| candidate != &id);
                                                            if checked {
                                                                selected.push(id);
                                                            }
                                                        });
                                                }
                                            },
                                        }
                                        span {
                                            strong { {if address.label.is_empty() { "未命名 Proxy".into() } else { address.label }} }
                                            small { {address.address} }
                                        }
                                    }
                                }
                            })
                            .into_iter()
                    }
                }
                div { class: "approval-expiry",
                    span { "新密钥有效期" }
                    {super::calendar::expiry_picker(expiry, busy())}
                }
                label { class: "approval-expiry",
                    span { "批准原因" }
                    textarea {
                        rows: "4",
                        maxlength: "500",
                        placeholder: "说明批准本次密钥申请的原因",
                        value: reason.get(),
                        disabled: busy(),
                        oninput: move |event: FormEvent| {
                            let event = event.data().as_web_event();
                            reason.set(event_target_value(&event))
                        },
                        class: "p-textarea",

                    }
                    small {

                        {
                            format!(
                                "{} / 500，必填，仅管理员可见",
                                reason.with(|reason| reason.chars().count()),
                            )
                        }
                    }
                }
            }
            footer { class: "p-dialog-footer",
                button {
                    disabled: busy(),
                    onclick: move |_| { decision.set(None) },
                    class: "p-button p-button-secondary p-button-text",
                    "取消"
                }
                button {
                    disabled: busy() || !valid(),
                    onclick: move |event: MouseEvent| (submit)(event.data().as_web_event()),
                    class: "p-button",
                    {icon("check-circle", "p-button-icon")}
                    span { class: "p-button-label", "批准并生成密钥" }
                }
            }
        }
    }
}

pub(super) fn rejection(
    request: AdminKeyRequest,
    decision: UiSignal<Option<Decision>>,
    state: AppState,
) -> Element {
    rsx! {
        RejectionDialog { request, decision, state }
    }
}

#[component]
fn RejectionDialog(
    request: AdminKeyRequest,
    decision: UiSignal<Option<Decision>>,
    state: AppState,
) -> Element {
    let reason = UiSignal::use_value(|| String::new());
    let busy = move || state.admin_busy.with(Option::is_some);
    let request_id = request.request_id.clone();
    let kind = kind_label(&request);
    let dialog = crate::components::ui::use_modal_dialog();
    rsx! {
        dialog {
            onmounted: move |event: MountedEvent| (dialog).mount(event.data().as_web_event()),
            "aria-label": "拒绝密钥申请",
            oncancel: move |event: CancelEvent| {
                let event: web_sys::Event = event.data().as_web_event();
                {
                    event.prevent_default();
                    if !busy() {
                        decision.set(None);
                    }
                }
            },
            class: "p-dialog admin-rejection-dialog",
            {header("拒绝密钥申请", decision, state)}
            div { class: "p-dialog-content rejection-dialog-content",
                p { class: "rejection-copy",
                    "拒绝 "
                    strong { {request.username} }
                    {format!(" 的{kind}申请后，用户可以查看理由并重新提交。")}
                }
                label { class: "rejection-reason",
                    span { "拒绝理由（用户可见）" }
                    textarea {
                        rows: "5",
                        maxlength: "500",
                        value: reason.get(),
                        disabled: busy(),
                        placeholder: "例如：请补充业务用途和需要的有效期后重新申请。",
                        oninput: move |event: FormEvent| {
                            let event = event.data().as_web_event();
                            reason.set(event_target_value(&event))
                        },
                        class: "p-textarea",

                    }
                    small { {format!("{} / 500，必填", reason.with(|reason| reason.chars().count()))} }
                }
            }
            footer { class: "p-dialog-footer",
                button {
                    disabled: busy() || reason.with(|reason| reason.trim().is_empty()),
                    onclick: move |_| { decision.set(None) },
                    class: "p-button p-button-secondary p-button-text",
                    "取消"
                }
                button {
                    disabled: busy(),
                    onclick: move |_| {
                        let reason = reason.get_untracked();
                        let reason = reason.trim();
                        if !reason.is_empty() {
                            spawn(admin::reject(state, request_id.clone(), reason.to_string()));
                        }
                    },
                    class: "p-button p-button-danger",
                    "确认拒绝"
                }
            }
        }
    }
}

fn header(label: &'static str, decision: UiSignal<Option<Decision>>, state: AppState) -> Element {
    rsx! {
        header { class: "p-dialog-header",
            strong { {label} }
            button {
                "aria-label": "关闭",
                disabled: state.admin_busy.with(Option::is_some),
                onclick: move |_| { decision.set(None) },
                class: "p-button p-button-text p-button-icon-only dialog-close",
                {icon("close", "p-button-icon")}
            }
        }
    }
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
