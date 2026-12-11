use crate::reactive::prelude::*;

use crate::admin;
use crate::bridge::spawn;
use crate::components::icon::icon;
use crate::models::AdminKeyRequest;
use crate::state::{AppState, expect_state};

mod calendar;
mod dialogs;

#[derive(Clone)]
enum Decision {
    Approval(AdminKeyRequest),
    Rejection(AdminKeyRequest),
}

impl Decision {
    fn request(&self) -> &AdminKeyRequest {
        match self {
            Self::Approval(request) | Self::Rejection(request) => request,
        }
    }
}

pub fn admin_view() -> Element {
    rsx! {
        AdminView {}
    }
}

#[component]
fn AdminView() -> Element {
    let state = expect_state();
    let decision = UiSignal::<Option<Decision>>::use_value(|| None);
    let requests = use_memo(move || state.admin_inbox.get().requests);
    use_effect(move || {
        if let Some(active) = decision.get_untracked()
            && !requests.with(|requests| {
                requests
                    .iter()
                    .any(|request| request.request_id == active.request().request_id)
            })
        {
            decision.set(None);
        }
    });
    let empty = move || requests.with(Vec::is_empty);

    rsx! {
        section { class: "admin-request-page",
            header { class: "admin-request-heading",
                div {

                    span { class: "eyebrow", "管理员待办" }
                    h2 { "密钥申请" }
                    p { "直接审批用户的首次生成和过期更新申请。" }
                }
                button {
                    disabled: state.admin_busy.with(Option::is_some) || state.admin_loading.get(),
                    onclick: move |_| { spawn(admin::refresh_inbox(state, true)) },
                    class: "p-button p-button-secondary p-button-outlined",
                    {
                        if state.admin_loading.get() {
                            Some(icon("loader", "p-button-icon app-icon-spin"))
                        } else {
                            None
                        }
                    }
                    span { class: "p-button-label", "刷新" }
                }
            }
            {
                {
                    let error = state.admin_error.get();
                    (!error.is_empty()).then(|| rsx! {
                        div { role: "alert", class: "admin-request-error",
                            {icon("triangle-alert", "")}
                            span { {error} }
                        }
                    })
                }
            }
            if (empty)() {
                if state.admin_loading.get() {
                    div { class: "admin-request-loading",
                        {icon("loader", "app-icon-spin")}
                        span { "正在读取待审批申请" }
                    }
                } else {
                    {
                        rsx! {
                            div { class: "admin-request-empty",
                                {icon("check-circle", "")}
                                strong { "没有待审批的密钥申请" }
                                span { "收到新申请后，这里会自动更新并显示通知。" }
                            }
                        }
                    }
                }
            } else {
                {
                    rsx! {
                        div { class: "admin-request-list",
                            for request in requests() {
                                Fragment { key: "{request.request_id}", {request_card(request, decision, state)} }
                            }
                        }
                    }
                }
            }
            {
                decision
                    .get()
                    .map(|active| match active {
                        Decision::Approval(request) => {
                            dialogs::approval(request, decision, state)
                        }
                        Decision::Rejection(request) => {
                            dialogs::rejection(request, decision, state)
                        }
                    })
            }
        }
    }
}

fn request_card(
    request: AdminKeyRequest,
    decision: UiSignal<Option<Decision>>,
    state: AppState,
) -> Element {
    let kind = kind_label(&request);
    let avatar = request
        .avatar_url
        .clone()
        .map(|url| {
            rsx! {
                img { src: url, alt: "", class: "admin-request-avatar" }
            }
        })
        .unwrap_or_else(|| {
            rsx! {
                span { "aria-hidden": "true", class: "admin-request-avatar",
                    {request.username.chars().next().unwrap_or('?').to_uppercase().to_string()}
                }
            }
        });
    let requested = js_sys::Date::new(&wasm_bindgen::JsValue::from_f64(
        request.requested_at as f64 * 1000.0,
    ));
    let time = format!(
        "{}/{}/{} {:02}:{:02}:{:02}",
        requested.get_full_year(),
        requested.get_month() + 1,
        requested.get_date(),
        requested.get_hours(),
        requested.get_minutes(),
        requested.get_seconds()
    );
    let message = request
        .request_message
        .clone()
        .filter(|message| !message.is_empty());
    let no_message = message.is_none();
    let visible_name = request
        .display_name
        .clone()
        .unwrap_or_else(|| request.username.clone());
    let rotating = request.kind == "rotate";
    let rejection = request.clone();
    let busy = state
        .admin_busy
        .with(|busy| busy.as_ref() == Some(&request.request_id));
    let username = request.username.clone();
    let email = request.email.clone();
    rsx! {
        article { class: "admin-request-card",
            div { class: "admin-request-identity",
                {avatar}
                div {

                    strong { {visible_name} }
                    span { {username} }
                    {email.map(|email| rsx! {
                        small { {email} }
                    })
                    }
                }
                span { class: classes("admin-request-kind", &[("rotate", rotating), ("initial", !rotating)]),
                    {kind}
                }
            }
            div { class: "admin-request-meta",
                {icon("clock", "")}
                span { {time} }
            }
            div { class: "admin-request-message",
                small { "申请留言" }
                p { class: classes("", &[("muted", no_message)]),
                    {message.unwrap_or_else(|| "用户没有填写留言。".into())}
                }
            }
            div { class: "admin-request-actions",
                button {
                    disabled: state.admin_busy.with(Option::is_some),
                    onclick: move |_| { decision.set(Some(Decision::Rejection(rejection.clone()))) },
                    class: "p-button p-button-danger p-button-text",
                    span { class: "p-button-label", "拒绝" }
                }
                button {
                    disabled: state.admin_busy.with(Option::is_some),
                    onclick: move |_| { decision.set(Some(Decision::Approval(request.clone()))) },
                    class: "p-button",
                    {
                        if busy {
                            icon("loader", "p-button-icon app-icon-spin")
                        } else {
                            icon("check-circle", "p-button-icon")
                        }
                    }
                    span { class: "p-button-label", "批准" }
                }
            }
        }
    }
}

fn kind_label(request: &AdminKeyRequest) -> &'static str {
    if request.kind == "rotate" {
        "更新密钥"
    } else {
        "首次生成"
    }
}
