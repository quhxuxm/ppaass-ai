use leptos::prelude::*;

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

pub fn admin_view() -> impl IntoView {
    let state = expect_state();
    let decision = RwSignal::<Option<Decision>>::new(None);
    let requests = Signal::derive(move || state.admin_inbox.get().requests);
    Effect::new(move |_| {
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

    view! {
        <section class="admin-request-page">
            <header class="admin-request-heading">
                <div>
                    <span class="eyebrow">"管理员待办"</span>
                    <h2>"密钥申请"</h2>
                    <p>"直接审批用户的首次生成和过期更新申请。"</p>
                </div>
                <button class="p-button p-button-secondary p-button-outlined"
                    disabled=move || state.admin_busy.with(Option::is_some) || state.admin_loading.get()
                    on:click=move |_| spawn(admin::refresh_inbox(state, true))>
                    {move || if state.admin_loading.get() { Some(icon("loader", "p-button-icon app-icon-spin")) } else { None }}
                    <span class="p-button-label">"刷新"</span>
                </button>
            </header>
            {move || {
                let error = state.admin_error.get();
                (!error.is_empty()).then(|| view! {
                    <div class="admin-request-error" role="alert">{icon("triangle-alert", "")}<span>{error}</span></div>
                })
            }}
            <Show when=empty fallback=move || view! {
                <div class="admin-request-list">
                    <For each=move || requests.get() key=|request| format!("{request:?}")
                        children=move |request| request_card(request, decision, state) />
                </div>
            }>
                <Show when=move || state.admin_loading.get() fallback=|| view! {
                    <div class="admin-request-empty">
                        {icon("check-circle", "")}
                        <strong>"没有待审批的密钥申请"</strong>
                        <span>"收到新申请后，这里会自动更新并显示通知。"</span>
                    </div>
                }>
                    <div class="admin-request-loading">
                        {icon("loader", "app-icon-spin")}
                        <span>"正在读取待审批申请"</span>
                    </div>
                </Show>
            </Show>
            {move || decision.get().map(|active| match active {
                Decision::Approval(request) => dialogs::approval(request, decision, state).into_any(),
                Decision::Rejection(request) => dialogs::rejection(request, decision, state).into_any(),
            })}
        </section>
    }
}

fn request_card(
    request: AdminKeyRequest,
    decision: RwSignal<Option<Decision>>,
    state: AppState,
) -> impl IntoView {
    let kind = kind_label(&request);
    let avatar = request
        .avatar_url
        .clone()
        .map(|url| {
            view! {
                <img class="admin-request-avatar" src=url alt="" />
            }
            .into_any()
        })
        .unwrap_or_else(|| {
            view! {
                <span class="admin-request-avatar" aria-hidden="true">
                    {request.username.chars().next().unwrap_or('?').to_uppercase().to_string()}
                </span>
            }
            .into_any()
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
    let request = StoredValue::new(request);
    let busy = move || {
        state
            .admin_busy
            .with(|busy| request.with_value(|request| busy.as_ref() == Some(&request.request_id)))
    };
    view! {
        <article class="admin-request-card">
            <div class="admin-request-identity">
                {avatar}
                <div>
                    <strong>{visible_name}</strong>
                    <span>{request.with_value(|request| request.username.clone())}</span>
                    {request.with_value(|request| request.email.clone()).map(|email| view! { <small>{email}</small> })}
                </div>
                <span class="admin-request-kind" class:rotate=rotating class:initial=!rotating>{kind}</span>
            </div>
            <div class="admin-request-meta">{icon("clock", "")}<span>{time}</span></div>
            <div class="admin-request-message">
                <small>"申请留言"</small>
                <p class:muted=no_message>{message.unwrap_or_else(|| "用户没有填写留言。".into())}</p>
            </div>
            <div class="admin-request-actions">
                <button class="p-button p-button-danger p-button-text" disabled=move || state.admin_busy.with(Option::is_some)
                    on:click=move |_| decision.set(Some(Decision::Rejection(request.get_value())))>
                    <span class="p-button-label">"拒绝"</span>
                </button>
                <button class="p-button" disabled=move || state.admin_busy.with(Option::is_some)
                    on:click=move |_| decision.set(Some(Decision::Approval(request.get_value())))>
                    {move || if busy() { icon("loader", "p-button-icon app-icon-spin") } else { icon("check-circle", "p-button-icon") }}
                    <span class="p-button-label">"批准"</span>
                </button>
            </div>
        </article>
    }
}

fn kind_label(request: &AdminKeyRequest) -> &'static str {
    if request.kind == "rotate" {
        "更新密钥"
    } else {
        "首次生成"
    }
}
