use leptos::prelude::*;
use serde_json::json;

use crate::bridge::invoke;
use crate::models::AdminKeyRequestInbox;
use crate::state::{AppState, ToastKind};

pub async fn refresh_inbox(state: AppState, show_loading: bool) {
    if !can_refresh_inbox(state) || state.admin_loading.get_untracked() {
        return;
    }
    if show_loading {
        state.admin_loading.set(true);
        state.admin_error.set(String::new());
    }
    let result =
        invoke::<AdminKeyRequestInbox>("refresh_agent_admin_key_requests", json!({})).await;
    if can_refresh_inbox(state) && (show_loading || !state.admin_loading.get_untracked()) {
        match result {
            Ok(inbox) => {
                set_inbox_error(state, String::new());
                apply_inbox(state, inbox);
            }
            Err(error) => {
                set_inbox_error(state, error);
                if let Ok(inbox) =
                    invoke::<AdminKeyRequestInbox>("get_agent_admin_key_request_inbox", json!({}))
                        .await
                    && can_refresh_inbox(state)
                {
                    apply_inbox(state, inbox);
                }
            }
        }
    }
    if show_loading {
        state.admin_loading.set(false);
    }
}

fn can_refresh_inbox(state: AppState) -> bool {
    state.is_admin() && state.active_account() && state.admin_busy.with_untracked(Option::is_none)
}

fn set_inbox_error(state: AppState, error: String) {
    if state
        .admin_error
        .with_untracked(|current| *current != error)
    {
        state.admin_error.set(error);
    }
}

pub async fn load_inbox(state: AppState) {
    if state.admin_loading.get_untracked() {
        return;
    }
    state.admin_loading.set(true);
    match invoke::<AdminKeyRequestInbox>("get_agent_admin_key_request_inbox", json!({})).await {
        Ok(inbox) => apply_inbox(state, inbox),
        Err(error) => state.admin_error.set(error),
    }
    state.admin_loading.set(false);
}

fn apply_inbox(state: AppState, inbox: AdminKeyRequestInbox) {
    let known = state.admin_inbox.get_untracked();
    if known == inbox {
        return;
    }
    let new_count = inbox
        .requests
        .iter()
        .filter(|request| {
            !known
                .requests
                .iter()
                .any(|item| item.request_id == request.request_id)
        })
        .count();
    state.admin_inbox.set(inbox);
    if new_count > 0 {
        state.show_toast(
            ToastKind::Info,
            format!("收到 {new_count} 个新的待审批密钥申请"),
        );
    }
}

pub async fn approve(
    state: AppState,
    request_id: String,
    expires_at: i64,
    proxy_address_ids: Vec<String>,
    reason: String,
) {
    if state.admin_busy.get().is_some() {
        return;
    }
    state.admin_busy.set(Some(request_id.clone()));
    state.admin_error.set(String::new());
    let result = invoke::<AdminKeyRequestInbox>(
        "approve_agent_admin_key_request_command",
        json!({
            "request": {
                "requestId": request_id,
                "expiresAt": expires_at,
                "proxyAddressIds": proxy_address_ids,
                "reason": reason,
            }
        }),
    )
    .await;
    state.admin_busy.set(None);
    match result {
        Ok(inbox) => {
            state.admin_inbox.set(inbox);
            state.show_toast(ToastKind::Success, "密钥申请已批准");
        }
        Err(error) => state.admin_error.set(error),
    }
}

pub async fn reject(state: AppState, request_id: String, reason: String) {
    if state.admin_busy.get().is_some() {
        return;
    }
    state.admin_busy.set(Some(request_id.clone()));
    state.admin_error.set(String::new());
    let result = invoke::<AdminKeyRequestInbox>(
        "reject_agent_admin_key_request_command",
        json!({ "request": { "requestId": request_id, "reason": reason } }),
    )
    .await;
    state.admin_busy.set(None);
    match result {
        Ok(inbox) => {
            state.admin_inbox.set(inbox);
            state.show_toast(ToastKind::Info, "密钥申请已拒绝");
        }
        Err(error) => state.admin_error.set(error),
    }
}
