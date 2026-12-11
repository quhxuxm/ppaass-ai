use leptos::prelude::*;
use serde_json::json;

use crate::bridge::invoke;
use crate::models::AdminKeyRequestInbox;
use crate::state::AppState;

pub async fn refresh_inbox(state: AppState) {
    if !state.is_admin() || state.admin_loading.get() {
        return;
    }
    state.admin_loading.set(true);
    state.admin_error.set(String::new());
    match invoke::<AdminKeyRequestInbox>("refresh_agent_admin_key_requests", json!({})).await {
        Ok(inbox) => {
            apply_inbox(state, inbox);
        }
        Err(error) => {
            state.admin_error.set(error);
            if let Ok(inbox) =
                invoke::<AdminKeyRequestInbox>("get_agent_admin_key_request_inbox", json!({})).await
            {
                apply_inbox(state, inbox);
            }
        }
    }
    state.admin_loading.set(false);
}

fn apply_inbox(state: AppState, inbox: AdminKeyRequestInbox) {
    let known = state.admin_inbox.get_untracked();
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
        state
            .admin_notice
            .set(format!("收到 {new_count} 个新的待审批密钥申请"));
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
            state.admin_notice.set("密钥申请已批准".to_string());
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
            state.admin_notice.set("密钥申请已拒绝".to_string());
        }
        Err(error) => state.admin_error.set(error),
    }
}
