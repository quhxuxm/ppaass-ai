use serde_json::json;

use crate::bridge::invoke;
use crate::models::{AgentAuthState, AuthPhase, LoadedAgentConfig};
use crate::state::{AppState, ToastKind};

const EXPIRED_MESSAGE: &str = "当前账户已过期，请在账户管理中提交密钥申请并等待管理员批准";
const DISABLED_MESSAGE: &str = "当前账户已被禁用，请联系管理员";

pub async fn refresh_auth(state: AppState) {
    let phase = state.phase.get_untracked();
    let result = invoke::<AgentAuthState>("get_agent_auth_state", json!({})).await;
    if state.phase.get_untracked() != phase {
        return;
    }
    match result {
        Ok(next) => {
            apply_auth(state, next);
        }
        Err(error) => {
            if phase == AuthPhase::Checking {
                set_phase(state, AuthPhase::Anonymous);
            }
            state.error.set(error);
        }
    }
}

pub fn apply_auth(state: AppState, next: AgentAuthState) {
    let authenticated = next.authenticated;
    let status = next.account_status;
    let sync_error = next.permission_sync_error.clone();
    state.apply_auth_state(next);
    set_phase(
        state,
        if authenticated {
            AuthPhase::Authenticated
        } else {
            AuthPhase::Anonymous
        },
    );
    if let Some(error) = sync_error {
        state.error.set(error);
    } else if status == Some(crate::models::AccountStatus::Expired) {
        state.error.set(EXPIRED_MESSAGE.to_string());
    } else if status == Some(crate::models::AccountStatus::Disabled) {
        state.error.set(DISABLED_MESSAGE.to_string());
    } else {
        state.error.set(String::new());
    }
}

pub async fn login(
    state: AppState,
    username: String,
    password: String,
    registry_url: String,
) -> bool {
    if state.logging_in.get() || state.logging_out.get() || state.account_management_loading.get() {
        return false;
    }
    state.logging_in.set(true);
    state.error.set(String::new());
    let result = invoke::<AgentAuthState>(
        "login_and_provision_agent",
        json!({
            "request": { "username": username.trim(), "password": password },
            "proxyRegistryUrl": registry_url,
        }),
    )
    .await;
    state.logging_in.set(false);
    match result {
        Ok(next) if next.authenticated => {
            apply_auth(state, next);
            true
        }
        Ok(_) => {
            reset_session(state);
            set_phase(state, AuthPhase::Anonymous);
            state
                .error
                .set("Proxy Registry 未建立有效的 Agent 登录会话".to_string());
            false
        }
        Err(error) => {
            reset_session(state);
            set_phase(state, AuthPhase::Anonymous);
            state.error.set(error);
            false
        }
    }
}

pub async fn open_account_management(state: AppState, registry_url: Option<String>) {
    if state.account_management_loading.get() || state.logging_in.get() || state.logging_out.get() {
        return;
    }
    state.account_management_loading.set(true);
    state.error.set(String::new());
    if let Err(error) = invoke::<serde_json::Value>(
        "open_user_account_management",
        json!({ "proxyRegistryUrl": registry_url }),
    )
    .await
    {
        state.error.set(error);
    }
    state.account_management_loading.set(false);
}

pub async fn rotate_key(state: AppState, password: String, reason: Option<String>) -> bool {
    if state.key_rotation_loading.get() || state.logging_in.get() || state.logging_out.get() {
        return false;
    }
    state.key_rotation_loading.set(true);
    state.error.set(String::new());
    let result = invoke::<AgentAuthState>(
        "rotate_agent_key",
        json!({ "request": { "password": password, "reason": reason } }),
    )
    .await;
    state.key_rotation_loading.set(false);
    match result {
        Ok(next) => {
            apply_auth(state, next);
            true
        }
        Err(error) => {
            state.error.set(error);
            false
        }
    }
}

pub async fn logout(state: AppState) {
    if !state.auth.get().authenticated || state.logging_out.get() {
        return;
    }
    state.phase.set(AuthPhase::LoggingOut);
    state.logging_out.set(true);
    state.error.set(String::new());
    match invoke::<AgentAuthState>("logout_agent", json!({})).await {
        Ok(next) => {
            apply_auth(state, next);
            if !state.auth.get().authenticated {
                state.config.set(None);
                state.agent.set(Default::default());
            }
        }
        Err(error) => {
            state.phase.set(AuthPhase::Authenticated);
            state.error.set(error);
        }
    }
    state.logging_out.set(false);
}

pub async fn load_config(state: AppState) -> Option<LoadedAgentConfig> {
    if !crate::bridge::has_tauri() {
        let raw = crate::config::fallback_raw_config();
        return Some(LoadedAgentConfig {
            path: "agent.toml".to_string(),
            summary: crate::config::summarize_raw(&raw),
            raw,
        });
    }
    match invoke::<LoadedAgentConfig>("load_agent_config", json!({})).await {
        Ok(config) => Some(config),
        Err(error) => {
            state.show_toast(ToastKind::Error, error);
            None
        }
    }
}

fn set_phase(state: AppState, phase: AuthPhase) {
    if state.phase.get_untracked() != phase {
        state.phase.set(phase);
    }
}

fn reset_session(state: AppState) {
    state.auth.set(AgentAuthState::default());
    state.admin_inbox.set(Default::default());
}
