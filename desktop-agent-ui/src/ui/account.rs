use crate::models::{AgentAuthAccount, AgentAuthAccountStatus};
use crate::models::{
    AGENT_EGRESS_EDIT_PERMISSION, AGENT_PACKET_CAPTURE_PERMISSION,
    AGENT_PROXY_ENTRY_SELECT_PERMISSION, AGENT_RUNTIME_THREADS_EDIT_PERMISSION,
};

pub const EXPIRED_ACCOUNT_MESSAGE: &str =
    "Proxy 已确认账号已过期；登录状态和本机凭据已保留，Agent 将自动重试";
pub const DISABLED_ACCOUNT_MESSAGE: &str =
    "Proxy 已确认账号已停用；登录状态和本机凭据已保留，Agent 将自动重试";

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Capabilities {
    pub can_capture_packets: bool,
    pub can_view_raw_config: bool,
    pub can_edit_egress: bool,
    pub can_edit_runtime_threads: bool,
    pub can_select_proxy_entry: bool,
    pub can_rotate_key: bool,
}

pub fn has_permission(account: &AgentAuthAccount, permission: &str) -> bool {
    account.role == "admin" || account.permissions.iter().any(|item| item == permission)
}

pub fn capabilities_for(account: &AgentAuthAccount) -> Capabilities {
    Capabilities {
        can_capture_packets: has_permission(account, AGENT_PACKET_CAPTURE_PERMISSION),
        can_view_raw_config: account.role == "admin",
        can_edit_egress: has_permission(account, AGENT_EGRESS_EDIT_PERMISSION),
        can_edit_runtime_threads: has_permission(account, AGENT_RUNTIME_THREADS_EDIT_PERMISSION),
        can_select_proxy_entry: has_permission(account, AGENT_PROXY_ENTRY_SELECT_PERMISSION),
        can_rotate_key: has_permission(account, "key.rotate"),
    }
}

pub fn account_status_label(status: Option<AgentAuthAccountStatus>) -> &'static str {
    match status {
        Some(AgentAuthAccountStatus::Active) => "在线",
        Some(AgentAuthAccountStatus::Expired) => "账号已过期",
        Some(AgentAuthAccountStatus::Disabled) => "账号已停用",
        None => "未登录",
    }
}

pub fn status_message(
    status: Option<AgentAuthAccountStatus>,
    permission_sync_error: Option<&str>,
) -> Option<String> {
    if let Some(error) = permission_sync_error.filter(|value| !value.trim().is_empty()) {
        return Some(error.to_string());
    }
    match status {
        Some(AgentAuthAccountStatus::Expired) => Some(EXPIRED_ACCOUNT_MESSAGE.to_string()),
        Some(AgentAuthAccountStatus::Disabled) => Some(DISABLED_ACCOUNT_MESSAGE.to_string()),
        _ => None,
    }
}

pub fn account_display_name(account: &AgentAuthAccount) -> String {
    account
        .display_name
        .as_deref()
        .filter(|value| !value.trim().is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| account.username.clone())
}

pub fn role_label(role: &str) -> &'static str {
    if role == "admin" {
        "管理员"
    } else {
        "普通账户"
    }
}

pub fn login_error(reason: impl AsRef<str>, fallback: &str) -> String {
    let cleaned = reason.as_ref().trim();
    if cleaned.is_empty() {
        fallback.to_string()
    } else {
        cleaned.to_string()
    }
}

pub fn login_form_valid(username: &str, password: &str) -> bool {
    !username.trim().is_empty() && password.chars().count() >= 8
}
