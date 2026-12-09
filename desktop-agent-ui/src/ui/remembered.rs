use serde::{Deserialize, Serialize};

const KEYRING_SERVICE: &str = "com.ppaass.agent";
const KEYRING_ACCOUNT: &str = "agent-login";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RememberedLogin {
    pub username: String,
    pub password: String,
}

pub fn load_remembered_login() -> Option<RememberedLogin> {
    let entry = keyring::Entry::new(KEYRING_SERVICE, KEYRING_ACCOUNT).ok()?;
    let raw = entry.get_password().ok()?;
    parse_remembered_login(&raw)
}

pub fn save_remembered_login(login: &RememberedLogin) {
    let Ok(raw) = serde_json::to_string(login) else {
        return;
    };
    match keyring::Entry::new(KEYRING_SERVICE, KEYRING_ACCOUNT) {
        Ok(entry) => {
            if let Err(error) = entry.set_password(&raw) {
                tracing::warn!(%error, "保存记住的登录凭据失败");
            }
        }
        Err(error) => tracing::warn!(%error, "无法访问系统钥匙串"),
    }
}

pub fn clear_remembered_login() {
    if let Ok(entry) = keyring::Entry::new(KEYRING_SERVICE, KEYRING_ACCOUNT) {
        let _ = entry.delete_credential();
    }
}

pub fn parse_remembered_login(raw: &str) -> Option<RememberedLogin> {
    let saved: RememberedLogin = serde_json::from_str(raw).ok()?;
    let username = saved.username.trim().to_string();
    if username.is_empty() || saved.password.chars().count() < 8 {
        return None;
    }
    Some(RememberedLogin {
        username,
        password: saved.password,
    })
}
