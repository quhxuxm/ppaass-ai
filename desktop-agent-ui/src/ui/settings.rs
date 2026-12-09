use std::fs;
use std::io;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::services::AppPaths;

pub const UI_SETTINGS_FILE: &str = "ui-settings.json";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct UiSettings {
    pub color_theme: Option<String>,
    pub locale: Option<String>,
    pub sidebar_collapsed: bool,
    pub overview_card_order: Vec<String>,
}

pub fn settings_path(paths: &AppPaths) -> PathBuf {
    paths.data_dir().join(UI_SETTINGS_FILE)
}

pub fn load(paths: &AppPaths) -> UiSettings {
    let path = settings_path(paths);
    let Ok(raw) = fs::read_to_string(&path) else {
        return UiSettings::default();
    };
    match serde_json::from_str(&raw) {
        Ok(settings) => settings,
        Err(error) => {
            tracing::warn!(path = %path.display(), %error, "读取界面设置失败，使用默认值");
            UiSettings::default()
        }
    }
}

pub fn save(paths: &AppPaths, settings: &UiSettings) -> io::Result<()> {
    let path = settings_path(paths);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let raw = serde_json::to_vec_pretty(settings)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    let temp_path = path.with_extension("json.tmp");
    fs::write(&temp_path, raw)?;
    fs::rename(&temp_path, &path)
}
