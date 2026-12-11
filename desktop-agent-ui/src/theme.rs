use wasm_bindgen::JsCast;

use crate::bridge::{storage_get, storage_set};

pub const DEFAULT_THEME: &str = "github-dark";
const THEME_STORAGE_KEY: &str = "ppaass-color-theme";

#[derive(Clone, Copy)]
pub struct Theme {
    pub value: &'static str,
    pub label: &'static str,
    pub mode: &'static str,
}

pub const THEMES: [Theme; 6] = [
    Theme {
        value: DEFAULT_THEME,
        label: "GitHub 深色",
        mode: "dark",
    },
    Theme {
        value: "github-light",
        label: "GitHub 浅色",
        mode: "light",
    },
    Theme {
        value: "vscode-dark",
        label: "VS Code Dark+",
        mode: "dark",
    },
    Theme {
        value: "intellij-darcula",
        label: "IntelliJ Darcula",
        mode: "dark",
    },
    Theme {
        value: "solarized-light",
        label: "Solarized 浅色",
        mode: "light",
    },
    Theme {
        value: "forest",
        label: "石松绿",
        mode: "dark",
    },
];

fn resolve_theme(value: &str) -> Theme {
    let key = value.trim().to_ascii_lowercase();
    let key = match key.as_str() {
        "midnight" => DEFAULT_THEME,
        "ocean" => "vscode-dark",
        "sunset" | "violet" => "intellij-darcula",
        "porcelain" | "sky" | "mint" => "github-light",
        "rose" => "solarized-light",
        other => other,
    };
    THEMES
        .iter()
        .find(|theme| theme.value == key)
        .copied()
        .unwrap_or(THEMES[0])
}

pub fn load_theme() -> String {
    resolve_theme(&storage_get(THEME_STORAGE_KEY).unwrap_or_default())
        .value
        .to_string()
}

pub fn apply_theme(value: &str) {
    let Some(window) = web_sys::window() else {
        return;
    };
    let Some(document) = window.document() else {
        return;
    };
    let Some(root) = document.document_element() else {
        return;
    };
    let Some(element) = root.dyn_ref::<web_sys::HtmlElement>() else {
        return;
    };
    let class_list = element.class_list();
    let selected = resolve_theme(value);
    let _ = class_list.remove_1("app-dark");
    let _ = class_list.remove_1("app-light");
    let _ = class_list.add_1(if selected.mode == "dark" {
        "app-dark"
    } else {
        "app-light"
    });
    let _ = element.set_attribute("data-color-theme", selected.value);
    storage_set(THEME_STORAGE_KEY, selected.value);
}
