use crate::bridge::{storage_get, storage_set};

pub const THEME_STORAGE_KEY: &str = "ppaass-color-theme";

#[derive(Clone, Copy)]
pub struct Theme {
    pub value: &'static str,
    pub label: &'static str,
    pub mode: &'static str,
}

pub const THEMES: [Theme; 9] = [
    Theme {
        value: "midnight",
        label: "午夜霓虹",
        mode: "dark",
    },
    Theme {
        value: "ocean",
        label: "深海蓝",
        mode: "dark",
    },
    Theme {
        value: "forest",
        label: "森林绿",
        mode: "dark",
    },
    Theme {
        value: "sunset",
        label: "日落橙",
        mode: "dark",
    },
    Theme {
        value: "violet",
        label: "星云紫",
        mode: "dark",
    },
    Theme {
        value: "porcelain",
        label: "暖瓷白",
        mode: "light",
    },
    Theme {
        value: "sky",
        label: "晴空白",
        mode: "light",
    },
    Theme {
        value: "mint",
        label: "薄荷白",
        mode: "light",
    },
    Theme {
        value: "rose",
        label: "樱花白",
        mode: "light",
    },
];

pub fn is_theme(value: &str) -> bool {
    THEMES.iter().any(|theme| theme.value == value)
}

pub fn load_theme() -> String {
    storage_get(THEME_STORAGE_KEY)
        .filter(|value| is_theme(value))
        .unwrap_or_else(|| "midnight".to_string())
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
    let selected = THEMES
        .iter()
        .find(|theme| theme.value == value)
        .copied()
        .unwrap_or(THEMES[0]);
    let _ = class_list.remove_1("app-dark");
    let _ = class_list.remove_1("app-light");
    for theme in THEMES.iter() {
        let _ = class_list.remove_1(&format!("app-theme-{}", theme.value));
    }
    let _ = class_list.add_1(if selected.mode == "dark" {
        "app-dark"
    } else {
        "app-light"
    });
    let _ = class_list.add_1(&format!("app-theme-{}", selected.value));
    let _ = element.set_attribute("data-color-theme", selected.value);
    storage_set(THEME_STORAGE_KEY, selected.value);
}

use wasm_bindgen::JsCast;
