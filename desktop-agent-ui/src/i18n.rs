use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::OnceLock;

use wasm_bindgen::JsCast;
use wasm_bindgen::JsValue;

use crate::bridge::{sleep_ms, spawn, storage_get, storage_set};

pub const LOCALE_STORAGE_KEY: &str = "ppaass-ui-language";

const ATTRS: [&str; 3] = ["title", "aria-label", "placeholder"];
const SRC: &str = "__ppaassI18nSrc";
const RENDERED: &str = "__ppaassI18nRendered";
const ATTR_SRC: &str = "__ppaassI18nAttrSrc";
const ATTR_RENDERED: &str = "__ppaassI18nAttrRendered";

static DICTIONARY: OnceLock<HashMap<String, String>> = OnceLock::new();

thread_local! {
    static LOCALE: RefCell<String> = RefCell::new(String::from("zh-CN"));
}

fn dictionary() -> &'static HashMap<String, String> {
    DICTIONARY.get_or_init(|| {
        serde_json::from_str(include_str!("../assets/i18n_en.json")).unwrap_or_default()
    })
}

pub fn load_locale() -> String {
    if storage_get(LOCALE_STORAGE_KEY).as_deref() == Some("en") {
        "en".to_string()
    } else {
        "zh-CN".to_string()
    }
}

pub fn current_locale() -> String {
    LOCALE.with(|locale| locale.borrow().clone())
}

pub fn set_locale(value: &str) {
    let value = if value == "en" { "en" } else { "zh-CN" };
    LOCALE.with(|locale| *locale.borrow_mut() = value.to_string());
    storage_set(LOCALE_STORAGE_KEY, value);
    if let Some(document) = web_sys::window().and_then(|window| window.document()) {
        if let Some(root) = document.document_element() {
            let _ = root.set_attribute("lang", value);
        }
    }
    translate_document();
}

pub fn t(source: &str) -> String {
    if current_locale() != "en" {
        return source.to_string();
    }
    let dict = dictionary();
    if let Some(value) = dict.get(source) {
        return value.clone();
    }
    if !source.chars().any(is_cjk) {
        return source.to_string();
    }
    let mut result = source.to_string();
    let mut pairs: Vec<(&String, &String)> = dict.iter().collect();
    pairs.sort_by(|a, b| b.0.len().cmp(&a.0.len()));
    for (chinese, english) in pairs {
        if result.contains(chinese.as_str()) {
            result = result.replace(chinese.as_str(), english);
        }
    }
    result
        .replace(" 条", " items")
        .replace(" 包", " packets")
        .replace(" 个节点", " nodes")
}

fn is_cjk(character: char) -> bool {
    matches!(character as u32, 0x2E80..=0x9FFF | 0xF900..=0xFAFF)
}

fn translate_text(source: &str) -> String {
    if source.trim().is_empty() {
        return source.to_string();
    }
    let start = source.find(|c: char| !c.is_whitespace()).unwrap_or(0);
    let end = source
        .rfind(|c: char| !c.is_whitespace())
        .map(|index| {
            index
                + source[index..]
                    .chars()
                    .next()
                    .map(char::len_utf8)
                    .unwrap_or(0)
        })
        .unwrap_or(source.len());
    format!(
        "{}{}{}",
        &source[..start],
        t(&source[start..end]),
        &source[end..]
    )
}

fn should_skip(element: &web_sys::Element) -> bool {
    let tag = element.tag_name();
    if matches!(tag.as_str(), "SCRIPT" | "STYLE" | "NOSCRIPT") {
        return true;
    }
    let mut current = Some(element.clone());
    while let Some(node) = current {
        let class_list = node.class_list();
        if class_list.contains("log-line")
            || class_list.contains("toml-highlight")
            || class_list.contains("toml-editor")
        {
            return true;
        }
        current = node.parent_element();
    }
    false
}

fn property(node: &JsValue, name: &str) -> Option<JsValue> {
    js_sys::Reflect::get(node, &JsValue::from_str(name)).ok()
}

fn set_property(node: &JsValue, name: &str, value: &JsValue) {
    let _ = js_sys::Reflect::set(node, &JsValue::from_str(name), value);
}

fn walk(node: &web_sys::Node) {
    if node.node_type() == 3 {
        let current = node.node_value().unwrap_or_default();
        if current.trim().is_empty() {
            return;
        }
        let source = match property(node.as_ref(), SRC).and_then(|value| value.as_string()) {
            Some(source) => source,
            None => {
                set_property(node.as_ref(), SRC, &JsValue::from_str(&current));
                current.clone()
            }
        };
        let rendered = property(node.as_ref(), RENDERED).and_then(|value| value.as_string());
        let source = if rendered.as_deref() == Some(current.as_str()) || rendered.is_none() {
            source
        } else {
            let source = current.clone();
            set_property(node.as_ref(), SRC, &JsValue::from_str(&source));
            source
        };
        let next = translate_text(&source);
        set_property(node.as_ref(), RENDERED, &JsValue::from_str(&next));
        if current != next {
            node.set_node_value(Some(&next));
        }
        return;
    }
    if node.node_type() != 1 {
        return;
    }
    let Some(element) = node.dyn_ref::<web_sys::Element>() else {
        return;
    };
    if !should_skip(element) {
        translate_attributes(element);
    }
    let children = node.child_nodes();
    for index in 0..children.length() {
        if let Some(child) = children.item(index) {
            walk(&child);
        }
    }
}

fn translate_attributes(element: &web_sys::Element) {
    let src_map = ensure_map(element.as_ref(), ATTR_SRC);
    let rendered_map = ensure_map(element.as_ref(), ATTR_RENDERED);
    for attribute in ATTRS {
        let Some(current) = element.get_attribute(attribute) else {
            continue;
        };
        let key = JsValue::from_str(attribute);
        let source = js_sys::Reflect::get(&src_map, &key)
            .ok()
            .and_then(|value| value.as_string())
            .unwrap_or_else(|| {
                let _ = js_sys::Reflect::set(&src_map, &key, &JsValue::from_str(&current));
                current.clone()
            });
        let rendered = js_sys::Reflect::get(&rendered_map, &key)
            .ok()
            .and_then(|value| value.as_string());
        let source = if rendered.as_deref() == Some(current.as_str()) || rendered.is_none() {
            source
        } else {
            let _ = js_sys::Reflect::set(&src_map, &key, &JsValue::from_str(&current));
            current.clone()
        };
        let next = t(&source);
        let _ = js_sys::Reflect::set(&rendered_map, &key, &JsValue::from_str(&next));
        if current != next {
            let _ = element.set_attribute(attribute, &next);
        }
    }
}

fn ensure_map(target: &JsValue, name: &str) -> JsValue {
    if let Some(value) = property(target, name) {
        if value.is_object() {
            return value;
        }
    }
    let map = js_sys::Object::new();
    set_property(target, name, map.as_ref());
    map.into()
}

pub fn translate_document() {
    let Some(body) = web_sys::window()
        .and_then(|window| window.document())
        .and_then(|document| document.body())
    else {
        return;
    };
    walk(body.as_ref());
}

pub fn install_i18n() {
    let locale = load_locale();
    set_locale(&locale);
    spawn(async move {
        loop {
            sleep_ms(700).await;
            translate_document();
        }
    });
}
