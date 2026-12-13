use serde::de::DeserializeOwned;
use serde_json::Value;
use wasm_bindgen::JsValue;
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::JsFuture;

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(js_namespace = ["window", "__TAURI_INTERNALS__"], js_name = invoke, catch)]
    fn tauri_invoke(command: &str, args: JsValue) -> Result<js_sys::Promise, JsValue>;
}

pub fn has_tauri() -> bool {
    let Some(window) = web_sys::window() else {
        return false;
    };
    js_sys::Reflect::get(&window, &JsValue::from_str("__TAURI_INTERNALS__"))
        .map(|value| value.is_object())
        .unwrap_or(false)
}

fn js_error(value: JsValue) -> String {
    if let Some(text) = value.as_string() {
        return text;
    }
    if value.is_object() {
        if let Ok(message) = js_sys::Reflect::get(&value, &JsValue::from_str("message")) {
            if let Some(message) = message.as_string() {
                return message;
            }
        }
        if let Ok(json) = js_sys::JSON::stringify(&value) {
            if let Some(text) = json.as_string() {
                return text;
            }
        }
    }
    format!("{value:?}")
}

pub async fn invoke_raw(command: &str, args: Value) -> Result<Value, String> {
    if !has_tauri() {
        return Err("需要 Tauri 运行时".to_string());
    }
    let args_js = js_sys::JSON::parse(&args.to_string()).map_err(js_error)?;
    let promise = tauri_invoke(command, args_js).map_err(js_error)?;
    let result = JsFuture::from(promise).await.map_err(js_error)?;
    if result.is_null() || result.is_undefined() {
        return Ok(Value::Null);
    }
    let text = js_sys::JSON::stringify(&result)
        .map_err(js_error)?
        .as_string()
        .ok_or_else(|| "无法解析命令返回结果".to_string())?;
    serde_json::from_str(&text).map_err(|error| error.to_string())
}

pub async fn invoke<T: DeserializeOwned>(command: &str, args: Value) -> Result<T, String> {
    let value = invoke_raw(command, args).await?;
    serde_json::from_value(value).map_err(|error| error.to_string())
}

pub fn storage() -> Option<web_sys::Storage> {
    web_sys::window()?.local_storage().ok()?
}

pub fn storage_get(key: &str) -> Option<String> {
    storage()?.get_item(key).ok()?
}

pub fn storage_set(key: &str, value: &str) {
    if let Some(storage) = storage() {
        let _ = storage.set_item(key, value);
    }
}

pub fn storage_remove(key: &str) {
    if let Some(storage) = storage() {
        let _ = storage.remove_item(key);
    }
}

pub async fn sleep_ms(ms: u32) {
    gloo_timers::future::TimeoutFuture::new(ms).await;
}

pub fn spawn<F>(future: F)
where
    F: std::future::Future<Output = ()> + 'static,
{
    wasm_bindgen_futures::spawn_local(future);
}
