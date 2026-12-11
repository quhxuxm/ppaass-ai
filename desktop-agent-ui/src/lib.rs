mod admin;
mod app;
mod auth_actions;
mod bridge;
mod components;
mod config;
mod desktop;
mod formatters;
mod i18n;
mod models;
mod models_ext;
mod state;
mod theme;
mod views;

use wasm_bindgen::JsCast;
use wasm_bindgen::prelude::*;

#[wasm_bindgen(start)]
pub fn start() {
    console_error_panic_hook::set_once();
    let root = web_sys::window()
        .and_then(|window| window.document())
        .and_then(|document| document.get_element_by_id("app"))
        .and_then(|element| element.dyn_into::<web_sys::HtmlElement>().ok());
    if let Some(root) = root {
        leptos::mount::mount_to(root, app::app).forget();
    } else {
        leptos::mount::mount_to_body(app::app);
    }
}
