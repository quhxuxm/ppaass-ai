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
mod reactive;
mod state;
mod theme;
mod views;

use wasm_bindgen::prelude::*;

#[wasm_bindgen(start)]
pub fn start() {
    console_error_panic_hook::set_once();
    dioxus::web::launch::launch_cfg(app::app, dioxus::web::Config::new().rootname("app"));
}
