use leptos::prelude::*;
mod agent;
mod config;
mod rules;
mod traffic;

pub use agent::*;
pub use config::*;
pub use rules::*;
pub use traffic::*;

use std::cell::Cell;

use crate::bridge::{sleep_ms, spawn};
use crate::models::AuthPhase;
use crate::state::AppState;

thread_local! {
    static STARTED: Cell<bool> = const { Cell::new(false) };
}

pub fn start_polling(state: AppState) {
    if STARTED.replace(true) {
        return;
    }
    spawn(async move {
        let mut tick: u64 = 0;
        loop {
            sleep_ms(1000).await;
            tick = tick.wrapping_add(1);
            if state.phase.get() != AuthPhase::Authenticated {
                continue;
            }
            if !state.busy.get() {
                refresh_agent(state).await;
                refresh_traffic(state).await;
                refresh_dns(state).await;
                refresh_config_from_disk(state).await;
            }
            if tick % 10 == 0 {
                crate::auth_actions::refresh_auth(state).await;
            }
            if tick % 5 == 0 && state.is_admin() {
                crate::admin::refresh_inbox(state).await;
            }
        }
    });
}
