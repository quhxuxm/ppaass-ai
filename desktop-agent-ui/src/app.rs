use leptos::prelude::*;

use crate::bridge::spawn;
use crate::components::icon::icon;
use crate::models::AuthPhase;
use crate::state::provide_state;
use crate::views::login::login_view;
use crate::views::workspace::workspace;
use crate::{auth_actions, desktop, i18n, theme};

pub fn app() -> impl IntoView {
    let state = provide_state();

    spawn(async move {
        let selected = theme::load_theme();
        theme::apply_theme(&selected);
        state.theme.set(selected);
        let locale = i18n::load_locale();
        i18n::install_i18n();
        state.locale.set(locale);
        auth_actions::refresh_auth(state).await;
        if state.phase.get_untracked() == AuthPhase::Authenticated {
            desktop::boot(state).await;
            desktop::start_polling(state);
        } else {
            state.loading.set(false);
        }
    });

    view! {
        {move || match state.phase.get() {
            AuthPhase::Checking => loading().into_any(),
            AuthPhase::Anonymous | AuthPhase::Authenticating => login_view().into_any(),
            _ => {
                if state.loading.get() {
                    loading().into_any()
                } else {
                    workspace().into_any()
                }
            }
        }}
    }
}

fn loading() -> impl IntoView {
    view! {
        <div class="app-loading">
            <div class="app-loading-mark">
                {icon("loader", "app-icon-spin")}
            </div>
            <span>"正在初始化桌面代理…"</span>
        </div>
    }
}
