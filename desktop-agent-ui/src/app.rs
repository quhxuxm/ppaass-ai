use crate::reactive::prelude::*;

use crate::bridge::spawn;
use crate::components::icon::icon;
use crate::models::AuthPhase;
use crate::state::provide_state;
use crate::views::login::login_view;
use crate::views::workspace::workspace;
use crate::{auth_actions, desktop, i18n, theme};

pub fn app() -> Element {
    let state = provide_state();

    use_hook(|| {
        spawn(async move {
            let selected = theme::load_theme();
            theme::apply_theme(&selected);
            state.theme.set(selected);
            let locale = i18n::load_locale();
            i18n::install_i18n();
            state.locale.set(locale);
            state.update_auto_install.set(desktop::load_auto_install());
            desktop::start_update_polling(state);
            auth_actions::refresh_auth(state).await;
            if state.phase.get_untracked() == AuthPhase::Authenticated {
                desktop::boot(state).await;
                desktop::start_polling(state);
            } else {
                state.loading.set(false);
            }
        })
    });

    rsx! {
        {
            match state.phase.get() {
                AuthPhase::Checking => loading(),
                AuthPhase::Anonymous => login_view(),
                _ => workspace(),
            }
        }
    }
}

fn loading() -> Element {
    rsx! {
        main { "aria-live": "polite", class: "auth-gate auth-checking",
            div { class: "auth-loading-mark",
                img { src: "/app-icon.png", alt: "", "aria-hidden": "true" }
            }
            {icon("loader", "app-icon-spin")}
            strong { "正在检查登录状态" }
            span { "准备本机 Agent 配置" }
        }
    }
}
