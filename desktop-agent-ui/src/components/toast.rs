use leptos::prelude::*;

use crate::components::icon::icon;
use crate::state::expect_state;

pub fn toast_stack() -> impl IntoView {
    let state = expect_state();
    view! {
        {move || {
            state
                .toast
                .get()
                .map(|toast| {
                    view! {
                        <div class="app-toast-container">
                            <div class=format!("app-toast app-toast-{}", toast.kind.class())>
                                {icon("check-circle", "")}
                                <span>{toast.message}</span>
                            </div>
                        </div>
                    }
                })
        }}
    }
}
