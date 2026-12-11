use leptos::prelude::*;

use crate::state::expect_state;

pub fn toast_stack() -> impl IntoView {
    let state = expect_state();
    view! {
        {move || state.toast.get().map(|toast| view! {
            <div class=format!("toast {}", toast.kind.class()) role="status">{toast.message}</div>
        })}
    }
}
