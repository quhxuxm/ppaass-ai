use crate::reactive::prelude::*;

use crate::state::expect_state;

pub fn toast_stack() -> Element {
    rsx! {
        ToastStack {}
    }
}

#[component]
fn ToastStack() -> Element {
    let state = expect_state();
    rsx! {
        {state.toast.get().map(|toast| rsx! {
            div { role: "status", class: format!("toast {}", toast.kind.class()), {toast.message} }
        })}
    }
}
