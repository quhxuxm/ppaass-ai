use leptos::prelude::*;

use crate::desktop;
use crate::formatters::short_path;
use crate::state::expect_state;

pub fn toml_view() -> impl IntoView {
    let state = expect_state();
    let locked = move || state.config_locked();
    let can_view = move || state.can_view_raw_config();

    view! {
        <section class="panel full-height">
            <div class="panel-heading inline">
                <h2>"TOML"</h2>
                <span>{move || {
                    let path = state.config.get().map(|config| config.path);
                    short_path(path.as_deref())
                }}</span>
            </div>
            {move || {
                (!can_view())
                    .then(|| {
                        view! {
                            <p class="field-help">
                                "当前账户没有查看原始配置的权限，请使用表单编辑受管参数。"
                            </p>
                        }
                    })
            }}
            <div class="toml-editor-shell">
                <textarea
                    class="toml-editor p-textarea"
                    spellcheck="false"
                    autocapitalize="off"
                    autocomplete="off"
                    wrap="off"
                    readonly=move || locked() || !can_view()
                    prop:value=move || {
                        state.config.get().map(|config| config.raw).unwrap_or_default()
                    }
                    on:input=move |event| {
                        if can_view() && !locked() {
                            desktop::set_raw_config(state, event_target_value(&event));
                        }
                    }
                ></textarea>
            </div>
        </section>
    }
}
