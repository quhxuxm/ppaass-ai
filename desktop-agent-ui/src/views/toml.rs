use leptos::prelude::*;

use crate::desktop;
use crate::formatters::short_path;
use crate::state::expect_state;

pub fn toml_view() -> impl IntoView {
    let state = expect_state();
    let locked = move || state.config_locked();
    let can_view = move || state.can_view_raw_config();

    let source = Memo::new(move |_| {
        state.config.with(|config| {
            config
                .as_ref()
                .map(|config| config.raw.clone())
                .unwrap_or_default()
        })
    });
    let editor = NodeRef::<leptos::html::Textarea>::new();
    let highlight = NodeRef::<leptos::html::Pre>::new();

    view! {
        <section class="panel p-card full-height">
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
                <pre class="toml-highlight" node_ref=highlight aria-hidden="true">{move || source.with(|raw| super::highlight::toml_source(raw))}</pre>
                <textarea
                    node_ref=editor
                    aria-label="TOML"
                    class="toml-editor p-textarea"
                    spellcheck="false"
                    autocapitalize="off"
                    autocomplete="off"
                    wrap="off"
                    readonly=move || locked() || !can_view()
                    prop:value=source
                    on:scroll=move |_| {
                        if let (Some(editor), Some(highlight)) = (editor.get_untracked(), highlight.get_untracked()) {
                            highlight.set_scroll_top(editor.scroll_top());
                            highlight.set_scroll_left(editor.scroll_left());
                        }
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
