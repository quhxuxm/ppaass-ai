use crate::reactive::prelude::*;

use crate::desktop;
use crate::formatters::short_path;
use crate::state::expect_state;

pub fn toml_view() -> Element {
    rsx! {
        TomlView {}
    }
}

#[component]
fn TomlView() -> Element {
    let state = expect_state();
    let locked = move || state.config_locked();
    let can_view = move || state.can_view_raw_config();

    let source = use_memo(move || {
        state.config.with(|config| {
            config
                .as_ref()
                .map(|config| config.raw.clone())
                .unwrap_or_default()
        })
    });
    let editor = DomRef::<web_sys::HtmlTextAreaElement>::use_ref();
    let highlight = DomRef::<web_sys::HtmlPreElement>::use_ref();

    rsx! {
        section { class: "panel p-card full-height",
            div { class: "panel-heading inline",
                h2 { "TOML" }
                span {

                    {
                        {
                            let path = state.config.get().map(|config| config.path);
                            short_path(path.as_deref())
                        }
                    }
                }
            }
            {
                {
                    (!can_view())
                        .then(|| {
                            rsx! {
                                p { class: "field-help",
                                    "当前账户没有查看原始配置的权限，请使用表单编辑受管参数。"
                                }
                            }
                        })
                }
            }
            div { class: "toml-editor-shell",
                pre {
                    onmounted: move |event: MountedEvent| (highlight).mount(event.data().as_web_event()),
                    "aria-hidden": "true",
                    class: "toml-highlight",
                    {source.with(|raw| super::highlight::toml_source(raw))}
                }
                textarea {
                    onmounted: move |event: MountedEvent| (editor).mount(event.data().as_web_event()),
                    "aria-label": "TOML",
                    spellcheck: "false",
                    autocapitalize: "off",
                    autocomplete: "off",
                    wrap: "off",
                    readonly: locked() || !can_view(),
                    value: source(),
                    onscroll: move |_| {
                        {
                            if let (Some(editor), Some(highlight)) = (
                                editor.get_untracked(),
                                highlight.get_untracked(),
                            ) {
                                highlight.set_scroll_top(editor.scroll_top());
                                highlight.set_scroll_left(editor.scroll_left());
                            }
                        }
                    },
                    oninput: move |event: FormEvent| {
                        let event = event.data().as_web_event();
                        {
                            if can_view() && !locked() {
                                desktop::set_raw_config(state, event_target_value(&event));
                            }
                        }
                    },
                    class: "toml-editor p-textarea",

                }
            }
        }
    }
}
