use gpui::{div, prelude::*, px, AnyElement, Context};

use super::super::super::WorkspaceView;

pub(super) fn field_pair(left: AnyElement, right: AnyElement) -> AnyElement {
    div()
        .flex()
        .gap_4()
        .child(left)
        .child(right)
        .into_any_element()
}

pub(super) fn field_box(
    label: &str,
    body: AnyElement,
    help: Option<&str>,
    fg_muted: gpui::Hsla,
) -> AnyElement {
    div()
        .flex()
        .flex_col()
        .gap_1()
        .flex_1()
        .child(
            div()
                .text_xs()
                .text_color(fg_muted)
                .child(label.to_string()),
        )
        .child(body)
        .when_some(help, |this, help| {
            this.child(div().text_xs().text_color(fg_muted).child(help.to_string()))
        })
        .into_any_element()
}

#[allow(clippy::too_many_arguments)]
pub(super) fn panel(
    surface: gpui::Hsla,
    border: gpui::Hsla,
    fg: gpui::Hsla,
    fg_muted: gpui::Hsla,
    title: &str,
    subtitle: &str,
    trailing: AnyElement,
    body: AnyElement,
) -> AnyElement {
    div()
        .flex()
        .flex_col()
        .gap_3()
        .p_5()
        .rounded(px(12.0))
        .border_1()
        .border_color(border)
        .bg(surface)
        .child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap_1()
                        .child(
                            div()
                                .text_lg()
                                .font_weight(gpui::FontWeight::SEMIBOLD)
                                .text_color(fg)
                                .child(title.to_string()),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(fg_muted)
                                .child(subtitle.to_string()),
                        ),
                )
                .child(trailing),
        )
        .child(body)
        .into_any_element()
}

#[allow(clippy::too_many_arguments)]
pub(super) fn pill(
    id: &'static str,
    label: &'static str,
    active: bool,
    disabled: bool,
    field: &'static str,
    value: &'static str,
    accent: gpui::Hsla,
    surface: gpui::Hsla,
    border: gpui::Hsla,
    fg: gpui::Hsla,
    fg_muted: gpui::Hsla,
    cx: &mut Context<WorkspaceView>,
) -> impl IntoElement {
    div()
        .id(id)
        .flex()
        .items_center()
        .justify_center()
        .h(px(30.0))
        .px_3()
        .rounded(px(8.0))
        .border_1()
        .border_color(if active { accent } else { border })
        .bg(if active {
            accent.opacity(0.18)
        } else {
            surface
        })
        .text_xs()
        .text_color(if active { fg } else { fg_muted })
        .when(disabled, |this| this.opacity(0.55))
        .when(!disabled, |this| this.cursor_pointer())
        .child(label.to_string())
        .on_click(cx.listener(move |view, _: &gpui::ClickEvent, _, cx| {
            if disabled {
                return;
            }
            view.set_field(
                field,
                crate::logic::config_toml::FieldInput::Text(value.to_string()),
                cx,
            );
        }))
}
