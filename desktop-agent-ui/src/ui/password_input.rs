use gpui::{
    div, prelude::*, px, App, Context, CursorStyle, EventEmitter, FocusHandle, Focusable,
    KeyDownEvent, MouseButton, SharedString, Window,
};
use gpuikit::theme::{ActiveTheme, Themeable};

pub enum PasswordInputEvent {
    Changed,
    Submitted,
}

pub struct PasswordInput {
    value: String,
    focus_handle: FocusHandle,
    placeholder: SharedString,
    disabled: bool,
}

impl PasswordInput {
    pub fn new(placeholder: impl Into<SharedString>, cx: &mut Context<Self>) -> Self {
        Self {
            value: String::new(),
            focus_handle: cx.focus_handle(),
            placeholder: placeholder.into(),
            disabled: false,
        }
    }

    pub fn value(&self) -> &str {
        &self.value
    }

    pub fn set_value(&mut self, value: impl Into<String>, cx: &mut Context<Self>) {
        self.value = value.into();
        cx.emit(PasswordInputEvent::Changed);
        cx.notify();
    }

    pub fn set_placeholder(
        &mut self,
        placeholder: impl Into<SharedString>,
        cx: &mut Context<Self>,
    ) {
        self.placeholder = placeholder.into();
        cx.notify();
    }

    pub fn set_disabled(&mut self, disabled: bool, cx: &mut Context<Self>) {
        if self.disabled != disabled {
            self.disabled = disabled;
            cx.notify();
        }
    }

    pub fn clear(&mut self, cx: &mut Context<Self>) {
        if !self.value.is_empty() {
            self.value.clear();
            cx.emit(PasswordInputEvent::Changed);
            cx.notify();
        }
    }

    pub fn focus(&self, window: &mut Window, cx: &mut App) {
        window.focus(&self.focus_handle, cx);
    }

    fn on_key_down(&mut self, event: &KeyDownEvent, _window: &mut Window, cx: &mut Context<Self>) {
        if self.disabled {
            return;
        }
        let keystroke = &event.keystroke;
        if keystroke.modifiers.secondary() {
            if keystroke.key.eq_ignore_ascii_case("v") {
                if let Some(text) = cx.read_from_clipboard().and_then(|item| item.text()) {
                    self.value
                        .extend(text.chars().filter(|ch| !ch.is_control()));
                    cx.emit(PasswordInputEvent::Changed);
                    cx.notify();
                }
            }
            return;
        }
        match keystroke.key.as_str() {
            "backspace" => {
                self.value.pop();
                cx.emit(PasswordInputEvent::Changed);
                cx.notify();
            }
            "delete" => {
                if !self.value.is_empty() {
                    self.value.clear();
                    cx.emit(PasswordInputEvent::Changed);
                    cx.notify();
                }
            }
            "enter" => cx.emit(PasswordInputEvent::Submitted),
            "tab" => {
                cx.propagate();
            }
            _ => {
                if let Some(text) = keystroke.key_char.as_ref() {
                    if !text.chars().any(|ch| ch.is_control()) {
                        self.value.push_str(text);
                        cx.emit(PasswordInputEvent::Changed);
                        cx.notify();
                    }
                }
            }
        }
    }
}

impl Focusable for PasswordInput {
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl EventEmitter<PasswordInputEvent> for PasswordInput {}

impl Render for PasswordInput {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme();
        let bg = theme.bg();
        let surface = theme.surface();
        let border = theme.border();
        let accent = theme.accent();
        let fg = theme.fg();
        let fg_muted = theme.fg_muted();
        let focused = self.focus_handle.is_focused(window);
        let disabled = self.disabled;
        let masked = "•".repeat(self.value.chars().count());
        let text: SharedString = if self.value.is_empty() {
            self.placeholder.clone()
        } else {
            masked.into()
        };
        let text_color = if self.value.is_empty() { fg_muted } else { fg };
        let border_color = if focused { accent } else { border };

        div()
            .id("password-input")
            .flex()
            .items_center()
            .h(px(36.0))
            .px(px(10.0))
            .rounded(px(8.0))
            .border_1()
            .border_color(border_color)
            .bg(if disabled { surface } else { bg })
            .cursor(CursorStyle::IBeam)
            .opacity(if disabled { 0.65 } else { 1.0 })
            .track_focus(&self.focus_handle)
            .tab_stop(true)
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, window, cx| {
                    if !this.disabled {
                        window.focus(&this.focus_handle, cx);
                    }
                }),
            )
            .on_key_down(cx.listener(Self::on_key_down))
            .child(div().text_sm().text_color(text_color).child(text))
    }
}
