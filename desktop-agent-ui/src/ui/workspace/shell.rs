use gpui::{div, prelude::*, px, AnyElement, Context, Window};
use gpuikit::theme::{ActiveTheme, Themeable};

use super::{ToastKind, WorkspaceView};

impl WorkspaceView {
    pub(super) fn content(&mut self, cx: &mut Context<Self>) -> AnyElement {
        match self.active_tab {
            super::Tab::Overview => self.render_overview(cx),
            super::Tab::Logs => self.render_logs(cx),
            super::Tab::Toml => self.render_toml(cx),
            super::Tab::Diagnostics => self.render_diagnostics(cx),
            super::Tab::Capture => self.render_capture(cx),
            super::Tab::AdminRequests => self.render_admin_requests(cx),
            super::Tab::Forwarding => self.render_forwarding(cx),
            super::Tab::Routing => self.render_routing(cx),
            super::Tab::Egress => self.render_egress(cx),
        }
    }

    fn toast_layer(&self, cx: &mut Context<Self>) -> Option<AnyElement> {
        let toast = self.toast.as_ref()?;
        let theme = cx.theme();
        let color = match toast.kind {
            ToastKind::Success => theme.success(),
            ToastKind::Error => theme.danger(),
            ToastKind::Info => theme.info(),
        };
        Some(
            div()
                .absolute()
                .bottom(px(24.0))
                .right(px(24.0))
                .max_w(px(420.0))
                .p_3()
                .rounded(px(10.0))
                .border_1()
                .border_color(color.opacity(0.5))
                .bg(theme.surface())
                .text_sm()
                .text_color(color)
                .child(toast.message.clone())
                .into_any_element(),
        )
    }
}

impl Render for WorkspaceView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme();
        let bg = theme.bg();
        let fg = theme.fg();
        let toast = self.toast_layer(cx);
        let overlay = self.overlay_layer(cx);
        div()
            .relative()
            .size_full()
            .flex()
            .bg(bg)
            .text_color(fg)
            .child(self.sidebar(cx))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .flex_1()
                    .h_full()
                    .child(self.topbar(cx))
                    .child(self.content(cx)),
            )
            .children(toast)
            .children(overlay)
    }
}
