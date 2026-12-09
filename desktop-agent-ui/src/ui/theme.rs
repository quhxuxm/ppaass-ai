use std::sync::Arc;

use gpui::{hsla, Hsla};
use gpuikit::theme::{parse_hex, GlobalTheme, Theme, ThemeVariant};

#[derive(Debug, Clone, Copy)]
pub struct ColorThemeDefinition {
    pub value: &'static str,
    pub label: &'static str,
    pub dark: bool,
}

pub const COLOR_THEMES: &[ColorThemeDefinition] = &[
    ColorThemeDefinition {
        value: "midnight",
        label: "午夜霓虹",
        dark: true,
    },
    ColorThemeDefinition {
        value: "ocean",
        label: "深海蓝",
        dark: true,
    },
    ColorThemeDefinition {
        value: "forest",
        label: "森林绿",
        dark: true,
    },
    ColorThemeDefinition {
        value: "sunset",
        label: "日落橙",
        dark: true,
    },
    ColorThemeDefinition {
        value: "violet",
        label: "星云紫",
        dark: true,
    },
    ColorThemeDefinition {
        value: "porcelain",
        label: "暖瓷白",
        dark: false,
    },
    ColorThemeDefinition {
        value: "sky",
        label: "晴空白",
        dark: false,
    },
    ColorThemeDefinition {
        value: "mint",
        label: "薄荷白",
        dark: false,
    },
    ColorThemeDefinition {
        value: "rose",
        label: "樱花白",
        dark: false,
    },
];

pub fn is_color_theme(value: &str) -> bool {
    COLOR_THEMES.iter().any(|theme| theme.value == value)
}

pub fn resolve_color_theme(value: &str) -> &'static ColorThemeDefinition {
    COLOR_THEMES
        .iter()
        .find(|theme| theme.value == value)
        .unwrap_or(&COLOR_THEMES[0])
}

struct Palette {
    primary: &'static str,
    primary_strong: &'static str,
    bg_start: &'static str,
    bg_mid: &'static str,
    surface: &'static str,
    text: Option<&'static str>,
    text_muted: Option<&'static str>,
}

fn palette(value: &str) -> Palette {
    match value {
        "ocean" => Palette {
            primary: "#38bdf8",
            primary_strong: "#bae6fd",
            bg_start: "#020617",
            bg_mid: "#062033",
            surface: "#071a28",
            text: None,
            text_muted: None,
        },
        "forest" => Palette {
            primary: "#4ade80",
            primary_strong: "#bbf7d0",
            bg_start: "#020b07",
            bg_mid: "#071b12",
            surface: "#0a1a12",
            text: None,
            text_muted: None,
        },
        "sunset" => Palette {
            primary: "#fb923c",
            primary_strong: "#fed7aa",
            bg_start: "#100605",
            bg_mid: "#24100b",
            surface: "#21100c",
            text: None,
            text_muted: None,
        },
        "violet" => Palette {
            primary: "#c084fc",
            primary_strong: "#e9d5ff",
            bg_start: "#090311",
            bg_mid: "#1a0c2b",
            surface: "#190f25",
            text: None,
            text_muted: None,
        },
        "porcelain" => Palette {
            primary: "#c26a32",
            primary_strong: "#8f421d",
            bg_start: "#fffdf8",
            bg_mid: "#faf6ee",
            surface: "#ffffff",
            text: Some("#352b24"),
            text_muted: Some("#7d6d62"),
        },
        "sky" => Palette {
            primary: "#1677d2",
            primary_strong: "#0c4f96",
            bg_start: "#fbfdff",
            bg_mid: "#eff8ff",
            surface: "#ffffff",
            text: Some("#172b3d"),
            text_muted: Some("#60778b"),
        },
        "mint" => Palette {
            primary: "#078a68",
            primary_strong: "#056149",
            bg_start: "#fbfffd",
            bg_mid: "#eefbf6",
            surface: "#ffffff",
            text: Some("#17342b"),
            text_muted: Some("#607b72"),
        },
        "rose" => Palette {
            primary: "#d64278",
            primary_strong: "#9f2854",
            bg_start: "#fffdfd",
            bg_mid: "#fff1f5",
            surface: "#ffffff",
            text: Some("#3d2530"),
            text_muted: Some("#846875"),
        },
        _ => Palette {
            primary: "#8f9cff",
            primary_strong: "#d9ddff",
            bg_start: "#010203",
            bg_mid: "#04070a",
            surface: "#0b1118",
            text: None,
            text_muted: None,
        },
    }
}

pub fn build_theme(value: &str) -> Theme {
    let definition = resolve_color_theme(value);
    let palette = palette(definition.value);
    let dark = definition.dark;
    let fg = palette
        .text
        .map(parse_hex)
        .unwrap_or_else(|| parse_hex("#eef1ff"));
    let accent = parse_hex(palette.primary);
    let border = accent.opacity(if dark { 0.24 } else { 0.18 });
    let mut theme = Theme::new(
        definition.value.to_string(),
        if dark {
            ThemeVariant::Dark
        } else {
            ThemeVariant::Light
        },
        fg,
        parse_hex(palette.bg_mid),
        parse_hex(palette.surface),
        border,
        accent,
    );
    theme.fg_muted_color = Some(
        palette
            .text_muted
            .map(parse_hex)
            .unwrap_or_else(|| fg.opacity(0.65)),
    );
    theme.fg_disabled_color = Some(fg.opacity(0.36));
    theme.surface_secondary_color = Some(blend(parse_hex(palette.surface), fg, 0.06));
    theme.surface_tertiary_color = Some(blend(parse_hex(palette.surface), fg, 0.1));
    theme.border_secondary_color = Some(accent.opacity(0.32));
    theme.border_subtle_color = Some(accent.opacity(0.12));
    theme.accent_bg_color = Some(accent.opacity(if dark { 0.19 } else { 0.11 }));
    theme.accent_bg_hover_color = Some(accent.opacity(if dark { 0.26 } else { 0.16 }));
    theme.button_bg_color = Some(blend(parse_hex(palette.surface), fg, 0.04));
    theme.button_bg_hover_color = Some(blend(parse_hex(palette.surface), fg, 0.09));
    theme.button_bg_active_color = Some(blend(parse_hex(palette.surface), fg, 0.13));
    theme.button_border_color = Some(border);
    theme.input_border_hover_color = Some(accent.opacity(0.55));
    theme.info_color = Some(parse_hex(if dark { "#69c7ff" } else { "#1677d2" }));
    theme.success_color = Some(parse_hex(if dark { "#69efae" } else { "#078a68" }));
    theme.warning_color = Some(parse_hex(if dark { "#f9d366" } else { "#b7791f" }));
    theme.danger_color = Some(parse_hex(if dark { "#ff709b" } else { "#c5304f" }));
    theme.selection_color = Some(accent.opacity(0.3));
    let _ = palette.primary_strong;
    let _ = palette.bg_start;
    theme
}

pub fn apply_theme(value: &str, cx: &mut gpui::App) {
    cx.set_global(GlobalTheme(Arc::new(build_theme(value))));
    cx.refresh_windows();
}

fn blend(base: Hsla, overlay: Hsla, amount: f32) -> Hsla {
    let base = gpui::Rgba::from(base);
    let overlay = gpui::Rgba::from(overlay);
    gpui::Rgba {
        r: base.r + (overlay.r - base.r) * amount,
        g: base.g + (overlay.g - base.g) * amount,
        b: base.b + (overlay.b - base.b) * amount,
        a: 1.0,
    }
    .into()
}

pub fn accent_glow(color: Hsla, amount: f32) -> Hsla {
    hsla(color.h, color.s, (color.l + amount).min(1.0), color.a)
}
