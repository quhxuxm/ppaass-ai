package com.ppaass.ai.agent;

import android.content.Context;
import android.graphics.Color;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.StateListDrawable;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.function.IntFunction;

// Android 端动态调色板，配色 key 与 Desktop 保持一致。
final class UiPalette {
    static final String PREF_COLOR_THEME = "ui_color_theme";
    static final String DEFAULT_THEME = "github-dark";

    static final List<Theme> THEMES = Collections.unmodifiableList(Arrays.asList(
            new Theme(DEFAULT_THEME, "GitHub 深色", "GitHub Dark",
                    false, R.style.AppTheme, new Colors(
                            0xFF0D1117, 0xFF161B22, 0xFF21262D,
                            0xFFE6EDF3, 0xFFAAB4BE, 0xFF30363D, 0xFF58A6FF,
                            0xFF1A7F37, 0xFFFFFFFF, 0xFF79C0FF, 0xFFE3B341,
                            0xFFFFA198, 0xFF7EE787, 0xFF76C6B7),
                    new Interaction(
                            0xFF262C36, 0xFF2A313C, 0xFF2A313C, 0xFF30363D,
                            0xFF3D444D, 0xFF2F81F7, 0xFF3D444D,
                            0xFF238636, 0xFF196C2E)),
            new Theme("github-light", "GitHub 浅色", "GitHub Light",
                    true, R.style.AppTheme_Light, new Colors(
                            0xFFFFFFFF, 0xFFFFFFFF, 0xFFF7F7F7,
                            0xFF1F2328, 0xFF59636E, 0xFFDEDEDE, 0xFF0969DA,
                            0xFF1A7F37, 0xFFFFFFFF, 0xFF0550AE, 0xFF7D4E00,
                            0xFFA40E26, 0xFF116329, 0xFF21645F),
                    new Interaction(
                            0xFFEFF2F5, 0xFFE6EAEF, 0xFFE6EAEF, 0xFFE6EAEF,
                            0xFFD1D9E0, 0xFF0969DA, 0xFFD1D9E0,
                            0xFF1C8139, 0xFF197935)),
            new Theme("vscode-dark", "VS Code Dark+", "VS Code Dark+",
                    false, R.style.AppTheme_VsCode, new Colors(
                            0xFF181818, 0xFF1E1E1E, 0xFF252526,
                            0xFFD4D4D4, 0xFFA6A6A6, 0xFF454545, 0xFF75BEFF,
                            0xFF006EB8, 0xFFFFFFFF, 0xFF9CDCFE, 0xFFDCDCAA,
                            0xFFF48771, 0xFFA6C68A, 0xFF4EC9B0),
                    new Interaction(
                            0xFF2A2D2E, 0xFF383B3D, 0xFF37373D, 0xFF04395E,
                            0xFF454545, 0xFF007ACC, 0xFF264F78,
                            0xFF1177BB, 0xFF005F9E)),
            new Theme("intellij-darcula", "IntelliJ Darcula", "IntelliJ Darcula",
                    false, R.style.AppTheme_Darcula, new Colors(
                            0xFF2B2B2B, 0xFF3C3F41, 0xFF45494A,
                            0xFFE0E1E2, 0xFFB6B9BA, 0xFF555A5E, 0xFFEDB88A,
                            0xFF365880, 0xFFFFFFFF, 0xFF9ABCE7, 0xFFE6C17A,
                            0xFFE99893, 0xFFA8C98A, 0xFF86BAB4),
                    new Interaction(
                            0xFF4C5052, 0xFF4C5052, 0xFF4C5052, 0xFF113A5C,
                            0xFF5E6060, 0xFF589DF6, 0xFF113A5C,
                            0xFF43688C, 0xFF305275)),
            new Theme("solarized-light", "Solarized 浅色", "Solarized Light",
                    true, R.style.AppTheme_Solarized, new Colors(
                            0xFFFFFDF8, 0xFFFFFFFF, 0xFFFAF8F2,
                            0xFF073642, 0xFF586E75, 0xFFE4DFD2, 0xFF006C9D,
                            0xFF005D81, 0xFFFFFFFF, 0xFF155E89, 0xFF745200,
                            0xFFA3342F, 0xFF496000, 0xFF22665F),
                    new Interaction(
                            0xFFF1EBDC, 0xFFEAE3D1, 0xFFEAE3D1, 0xFFE4DBC2,
                            0xFFD1C5AA, 0xFF006C9D, 0xFFE4DBC2,
                            0xFF00698B, 0xFF00516F)),
            new Theme("forest", "石松绿", "Pine Green",
                    false, R.style.AppTheme_Forest, new Colors(
                            0xFF19201D, 0xFF222B27, 0xFF2B3630,
                            0xFFE5EEE9, 0xFFA9B9AF, 0xFF424F46, 0xFFA0B9A7,
                            0xFFAAC9B1, 0xFF19251E, 0xFFA3C5D6, 0xFFD4B684,
                            0xFFDFA09A, 0xFF91C0A3, 0xFF8FBFBA),
                    new Interaction(
                            0xFF323F38, 0xFF3D4F43, 0xFF3A493F, 0xFF425549,
                            0xFF526357, 0xFFA0B9A7, 0xFF45574A,
                            0xFFB8D4BD, 0xFF9BBCAA))));

    static final class Theme {
        final String key;
        final int style;
        private final String label;
        private final String englishLabel;
        private final boolean light;
        private final Colors colors;
        private final Interaction interaction;

        private Theme(String key, String label, String englishLabel,
                      boolean light, int style, Colors colors, Interaction interaction) {
            this.key = key;
            this.label = label;
            this.englishLabel = englishLabel;
            this.light = light;
            this.style = style;
            this.colors = colors;
            this.interaction = interaction;
        }
    }

    private static final class Colors {
        final int background;
        final int surface;
        final int control;
        final int text;
        final int muted;
        final int border;
        final int accent;
        final int start;
        final int onBright;
        final int info;
        final int warning;
        final int danger;
        final int success;
        final int upload;

        Colors(
                int background, int surface, int control,
                int text, int muted, int border, int accent,
                int start, int onBright, int info, int warning,
                int danger, int success, int upload) {
            this.background = background;
            this.surface = surface;
            this.control = control;
            this.text = text;
            this.muted = muted;
            this.border = border;
            this.accent = accent;
            this.start = start;
            this.onBright = onBright;
            this.info = info;
            this.warning = warning;
            this.danger = danger;
            this.success = success;
            this.upload = upload;
        }
    }

    static final class Interaction {
        final int hover;
        final int pressed;
        final int selected;
        final int selectedFocus;
        final int border;
        final int focus;
        final int textSelection;
        final int primaryHover;
        final int primaryPressed;

        private Interaction(int hover, int pressed, int selected, int selectedFocus,
                            int border, int focus, int textSelection,
                            int primaryHover, int primaryPressed) {
            this.hover = hover;
            this.pressed = pressed;
            this.selected = selected;
            this.selectedFocus = selectedFocus;
            this.border = border;
            this.focus = focus;
            this.textSelection = textSelection;
            this.primaryHover = primaryHover;
            this.primaryPressed = primaryPressed;
        }
    }

    static Interaction interaction;
    static boolean IS_LIGHT;
    static int BACKGROUND;
    static int SURFACE;
    static int CONTROL;
    static int INPUT;
    static int INPUT_BORDER;
    static int TEXT;
    static int MUTED;
    static int BORDER;
    static int ACCENT;
    static int ACCENT_STRONG;
    static int ACCENT_SOFT;
    static int ACTION_START;
    static int ACTION_START_SOFT;
    static int ACTION_INFO;
    static int ACTION_INFO_SOFT;
    static int ACTION_WARN;
    static int ACTION_WARN_SOFT;
    static int ACTION_STOP;
    static int ACTION_STOP_SOFT;
    static int STATUS_RUNNING;
    static int STATUS_RUNNING_SOFT;
    static int STATUS_STOPPED;
    static int STATUS_STOPPED_SOFT;
    static int ON_BRIGHT;
    static int CHART_TRACK;
    static int CHART_UPLOAD;
    static int CHART_IDLE;

    static {
        apply(THEMES.get(0));
    }

    static void apply(Theme theme) {
        IS_LIGHT = theme.light;
        interaction = theme.interaction;
        Colors colors = theme.colors;
        BACKGROUND = colors.background;
        SURFACE = colors.surface;
        CONTROL = colors.control;
        TEXT = colors.text;
        MUTED = colors.muted;
        BORDER = colors.border;
        INPUT = IS_LIGHT ? SURFACE : CONTROL;
        INPUT_BORDER = IS_LIGHT ? blend(MUTED, BORDER, 0.65f) : BORDER;
        ACCENT = colors.accent;
        ACTION_START = colors.start;
        ON_BRIGHT = colors.onBright;
        ACTION_INFO = colors.info;
        ACTION_WARN = colors.warning;
        ACTION_STOP = colors.danger;
        STATUS_RUNNING = colors.success;
        CHART_UPLOAD = colors.upload;
        ACCENT_STRONG = IS_LIGHT ? ACCENT : blend(Color.WHITE, ACCENT, 0.24f);
        float tint = IS_LIGHT ? 0.08f : 0.12f;
        ACCENT_SOFT = interaction.selected;
        ACTION_START_SOFT = CONTROL;
        ACTION_INFO_SOFT = CONTROL;
        ACTION_WARN_SOFT = blend(ACTION_WARN, SURFACE, tint);
        ACTION_STOP_SOFT = blend(ACTION_STOP, SURFACE, tint);
        STATUS_RUNNING_SOFT = blend(STATUS_RUNNING, SURFACE, tint);
        STATUS_STOPPED = MUTED;
        STATUS_STOPPED_SOFT = CONTROL;
        CHART_TRACK = IS_LIGHT ? blend(BORDER, CONTROL, 0.70f) : CONTROL;
        CHART_IDLE = BORDER;
    }

    static String[] themeLabels(Context context) {
        boolean english = "en".equals(UiLanguage.current(context));
        return THEMES.stream()
                .map(theme -> english ? theme.englishLabel : theme.label)
                .toArray(String[]::new);
    }

    static Theme resolveTheme(String value) {
        String key = value == null ? DEFAULT_THEME : value.trim().toLowerCase(Locale.ROOT);
        String migrated = switch (key) {
            case "midnight" -> DEFAULT_THEME;
            case "ocean" -> "vscode-dark";
            case "sunset", "violet" -> "intellij-darcula";
            case "porcelain", "sky", "mint" -> "github-light";
            case "rose" -> "solarized-light";
            default -> key;
        };
        for (Theme theme : THEMES) {
            if (theme.key.equals(migrated)) {
                return theme;
            }
        }
        return THEMES.get(0);
    }

    static StateListDrawable interactiveBackground(
            int fill, int tint, IntFunction<GradientDrawable> shape) {
        boolean primary = fill == ACTION_START;
        boolean semantic = tint == ACTION_STOP || tint == ACTION_WARN || tint == STATUS_RUNNING;
        boolean selected = fill == interaction.selected;
        int hover = selected ? fill : interaction.hover;
        int pressed = selected ? interaction.selectedFocus : interaction.pressed;
        int focused = selected ? interaction.selectedFocus : interaction.hover;
        if (primary) {
            hover = interaction.primaryHover;
            pressed = interaction.primaryPressed;
            focused = interaction.primaryHover;
        } else if (semantic) {
            hover = blend(tint, fill, 0.12f);
            pressed = blend(tint, fill, 0.18f);
            focused = hover;
        }
        StateListDrawable background = new StateListDrawable();
        background.addState(new int[]{-android.R.attr.state_enabled}, shape.apply(fill));
        background.addState(new int[]{android.R.attr.state_pressed}, shape.apply(pressed));
        background.addState(new int[]{android.R.attr.state_focused}, shape.apply(focused));
        background.addState(new int[]{android.R.attr.state_hovered}, shape.apply(hover));
        background.addState(new int[]{}, shape.apply(fill));
        return background;
    }

    static int withAlpha(int color, int alpha) {
        return Color.argb(alpha, Color.red(color), Color.green(color), Color.blue(color));
    }

    static int blend(int foreground, int background, float amount) {
        float inverse = 1f - amount;
        return Color.rgb(
                Math.round(Color.red(foreground) * amount + Color.red(background) * inverse),
                Math.round(Color.green(foreground) * amount + Color.green(background) * inverse),
                Math.round(Color.blue(foreground) * amount + Color.blue(background) * inverse));
    }

    private UiPalette() {
    }
}
