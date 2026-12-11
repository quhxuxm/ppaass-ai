package com.ppaass.ai.agent;

import android.content.res.ColorStateList;
import android.graphics.Color;
import android.graphics.Insets;
import android.graphics.Typeface;
import android.graphics.drawable.ColorDrawable;
import android.graphics.drawable.Drawable;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.StateListDrawable;
import android.os.Build;
import android.text.TextUtils;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowInsets;
import android.widget.ArrayAdapter;
import android.widget.Button;
import android.widget.EditText;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.TextView;

abstract class MainActivityControls extends MainActivityState {
    protected Button secondaryButton(String text) {
        Button button = new Button(this);
        button.setText(tr(text));
        button.setTextSize(13f);
        button.setTypeface(Typeface.DEFAULT_BOLD);
        button.setAllCaps(false);
        button.setSingleLine(true);
        button.setMaxLines(1);
        button.setEllipsize(TextUtils.TruncateAt.END);
        button.setGravity(Gravity.CENTER);
        button.setMinHeight(0);
        button.setMinWidth(0);
        button.setPadding(dp(8), 0, dp(8), 0);
        button.setTextColor(interactiveTextColors(COLOR_ACCENT_DARK, COLOR_TEXT));
        button.setBackground(interactiveRounded(
                COLOR_SURFACE,
                COLOR_BORDER,
                COLOR_ACCENT));
        flattenButton(button);
        return button;
    }

    protected int alphaColor(int color, int alpha) {
        return UiPalette.withAlpha(color, alpha);
    }

    protected Drawable appBackground() {
        return new ColorDrawable(COLOR_BACKGROUND);
    }

    protected GradientDrawable iconPlateBackground(int color) {
        GradientDrawable drawable = rounded(
                UiPalette.blend(color, COLOR_CONTROL, 0.04f), COLOR_BORDER);
        drawable.setCornerRadius(dp(8));
        return drawable;
    }

    protected Drawable interactiveRounded(int fill, int stroke, int tint) {
        return UiPalette.interactiveBackground(fill, tint, color -> rounded(color, stroke));
    }

    protected ColorStateList interactiveTextColors(int normal, int highlighted) {
        return new ColorStateList(
                new int[][]{
                        new int[]{-android.R.attr.state_enabled},
                        new int[]{android.R.attr.state_selected},
                        new int[]{}
                },
                new int[]{
                        alphaColor(normal, 112),
                        highlighted,
                        normal
                });
    }

    protected Drawable controlBackground() {
        StateListDrawable background = new StateListDrawable();
        background.addState(
                new int[]{-android.R.attr.state_enabled},
                rounded(alphaColor(COLOR_CONTROL, 176), alphaColor(COLOR_BORDER, 150)));
        background.addState(
                new int[]{android.R.attr.state_focused},
                rounded(COLOR_CONTROL, COLOR_ACCENT));
        int hoverBorder = UiPalette.blend(COLOR_ACCENT, COLOR_BORDER, 0.38f);
        background.addState(
                new int[]{android.R.attr.state_pressed},
                rounded(UiPalette.blend(COLOR_ACCENT, COLOR_CONTROL, 0.14f), hoverBorder));
        background.addState(
                new int[]{android.R.attr.state_hovered},
                rounded(UiPalette.blend(COLOR_ACCENT, COLOR_CONTROL, 0.08f), hoverBorder));
        background.addState(new int[]{}, rounded(COLOR_CONTROL, COLOR_BORDER));
        return background;
    }

    protected Drawable controlFillBackground() {
        return UiPalette.interactiveBackground(COLOR_CONTROL, COLOR_ACCENT, this::roundedFill);
    }

    protected void styleInput(EditText edit) {
        edit.setTextColor(COLOR_TEXT);
        edit.setHintTextColor(COLOR_MUTED);
        edit.setHighlightColor(alphaColor(COLOR_ACCENT, 61));
        edit.setBackground(controlBackground());
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            Drawable cursor = edit.getTextCursorDrawable();
            if (cursor != null) {
                cursor = cursor.mutate();
                cursor.setTint(COLOR_ACCENT);
                edit.setTextCursorDrawable(cursor);
            }
        }
    }

    protected <T> ArrayAdapter<T> spinnerAdapter(T[] values) {
        return new ArrayAdapter<T>(this, android.R.layout.simple_spinner_item, values) {
            @Override
            public View getView(int position, View convertView, ViewGroup parent) {
                return styleSpinnerItem(super.getView(position, convertView, parent), false);
            }

            @Override
            public View getDropDownView(int position, View convertView, ViewGroup parent) {
                return styleSpinnerItem(super.getDropDownView(position, convertView, parent), true);
            }
        };
    }

    protected View styleSpinnerItem(View view, boolean dropdown) {
        if (view instanceof TextView) {
            TextView text = (TextView) view;
            text.setText(tr(text.getText().toString()));
            text.setTextColor(COLOR_TEXT);
            text.setTextSize(15f);
            text.setGravity(Gravity.CENTER_VERTICAL);
            text.setMinHeight(dp(48));
            text.setPadding(dp(12), 0, dp(12), 0);
            text.setBackgroundColor(dropdown ? COLOR_SURFACE : Color.TRANSPARENT);
        }
        return view;
    }

    protected ImageView iconPlate(int icon, int color) {
        ImageView view = new ImageView(this);
        view.setImageResource(icon);
        view.setImageTintList(interactiveTextColors(
                color,
                COLOR_TEXT));
        view.setBackground(iconPlateBackground(color));
        view.setPadding(dp(4), dp(4), dp(4), dp(4));
        view.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
        return view;
    }

    protected int sectionIconResource(String text) {
        if (text.contains("应用")) {
            return R.drawable.ic_apps_24;
        }
        if (text.contains("实时")) {
            return R.drawable.ic_status_24;
        }
        if (text.contains("流量")) {
            return R.drawable.ic_traffic_24;
        }
        if (text.contains("DNS")) {
            return R.drawable.ic_dns_24;
        }
        if (text.contains("连通")) {
            return R.drawable.ic_connectivity_24;
        }
        if (text.contains("代理")) {
            return R.drawable.ic_proxy_24;
        }
        if (text.contains("直连") || text.contains("规则")) {
            return R.drawable.ic_rules_24;
        }
        if (text.contains("连接")) {
            return R.drawable.ic_connection_24;
        }
        if (text.contains("运行")) {
            return R.drawable.ic_runtime_24;
        }
        if (text.contains("TCP") || text.contains("UDP")) {
            return R.drawable.ic_transport_24;
        }
        if (text.contains("配置")) {
            return R.drawable.ic_settings_24;
        }
        return R.drawable.ic_section_24;
    }

    protected void applySystemBarPadding(
            View view,
            int baseLeft,
            int baseTop,
            int baseRight,
            int baseBottom) {
        int topFallback = systemBarInsetFallback("status_bar_height");
        int bottomFallback = systemBarInsetFallback("navigation_bar_height");
        view.setOnApplyWindowInsetsListener((target, insets) -> {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                Insets systemBars = insets.getInsets(WindowInsets.Type.systemBars());
                target.setPadding(
                        baseLeft + systemBars.left,
                        baseTop + Math.max(systemBars.top, topFallback),
                        baseRight + systemBars.right,
                        baseBottom + Math.max(systemBars.bottom, bottomFallback));
            } else {
                applyLegacySystemBarPadding(
                        target,
                        insets,
                        baseLeft,
                        baseTop,
                        baseRight,
                        baseBottom,
                        topFallback,
                        bottomFallback);
            }
            return insets;
        });
    }

    protected int systemBarInsetFallback(String resourceName) {
        if (Build.VERSION.SDK_INT < 35) {
            return 0;
        }
        int resourceId = getResources().getIdentifier(resourceName, "dimen", "android");
        if (resourceId == 0) {
            return 0;
        }
        return getResources().getDimensionPixelSize(resourceId);
    }

    @SuppressWarnings("deprecation")
    protected void applyLegacySystemBarPadding(
            View target,
            WindowInsets insets,
            int baseLeft,
            int baseTop,
            int baseRight,
            int baseBottom,
            int topFallback,
            int bottomFallback) {
        target.setPadding(
                baseLeft + insets.getSystemWindowInsetLeft(),
                baseTop + Math.max(insets.getSystemWindowInsetTop(), topFallback),
                baseRight + insets.getSystemWindowInsetRight(),
                baseBottom + Math.max(insets.getSystemWindowInsetBottom(), bottomFallback));
    }

    protected Button actionButton(String text, int color) {
        Button button = new Button(this);
        button.setText(tr(text));
        button.setTextSize(15f);
        button.setTypeface(Typeface.DEFAULT_BOLD);
        button.setAllCaps(false);
        button.setSingleLine(true);
        button.setMaxLines(1);
        button.setEllipsize(TextUtils.TruncateAt.END);
        button.setGravity(Gravity.CENTER);
        button.setIncludeFontPadding(false);
        button.setMinHeight(0);
        button.setMinWidth(0);
        applyActionButtonStyle(button, color);
        flattenButton(button);
        return button;
    }

    protected void applyActionButtonStyle(Button button, int color) {
        int fill = actionButtonFill(color);
        int text = actionButtonText(color);
        button.setTextColor(interactiveTextColors(text, text));
        if (color == COLOR_ACTION_START) {
            button.setTextColor(interactiveTextColors(UiPalette.ON_BRIGHT, UiPalette.ON_BRIGHT));
            button.setBackground(interactiveRounded(
                    COLOR_ACTION_START,
                    COLOR_ACTION_START,
                    UiPalette.primaryShade()));
            return;
        }
        if (color == COLOR_ACCENT) {
            button.setTextColor(interactiveTextColors(
                    COLOR_ACCENT_DARK,
                    COLOR_TEXT));
            button.setBackground(interactiveRounded(
                    COLOR_ACCENT_SOFT,
                    alphaColor(COLOR_ACCENT, 120),
                    COLOR_ACCENT));
            return;
        }
        if (color == COLOR_ACTION_INFO) {
            button.setTextColor(interactiveTextColors(
                    COLOR_ACTION_INFO,
                    COLOR_TEXT));
            button.setBackground(interactiveRounded(
                    COLOR_ACTION_INFO_SOFT,
                    alphaColor(COLOR_ACTION_INFO, 124),
                    COLOR_ACTION_INFO));
            return;
        }
        if (color == COLOR_ACTION_STOP) {
            button.setTextColor(interactiveTextColors(
                    COLOR_ACTION_STOP,
                    COLOR_ACTION_STOP));
            button.setBackground(interactiveRounded(
                    COLOR_ACTION_STOP_SOFT,
                    alphaColor(COLOR_ACTION_STOP, 124),
                    COLOR_ACTION_STOP));
            return;
        }
        button.setBackground(interactiveRounded(fill, alphaColor(color, 110), color));
    }

    protected int actionButtonFill(int color) {
        if (color == COLOR_ACTION_STOP) {
            return COLOR_ACTION_STOP_SOFT;
        }
        if (color == COLOR_ACTION_INFO) {
            return COLOR_ACTION_INFO_SOFT;
        }
        if (color == COLOR_ACTION_WARN) {
            return COLOR_ACTION_WARN_SOFT;
        }
        if (color == COLOR_ACTION_START) {
            return COLOR_ACTION_START_SOFT;
        }
        if (color == COLOR_STATUS_STOPPED) {
            return COLOR_STATUS_STOPPED_SOFT;
        }
        return COLOR_ACTION_START_SOFT;
    }

    protected int actionButtonText(int color) {
        if (color == COLOR_ACTION_STOP) {
            return COLOR_ACTION_STOP;
        }
        if (color == COLOR_ACTION_INFO) {
            return COLOR_ACTION_INFO;
        }
        if (color == COLOR_ACTION_WARN) {
            return COLOR_ACTION_WARN;
        }
        if (color == COLOR_ACTION_START) {
            return COLOR_TEXT;
        }
        if (color == COLOR_STATUS_STOPPED) {
            return COLOR_MUTED;
        }
        return COLOR_ACCENT_DARK;
    }

    protected LinearLayout horizontalRow() {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        return row;
    }

    protected LinearLayout controlRow() {
        LinearLayout row = horizontalRow();
        row.setPadding(0, dp(8), 0, dp(4));
        return row;
    }
}
