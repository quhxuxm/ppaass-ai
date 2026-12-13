package com.ppaass.ai.agent;

import android.annotation.SuppressLint;
import android.graphics.Typeface;
import android.os.Build;
import android.text.Layout;
import android.text.TextUtils;
import android.view.Gravity;
import android.view.ViewGroup;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.TextView;

abstract class MainActivityUiKit extends MainActivityScreenNavigation {
    protected LinearLayout panel(LinearLayout root) {
        LinearLayout panel = new LinearLayout(this);
        panel.setOrientation(LinearLayout.VERTICAL);
        panel.setPadding(dp(18), dp(16), dp(18), dp(18));
        panel.setBackground(rounded(COLOR_SURFACE, COLOR_BORDER));
        panel.setStateListAnimator(null);
        LinearLayout.LayoutParams params = matchWrap();
        params.setMargins(0, root.getChildCount() == 0 ? 0 : dp(16), 0, 0);
        root.addView(panel, params);
        return panel;
    }

    protected LinearLayout configSection(LinearLayout root, String title) {
        LinearLayout section = panel(root);
        section.setPadding(dp(18), dp(18), dp(18), dp(20));
        sectionTitle(section, title);
        return section;
    }

    protected LinearLayout configGroup(LinearLayout root, String title, String appliesWhen) {
        LinearLayout group = new LinearLayout(this);
        group.setOrientation(LinearLayout.VERTICAL);
        group.setPadding(dp(12), dp(10), dp(12), dp(12));
        group.setBackground(rounded(COLOR_CONTROL, COLOR_BORDER));

        LinearLayout heading = horizontalRow();
        TextView titleView = titleText(title, 13f);
        heading.addView(titleView, new LinearLayout.LayoutParams(
                0,
                ViewGroup.LayoutParams.WRAP_CONTENT,
                1f));
        TextView badge = chip(appliesWhen, COLOR_STATUS_STOPPED);
        heading.addView(badge, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT));
        group.addView(heading, matchWrap());

        LinearLayout.LayoutParams params = matchWrap();
        params.setMargins(0, dp(12), 0, 0);
        root.addView(group, params);
        return group;
    }

    protected TextView statusTile(LinearLayout row, String label, String value) {
        LinearLayout tile = new LinearLayout(this);
        tile.setOrientation(LinearLayout.VERTICAL);
        tile.setPadding(dp(12), dp(10), dp(12), dp(10));
        tile.setBackground(rounded(COLOR_CONTROL, COLOR_BORDER));

        TextView labelView = mutedText(label, 12f);
        tile.addView(labelView, matchWrap());

        TextView valueView = titleText(value, 18f);
        valueView.setSingleLine(true);
        valueView.setEllipsize(TextUtils.TruncateAt.END);
        LinearLayout.LayoutParams valueParams = matchWrap();
        valueParams.setMargins(0, dp(2), 0, 0);
        tile.addView(valueView, valueParams);

        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(0, dp(78), 1f);
        if (row.getChildCount() > 0) {
            params.setMargins(dp(10), 0, 0, 0);
        }
        row.addView(tile, params);
        return valueView;
    }

    protected void sectionTitle(LinearLayout root, String text) {
        LinearLayout row = horizontalRow();
        row.setPadding(0, 0, 0, dp(6));

        ImageView icon = iconPlate(sectionIconResource(text), COLOR_MUTED);
        LinearLayout.LayoutParams iconParams = new LinearLayout.LayoutParams(dp(32), dp(32));
        iconParams.setMargins(0, 0, dp(8), 0);
        row.addView(icon, iconParams);

        TextView view = titleText(text, 15f);
        row.addView(view, new LinearLayout.LayoutParams(
                0,
                ViewGroup.LayoutParams.WRAP_CONTENT,
                1f));
        root.addView(row, matchWrap());
    }

    protected TextView titleText(String text, float size) {
        TextView view = new TextView(this);
        view.setText(tr(text));
        view.setTextColor(COLOR_TEXT);
        view.setTextSize(size);
        view.setTypeface(Typeface.DEFAULT_BOLD);
        return view;
    }

    protected TextView mutedText(String text, float size) {
        TextView view = new TextView(this);
        view.setText(tr(text));
        view.setTextColor(COLOR_MUTED);
        view.setTextSize(size);
        return view;
    }

    @SuppressLint("WrongConstant")
    protected TextView controlLabel(String text) {
        TextView view = new TextView(this);
        view.setText(tr(text));
        view.setTextSize(13f);
        view.setTextColor(COLOR_MUTED);
        view.setGravity(Gravity.CENTER_VERTICAL);
        view.setSingleLine(false);
        view.setMaxLines(Integer.MAX_VALUE);
        view.setEllipsize(null);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            view.setBreakStrategy(Layout.BREAK_STRATEGY_BALANCED);
            view.setHyphenationFrequency(Layout.HYPHENATION_FREQUENCY_NONE);
        }
        return view;
    }

    protected LinearLayout.LayoutParams labelParams() {
        LinearLayout.LayoutParams params = matchWrap();
        params.setMargins(0, dp(10), 0, dp(6));
        return params;
    }

    protected TextView chip(String text, int color) {
        TextView view = new TextView(this);
        view.setText(tr(text));
        view.setTextSize(12f);
        view.setTypeface(Typeface.DEFAULT_BOLD);
        view.setTextColor(chipText(color));
        view.setSingleLine(false);
        view.setMaxLines(2);
        view.setEllipsize(null);
        view.setGravity(Gravity.CENTER);
        view.setPadding(dp(10), dp(5), dp(10), dp(5));
        int fill = chipFill(color);
        view.setBackground(rounded(fill, alphaColor(color, 112)));
        return view;
    }

    protected int chipFill(int color) {
        if (color == COLOR_ACTION_STOP) {
            return COLOR_ACTION_STOP_SOFT;
        }
        if (color == COLOR_ACTION_INFO) {
            return COLOR_ACTION_INFO_SOFT;
        }
        if (color == COLOR_ACTION_WARN) {
            return COLOR_ACTION_WARN_SOFT;
        }
        if (color == COLOR_STATUS_STOPPED) {
            return COLOR_STATUS_STOPPED_SOFT;
        }
        if (color == COLOR_ACTION_START) {
            return COLOR_ACTION_START_SOFT;
        }
        if (color == COLOR_STATUS_RUNNING) {
            return UiPalette.STATUS_RUNNING_SOFT;
        }
        return COLOR_ACTION_WARN_SOFT;
    }

    protected int chipText(int color) {
        if (color == COLOR_ACTION_STOP) {
            return COLOR_ACTION_STOP;
        }
        if (color == COLOR_ACTION_INFO) {
            return COLOR_ACTION_INFO;
        }
        if (color == COLOR_ACTION_WARN) {
            return COLOR_ACTION_WARN;
        }
        if (color == COLOR_STATUS_STOPPED) {
            return COLOR_MUTED;
        }
        if (color == COLOR_ACTION_START) {
            return COLOR_ACTION_START;
        }
        if (color == COLOR_STATUS_RUNNING) {
            return COLOR_STATUS_RUNNING;
        }
        return COLOR_ACCENT;
    }
}
