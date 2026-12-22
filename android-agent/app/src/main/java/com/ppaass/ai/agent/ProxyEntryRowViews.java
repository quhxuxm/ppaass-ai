package com.ppaass.ai.agent;

import android.graphics.Typeface;
import android.view.ViewGroup;
import android.widget.LinearLayout;
import android.widget.TextView;

final class ProxyEntryRowViews {
    private ProxyEntryRowViews() {
    }

    static TextView label(
            MainActivityConfigScreen host,
            String value,
            float size,
            int color) {
        TextView label = new TextView(host);
        label.setText(value);
        label.setTextSize(size);
        label.setTextColor(color);
        label.setIncludeFontPadding(false);
        return label;
    }

    static LinearLayout.LayoutParams wrapContent() {
        return new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT);
    }

    static TextView stateTag(MainActivityConfigScreen host) {
        TextView tag = label(host, "待切换", 10f, host.COLOR_ACTION_INFO);
        tag.setSingleLine(true);
        tag.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        tag.setPadding(host.dp(7), host.dp(2), host.dp(7), host.dp(2));
        tag.setVisibility(android.view.View.INVISIBLE);
        return tag;
    }
}
