package com.ppaass.ai.agent;

import android.app.AlertDialog;
import android.graphics.Typeface;
import android.text.TextUtils;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.LinearLayout;
import android.widget.TextView;

import java.util.Collections;
import java.util.List;

final class ProxyEntrySourcePicker {
    interface Listener {
        void onSourceSelected(String entryId, String sourceIp);
    }

    private final MainActivityConfigScreen host;
    private final Listener listener;
    private final LinearLayout root;
    private final TextView value;
    private String entryId = "";
    private List<String> sourceIps = Collections.emptyList();
    private String selected = "";

    ProxyEntrySourcePicker(MainActivityConfigScreen host, Listener listener) {
        this.host = host;
        this.listener = listener;
        root = new LinearLayout(host);
        root.setOrientation(LinearLayout.HORIZONTAL);
        root.setGravity(Gravity.CENTER_VERTICAL);
        TextView label = label("出口", 11f, host.COLOR_MUTED);
        root.addView(label);
        value = label("", 11f, host.COLOR_MUTED);
        value.setSingleLine(true);
        value.setEllipsize(TextUtils.TruncateAt.MIDDLE);
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(
                0,
                ViewGroup.LayoutParams.WRAP_CONTENT,
                1f);
        params.setMargins(host.dp(6), 0, 0, 0);
        root.addView(value, params);
        root.setVisibility(View.GONE);
    }

    View root() {
        return root;
    }

    void bind(ManagedProxyEntries.Entry entry, String pendingSource) {
        entryId = entry.id;
        sourceIps = entry.sourceIps;
        selected = pendingSource.isEmpty() ? entry.selectedSourceIp : pendingSource;
        if (sourceIps.isEmpty()) {
            root.setVisibility(View.GONE);
            return;
        }
        boolean multiple = sourceIps.size() > 1;
        root.setVisibility(View.VISIBLE);
        value.setText(multiple ? selected + " ▾" : selected);
        value.setTextColor(multiple ? host.COLOR_ACTION_INFO : host.COLOR_MUTED);
        value.setTypeface(
                Typeface.DEFAULT,
                multiple ? Typeface.BOLD : Typeface.NORMAL);
        root.setClickable(multiple);
        root.setOnClickListener(multiple ? view -> showChoices() : null);
        root.setAlpha(entry.online ? 1f : 0.55f);
    }

    private void showChoices() {
        if (sourceIps.size() < 2) {
            return;
        }
        new AlertDialog.Builder(host)
                .setTitle(host.tr("选择出口 IP"))
                .setSingleChoiceItems(
                        sourceIps.toArray(new String[0]),
                        Math.max(0, sourceIps.indexOf(selected)),
                        (dialog, which) -> {
                            dialog.dismiss();
                            listener.onSourceSelected(entryId, sourceIps.get(which));
                        })
                .setNegativeButton(host.tr("取消"), null)
                .show();
    }

    private TextView label(String value, float size, int color) {
        TextView label = new TextView(host);
        label.setText(value);
        label.setTextSize(size);
        label.setTextColor(color);
        label.setIncludeFontPadding(false);
        return label;
    }
}
