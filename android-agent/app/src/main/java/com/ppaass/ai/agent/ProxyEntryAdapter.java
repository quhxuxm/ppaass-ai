package com.ppaass.ai.agent;

import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.text.TextUtils;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.AbsListView;
import android.widget.ArrayAdapter;
import android.widget.FrameLayout;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.Toast;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

final class ProxyEntryAdapter extends ArrayAdapter<ManagedProxyEntries.Entry> {
    static final int ROW_HEIGHT_DP = 146;
    static final int ROW_DIVIDER_DP = 12;

    private final MainActivityConfigScreen host;
    private final Set<String> currentIds;
    private final Map<String, String> speedResults = new HashMap<>();
    private final LinkedHashSet<String> pendingIds;
    private final ProxyEntryPendingSources pendingSources;
    private String testingId;
    private Runnable changeListener;

    ProxyEntryAdapter(
            MainActivityConfigScreen host,
            List<ManagedProxyEntries.Entry> entries,
            List<String> currentIds) {
        super(host, 0, entries);
        this.host = host;
        this.currentIds = new HashSet<>(currentIds);
        this.pendingIds = new LinkedHashSet<>(currentIds);
        this.pendingSources = new ProxyEntryPendingSources(entries);
    }

    void setOnChangeListener(Runnable listener) {
        changeListener = listener;
    }

    void togglePendingId(String id) {
        if (pendingIds.contains(id)) {
            if (pendingIds.size() == 1) {
                Toast.makeText(host, "至少需要选择一个 Proxy Entry", Toast.LENGTH_SHORT).show();
                return;
            }
            pendingIds.remove(id);
        } else {
            pendingIds.add(id);
        }
        notifyDataSetChanged();
        notifyChanged();
    }

    boolean hasChanges() {
        if (pendingIds.isEmpty()) {
            return false;
        }
        return !pendingIds.equals(currentIds) || pendingSources.hasChanges(pendingIds);
    }

    List<ManagedProxyEntries.Entry> pendingEntries() {
        ArrayList<ManagedProxyEntries.Entry> entries = new ArrayList<>();
        for (int index = 0; index < getCount(); index++) {
            ManagedProxyEntries.Entry entry = getItem(index);
            if (entry != null && pendingIds.contains(entry.id)) {
                entries.add(pendingSources.applied(entry));
            }
        }
        return entries;
    }

    private void setPendingSource(String entryId, String sourceIp) {
        pendingSources.select(entryId, sourceIp);
        notifyDataSetChanged();
        notifyChanged();
    }

    private void notifyChanged() {
        if (changeListener != null) {
            changeListener.run();
        }
    }

    @Override
    public View getView(int position, View convertView, ViewGroup parent) {
        RowHolder holder;
        if (convertView != null && convertView.getTag() instanceof RowHolder) {
            holder = (RowHolder) convertView.getTag();
        } else {
            holder = createRow();
        }
        ManagedProxyEntries.Entry entry = getItem(position);
        bind(holder, entry);
        return holder.row;
    }

    private RowHolder createRow() {
        LinearLayout row = new LinearLayout(host);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(host.dp(12), host.dp(12), host.dp(12), host.dp(12));
        row.setLayoutParams(new AbsListView.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                host.dp(ROW_HEIGHT_DP)));

        FrameLayout badge = new FrameLayout(host);
        ImageView icon = new ImageView(host);
        icon.setImageResource(R.drawable.ic_proxy_24);
        icon.setColorFilter(Color.WHITE);
        icon.setPadding(host.dp(12), host.dp(12), host.dp(12), host.dp(12));
        badge.addView(icon, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT));
        row.addView(badge, new LinearLayout.LayoutParams(host.dp(46), host.dp(46)));

        TextColumn column = createTextColumn();
        LinearLayout.LayoutParams columnParams = new LinearLayout.LayoutParams(
                0,
                ViewGroup.LayoutParams.WRAP_CONTENT,
                1f);
        columnParams.setMargins(host.dp(12), 0, host.dp(8), 0);
        row.addView(column.root, columnParams);

        ActionColumn actions = createActionColumn();
        row.addView(actions.root, new LinearLayout.LayoutParams(
                host.dp(64),
                ViewGroup.LayoutParams.WRAP_CONTENT));

        RowHolder holder = new RowHolder(row, badge, column, actions);
        row.setTag(holder);
        return holder;
    }

    private TextColumn createTextColumn() {
        LinearLayout root = new LinearLayout(host);
        root.setOrientation(LinearLayout.VERTICAL);
        TextView name = ProxyEntryRowViews.label(host, "", 16f, host.COLOR_TEXT);
        name.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        name.setSingleLine(true);
        name.setEllipsize(TextUtils.TruncateAt.END);
        root.addView(name);
        TextView description = ProxyEntryRowViews.label(host, "", 13f, host.COLOR_MUTED);
        description.setMaxLines(2);
        description.setEllipsize(TextUtils.TruncateAt.END);
        LinearLayout.LayoutParams descriptionParams = host.matchWrap();
        descriptionParams.setMargins(0, host.dp(2), 0, host.dp(3));
        root.addView(description, descriptionParams);

        LinearLayout statusLine = new LinearLayout(host);
        statusLine.setOrientation(LinearLayout.HORIZONTAL);
        statusLine.setGravity(Gravity.CENTER_VERTICAL);
        View statusDot = new View(host);
        statusLine.addView(statusDot, new LinearLayout.LayoutParams(host.dp(7), host.dp(7)));
        TextView status = ProxyEntryRowViews.label(host, "", 12f, host.COLOR_MUTED);
        status.setSingleLine(true);
        LinearLayout.LayoutParams statusParams = ProxyEntryRowViews.wrapContent();
        statusParams.setMargins(host.dp(6), 0, 0, 0);
        statusLine.addView(status, statusParams);
        TextView stateTag = ProxyEntryRowViews.stateTag(host);
        LinearLayout.LayoutParams tagParams = ProxyEntryRowViews.wrapContent();
        tagParams.setMargins(host.dp(8), 0, 0, 0);
        statusLine.addView(stateTag, tagParams);
        root.addView(statusLine);

        TextView speedResult = ProxyEntryRowViews.label(host, "测速结果", 12f, host.COLOR_ACTION_INFO);
        speedResult.setSingleLine(true);
        speedResult.setEllipsize(TextUtils.TruncateAt.END);
        speedResult.setVisibility(View.INVISIBLE);
        LinearLayout.LayoutParams resultParams = host.matchWrap();
        resultParams.setMargins(0, host.dp(3), 0, 0);
        root.addView(speedResult, resultParams);

        ProxyEntrySourcePicker sourcePicker = new ProxyEntrySourcePicker(
                host,
                this::setPendingSource);
        LinearLayout.LayoutParams sourceParams = host.matchWrap();
        sourceParams.setMargins(0, host.dp(3), 0, 0);
        root.addView(sourcePicker.root(), sourceParams);
        return new TextColumn(
                root,
                name,
                description,
                statusDot,
                status,
                stateTag,
                speedResult,
                sourcePicker);
    }

    private ActionColumn createActionColumn() {
        LinearLayout root = new LinearLayout(host);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setGravity(Gravity.CENTER);
        TextView mark = ProxyEntryRowViews.label(host, "", 17f, Color.WHITE);
        mark.setSingleLine(true);
        mark.setGravity(Gravity.CENTER);
        root.addView(mark, new LinearLayout.LayoutParams(host.dp(32), host.dp(32)));
        TextView speed = ProxyEntryRowViews.label(host, "测速", 12f, host.COLOR_ACTION_INFO);
        speed.setSingleLine(true);
        speed.setGravity(Gravity.CENTER);
        speed.setPadding(host.dp(8), host.dp(5), host.dp(8), host.dp(5));
        speed.setBackground(host.interactiveRounded(
                host.COLOR_ACTION_INFO_SOFT,
                host.COLOR_ACTION_INFO,
                host.COLOR_ACTION_INFO));
        LinearLayout.LayoutParams speedParams = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT);
        speedParams.setMargins(0, host.dp(8), 0, 0);
        root.addView(speed, speedParams);
        return new ActionColumn(root, mark, speed);
    }

    private void bind(RowHolder holder, ManagedProxyEntries.Entry entry) {
        boolean current = currentIds.contains(entry.id);
        boolean pending = pendingIds.contains(entry.id);
        boolean changed = current != pending;
        boolean sourceChanged = pending && pendingSources.changed(entry.id);
        int fill = current || pending ? host.COLOR_ACCENT_SOFT : host.COLOR_CONTROL;
        int stroke = changed || sourceChanged
                ? host.COLOR_ACTION_INFO
                : current ? UiPalette.interaction.border : host.COLOR_BORDER;
        holder.row.setBackground(host.interactiveRounded(fill, stroke, host.COLOR_ACCENT));
        holder.badge.setBackground(iconBackground(entry));
        holder.text.name.setText(entry.name);
        holder.text.description.setText(entry.description);
        holder.text.sourcePicker.bind(entry, pendingSources.pendingSource(entry.id));
        bindStatus(holder.text, entry, current, pending, changed);
        bindSpeedResult(holder.text.speedResult, entry);
        bindActions(holder.actions, entry, current, pending, changed);
    }

    private void bindStatus(
            TextColumn text,
            ManagedProxyEntries.Entry entry,
            boolean current,
            boolean pending,
            boolean changed) {
        int statusColor = entry.online ? host.COLOR_STATUS_RUNNING : host.COLOR_MUTED;
        GradientDrawable dot = new GradientDrawable();
        dot.setShape(GradientDrawable.OVAL);
        dot.setColor(statusColor);
        text.statusDot.setBackground(dot);
        text.status.setText(entry.online ? "在线" : "状态未知");
        text.status.setTextColor(statusColor);
        if (current || pending) {
            int color = changed ? host.COLOR_ACTION_INFO : host.COLOR_ACCENT;
            text.stateTag.setText(changed ? (pending ? "待启用" : "待停用") : "当前");
            text.stateTag.setTextColor(color);
            text.stateTag.setBackground(host.roundedFill(
                    changed ? host.COLOR_ACTION_INFO_SOFT : host.COLOR_ACCENT_SOFT));
            text.stateTag.setVisibility(View.VISIBLE);
        } else {
            text.stateTag.setVisibility(View.INVISIBLE);
        }
    }

    private void bindSpeedResult(TextView result, ManagedProxyEntries.Entry entry) {
        String value = speedResults.get(entry.id);
        if (entry.id.equals(testingId)) {
            result.setText("正在测速…");
            result.setVisibility(View.VISIBLE);
        } else if (value != null) {
            result.setText(value);
            result.setVisibility(View.VISIBLE);
        } else {
            result.setText("测速结果");
            result.setVisibility(View.INVISIBLE);
        }
    }

    private void bindActions(
            ActionColumn actions,
            ManagedProxyEntries.Entry entry,
            boolean current,
            boolean pending,
            boolean changed) {
        actions.mark.setText(pending ? "✓" : changed ? "−" : "");
        if (pending || changed) {
            GradientDrawable background = new GradientDrawable();
            background.setShape(GradientDrawable.OVAL);
            background.setColor(changed ? host.COLOR_ACTION_INFO : host.COLOR_ACCENT);
            actions.mark.setBackground(background);
        } else {
            actions.mark.setBackground(null);
        }
        actions.speed.setText(entry.id.equals(testingId) ? "测速中" : "测速");
        actions.speed.setEnabled(testingId == null);
        actions.speed.setAlpha(testingId == null || entry.id.equals(testingId) ? 1f : 0.45f);
        actions.speed.setOnClickListener(view -> startSpeedTest(entry));
    }

    private GradientDrawable iconBackground(ManagedProxyEntries.Entry entry) {
        GradientDrawable circle = new GradientDrawable();
        circle.setShape(GradientDrawable.OVAL);
        float hue = Math.floorMod(entry.iconKey.hashCode(), 360);
        circle.setColor(Color.HSVToColor(new float[]{hue, 0.58f, 0.82f}));
        return circle;
    }

    private void startSpeedTest(ManagedProxyEntries.Entry entry) {
        if (testingId != null) {
            return;
        }
        testingId = entry.id;
        speedResults.remove(entry.id);
        notifyDataSetChanged();
        ProxyEntrySpeedTest.start(host, entry, new ProxyEntrySpeedTest.Listener() {
            @Override
            public void onSuccess(ProxyEntrySpeedTest.Result result) {
                testingId = null;
                speedResults.put(entry.id, result.summary());
                notifyDataSetChanged();
            }

            @Override
            public void onFailure(String message) {
                testingId = null;
                speedResults.put(entry.id, "测速失败 · 点击重试");
                notifyDataSetChanged();
                Toast.makeText(host, message, Toast.LENGTH_LONG).show();
            }
        });
    }

    private static final class RowHolder {
        final LinearLayout row;
        final FrameLayout badge;
        final TextColumn text;
        final ActionColumn actions;

        RowHolder(
                LinearLayout row,
                FrameLayout badge,
                TextColumn text,
                ActionColumn actions) {
            this.row = row;
            this.badge = badge;
            this.text = text;
            this.actions = actions;
        }
    }

    private static final class TextColumn {
        final LinearLayout root;
        final TextView name;
        final TextView description;
        final View statusDot;
        final TextView status;
        final TextView stateTag;
        final TextView speedResult;
        final ProxyEntrySourcePicker sourcePicker;

        TextColumn(
                LinearLayout root,
                TextView name,
                TextView description,
                View statusDot,
                TextView status,
                TextView stateTag,
                TextView speedResult,
                ProxyEntrySourcePicker sourcePicker) {
            this.root = root;
            this.name = name;
            this.description = description;
            this.statusDot = statusDot;
            this.status = status;
            this.stateTag = stateTag;
            this.speedResult = speedResult;
            this.sourcePicker = sourcePicker;
        }
    }

    private static final class ActionColumn {
        final LinearLayout root;
        final TextView mark;
        final TextView speed;

        ActionColumn(LinearLayout root, TextView mark, TextView speed) {
            this.root = root;
            this.mark = mark;
            this.speed = speed;
        }
    }
}
