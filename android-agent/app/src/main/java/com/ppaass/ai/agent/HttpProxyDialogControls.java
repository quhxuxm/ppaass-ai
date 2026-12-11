package com.ppaass.ai.agent;

import android.content.Context;
import android.content.res.ColorStateList;
import android.graphics.Typeface;
import android.graphics.drawable.Drawable;
import android.graphics.drawable.GradientDrawable;
import android.util.TypedValue;
import android.view.View;
import android.widget.Button;
import android.widget.ImageButton;
import android.widget.ImageView;

final class HttpProxyDialogControls {
    private final Context context;

    HttpProxyDialogControls(Context context) {
        this.context = context;
    }

    Button tabButton(String text) {
        Button button = new Button(context);
        button.setText(UiLanguage.tr(context, text));
        button.setTextSize(13f);
        button.setTypeface(Typeface.DEFAULT_BOLD);
        button.setAllCaps(false);
        button.setSingleLine(true);
        button.setMinHeight(0);
        button.setMinWidth(0);
        flattenButton(button);
        return button;
    }

    void styleTab(Button button, boolean selected) {
        button.setSelected(selected);
        button.setTextColor(textColors(selected ? UiPalette.ACCENT_STRONG : UiPalette.MUTED));
        int fill = selected ? UiPalette.ACCENT_SOFT : UiPalette.CONTROL;
        button.setBackground(interactiveRounded(
                fill,
                selected ? UiPalette.withAlpha(UiPalette.ACCENT, 138) : fill,
                UiPalette.ACCENT));
    }

    ImageButton iconButton(int icon, int color, String description) {
        ImageButton button = new ImageButton(context);
        button.setImageResource(icon);
        int tint = color == UiPalette.ACCENT ? UiPalette.ACCENT_STRONG : color;
        button.setImageTintList(textColors(tint));
        button.setContentDescription(description);
        button.setScaleType(ImageView.ScaleType.CENTER);
        button.setPadding(dp(8), dp(8), dp(8), dp(8));
        button.setMinimumHeight(0);
        button.setMinimumWidth(0);
        int fill = UiPalette.blend(tint, UiPalette.SURFACE, 0.08f);
        int stroke = UiPalette.blend(tint, UiPalette.BORDER, 0.28f);
        button.setBackground(interactiveRounded(fill, stroke, tint));
        flattenButton(button);
        return button;
    }

    private Drawable interactiveRounded(int fill, int stroke, int tint) {
        return UiPalette.interactiveBackground(fill, tint, color -> rounded(color, stroke));
    }

    private ColorStateList textColors(int color) {
        return new ColorStateList(
                new int[][]{{-android.R.attr.state_enabled}, {}},
                new int[]{UiPalette.withAlpha(color, 112), color});
    }

    private void flattenButton(View view) {
        if (view instanceof Button) {
            Button button = (Button) view;
            float oneSpPx = TypedValue.applyDimension(
                    TypedValue.COMPLEX_UNIT_SP,
                    1f,
                    context.getResources().getDisplayMetrics());
            int currentSizeSp = Math.max(8, Math.round(button.getTextSize() / oneSpPx));
            button.setSingleLine(true);
            button.setMaxLines(1);
            button.setEllipsize(null);
            button.setAutoSizeTextTypeUniformWithConfiguration(
                    Math.min(8, currentSizeSp),
                    currentSizeSp,
                    1,
                    TypedValue.COMPLEX_UNIT_SP);
        }
        view.setStateListAnimator(null);
        view.setElevation(0f);
        view.setTranslationZ(0f);
    }

    private GradientDrawable rounded(int fill, int stroke) {
        GradientDrawable drawable = new GradientDrawable();
        drawable.setColor(fill);
        drawable.setCornerRadius(dp(10));
        drawable.setStroke(dp(1), stroke);
        return drawable;
    }

    private int dp(int value) {
        return Math.round(value * context.getResources().getDisplayMetrics().density);
    }
}
