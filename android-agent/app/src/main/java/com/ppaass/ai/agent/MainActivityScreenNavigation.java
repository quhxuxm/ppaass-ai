package com.ppaass.ai.agent;

import android.graphics.Typeface;
import android.view.MotionEvent;
import android.view.VelocityTracker;
import android.view.View;
import android.view.ViewConfiguration;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.FrameLayout;
import android.widget.LinearLayout;

abstract class MainActivityScreenNavigation extends MainActivityControls {
    protected LinearLayout screenTabBar() {
        LinearLayout row = horizontalRow();
        row.setPadding(dp(4), dp(4), dp(4), dp(4));
        row.setBackground(rounded(COLOR_SURFACE, COLOR_BORDER));
        row.setStateListAnimator(null);
        return row;
    }

    protected FrameLayout screenPageHost(LinearLayout root) {
        FrameLayout host = new FrameLayout(this);
        host.setClipChildren(false);
        host.setClipToPadding(false);
        LinearLayout.LayoutParams params = matchWrap();
        params.setMargins(0, dp(14), 0, 0);
        root.addView(host, params);
        screenPageHost = host;
        return host;
    }

    protected LinearLayout screenPage(FrameLayout host) {
        LinearLayout page = new LinearLayout(this);
        page.setOrientation(LinearLayout.VERTICAL);
        page.setVisibility(View.GONE);
        page.setAlpha(0f);
        FrameLayout.LayoutParams params = new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT);
        host.addView(page, params);
        screenPages.add(page);
        return page;
    }

    protected void addScreenTab(LinearLayout tabBar, String title, View page) {
        Button button = new Button(this);
        button.setText(tr(title));
        button.setTextSize(14f);
        button.setTypeface(Typeface.DEFAULT_BOLD);
        button.setAllCaps(false);
        button.setSingleLine(true);
        button.setMinHeight(0);
        button.setMinWidth(0);
        button.setPadding(dp(8), 0, dp(8), 0);
        flattenButton(button);
        int index = screenTabButtons.size();
        button.setOnClickListener(view -> selectScreen(index));
        screenTabButtons.add(button);

        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(0, dp(44), 1f);
        if (index > 0) {
            params.setMargins(dp(4), 0, 0, 0);
        }
        tabBar.addView(button, params);

        if (!screenPages.contains(page)) {
            screenPages.add(page);
        }
    }

    protected void selectScreen(int selectedIndex) {
        if (screenPages.isEmpty()) {
            selectedScreenIndex = 0;
            return;
        }
        int boundedIndex = Math.max(0, Math.min(selectedIndex, screenPages.size() - 1));
        int previousIndex = Math.max(0, Math.min(selectedScreenIndex, screenPages.size() - 1));
        View previousPage = screenPages.get(previousIndex);
        boolean firstSelection = previousPage.getVisibility() != View.VISIBLE
                || screenPageHost == null
                || screenPageHost.getWidth() == 0;

        if (boundedIndex == previousIndex && !firstSelection) {
            updateScreenTabs(boundedIndex);
            return;
        }

        selectedScreenIndex = boundedIndex;
        updateScreenTabs(boundedIndex);
        if (firstSelection) {
            showScreenWithoutAnimation(boundedIndex);
            return;
        }
        animateScreenSwitch(previousIndex, boundedIndex);
    }

    private void updateScreenTabs(int selectedIndex) {
        for (int i = 0; i < screenTabButtons.size(); i++) {
            Button button = screenTabButtons.get(i);
            boolean selected = i == selectedIndex;
            button.setSelected(selected);
            button.setTextColor(interactiveTextColors(
                    selected ? COLOR_ACCENT_DARK : COLOR_MUTED,
                    COLOR_ACCENT_DARK));
            button.setBackground(selected
                    ? interactiveRounded(
                            COLOR_ACCENT_SOFT,
                            alphaColor(COLOR_ACCENT, 138),
                            COLOR_ACCENT)
                    : interactiveRounded(
                            COLOR_CONTROL,
                            COLOR_CONTROL,
                            COLOR_ACCENT));
        }
    }

    private void showScreenWithoutAnimation(int selectedIndex) {
        cancelScreenAnimations();
        for (int i = 0; i < screenPages.size(); i++) {
            View page = screenPages.get(i);
            boolean selected = i == selectedIndex;
            page.setVisibility(selected ? View.VISIBLE : View.GONE);
            page.setAlpha(selected ? 1f : 0f);
            page.setTranslationX(0f);
        }
    }

    private void animateScreenSwitch(int fromIndex, int toIndex) {
        cancelScreenAnimations();

        View fromPage = screenPages.get(fromIndex);
        View toPage = screenPages.get(toIndex);
        int direction = toIndex > fromIndex ? 1 : -1;
        int width = Math.max(
                screenPageHost == null ? 0 : screenPageHost.getWidth(),
                getResources().getDisplayMetrics().widthPixels);
        float incomingOffset = width * 0.06f * direction;
        float outgoingOffset = width * -0.04f * direction;
        long duration = 160L;

        screenSwitchAnimating = true;
        toPage.setVisibility(View.VISIBLE);
        toPage.setAlpha(0f);
        toPage.setTranslationX(incomingOffset);
        fromPage.setVisibility(View.VISIBLE);
        fromPage.setAlpha(1f);
        fromPage.setTranslationX(0f);

        android.view.animation.Interpolator interpolator =
                new android.view.animation.DecelerateInterpolator(1.6f);
        fromPage.animate()
                .translationX(outgoingOffset)
                .alpha(0f)
                .setDuration(duration)
                .setInterpolator(interpolator)
                .start();
        toPage.animate()
                .translationX(0f)
                .alpha(1f)
                .setDuration(duration)
                .setInterpolator(interpolator)
                .withEndAction(() -> finishScreenSwitch(toIndex))
                .start();
    }

    private void finishScreenSwitch(int selectedIndex) {
        for (int i = 0; i < screenPages.size(); i++) {
            View page = screenPages.get(i);
            boolean selected = i == selectedIndex;
            page.setVisibility(selected ? View.VISIBLE : View.GONE);
            page.setAlpha(selected ? 1f : 0f);
            page.setTranslationX(0f);
        }
        screenSwitchAnimating = false;
    }

    private void cancelScreenAnimations() {
        for (View page : screenPages) {
            page.animate().cancel();
        }
        screenSwitchAnimating = false;
    }

    protected void handleScreenSwipeEvent(MotionEvent event) {
        if (screenPages.size() < 2) {
            resetScreenSwipe();
            return;
        }

        int action = event.getActionMasked();
        if (action == MotionEvent.ACTION_DOWN) {
            resetScreenSwipe();
            screenSwipeTracking = true;
            screenSwipeStartX = event.getRawX();
            screenSwipeStartY = event.getRawY();
            screenSwipeVelocityTracker = VelocityTracker.obtain();
            screenSwipeVelocityTracker.addMovement(event);
            return;
        }

        if (!screenSwipeTracking) {
            return;
        }

        if (screenSwipeVelocityTracker != null) {
            screenSwipeVelocityTracker.addMovement(event);
        }

        if (action == MotionEvent.ACTION_MOVE) {
            float dx = event.getRawX() - screenSwipeStartX;
            float dy = event.getRawY() - screenSwipeStartY;
            int touchSlop = ViewConfiguration.get(this).getScaledTouchSlop();
            if (Math.abs(dy) > touchSlop && Math.abs(dy) > Math.abs(dx)) {
                resetScreenSwipe();
            }
            return;
        }

        if (action == MotionEvent.ACTION_UP) {
            maybeSelectScreenFromSwipe(
                    event.getRawX() - screenSwipeStartX,
                    event.getRawY() - screenSwipeStartY);
            resetScreenSwipe();
            return;
        }

        if (action == MotionEvent.ACTION_CANCEL) {
            resetScreenSwipe();
        }
    }

    private void maybeSelectScreenFromSwipe(float dx, float dy) {
        float absDx = Math.abs(dx);
        float absDy = Math.abs(dy);
        if (absDx <= absDy * 1.35f) {
            return;
        }

        float velocityX = 0f;
        if (screenSwipeVelocityTracker != null) {
            screenSwipeVelocityTracker.computeCurrentVelocity(1000);
            velocityX = screenSwipeVelocityTracker.getXVelocity();
        }

        boolean distanceSwipe = absDx >= dp(72);
        boolean flingSwipe = absDx >= dp(36) && Math.abs(velocityX) >= dp(420);
        if (!distanceSwipe && !flingSwipe) {
            return;
        }

        selectScreen(selectedScreenIndex + (dx < 0 ? 1 : -1));
    }

    private void resetScreenSwipe() {
        screenSwipeTracking = false;
        if (screenSwipeVelocityTracker != null) {
            screenSwipeVelocityTracker.recycle();
            screenSwipeVelocityTracker = null;
        }
    }
}
