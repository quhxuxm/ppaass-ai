package com.ppaass.ai.agent;

import android.Manifest;
import android.content.pm.PackageManager;
import android.os.Build;

abstract class MainActivityAdminNotifications extends MainActivityPacketCapture {
    static final int ADMIN_NOTIFICATION_PERMISSION_REQUEST = 1004;
    private static final String PREF_NOTIFICATION_PERMISSION_ASKED =
            "admin_key_request_notification_permission_asked";

    protected void maybeRequestAdminNotificationPermission() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU
                || !activityResumed
                || !AgentAuthSession.isAdmin(this)
                || AgentAdminRequestStore.pendingCount(this) < 1
                || checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)
                == PackageManager.PERMISSION_GRANTED
                || prefs.getBoolean(PREF_NOTIFICATION_PERMISSION_ASKED, false)) {
            return;
        }
        prefs.edit()
                .putBoolean(PREF_NOTIFICATION_PERMISSION_ASKED, true)
                .apply();
        requestPermissions(
                new String[]{Manifest.permission.POST_NOTIFICATIONS},
                ADMIN_NOTIFICATION_PERMISSION_REQUEST);
    }

    protected void onAdminNotificationPermissionResult(int[] grantResults) {
        if (grantResults.length > 0
                && grantResults[0] == PackageManager.PERMISSION_GRANTED) {
            AgentAdminRequestNotifier.update(
                    this,
                    AgentAdminRequestStore.pendingCount(this),
                    false);
        }
    }
}
