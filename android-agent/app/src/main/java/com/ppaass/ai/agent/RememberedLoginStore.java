package com.ppaass.ai.agent;

import android.content.Context;
import android.content.SharedPreferences;

import java.io.IOException;

final class RememberedLoginStore {
    private static final String PREFERENCES_NAME = "ppaass_agent_login";
    private static final String PREF_USERNAME = "username";
    private static final String PREF_PASSWORD = "password";
    private static final String PREF_REGISTRY_URL = "proxy_registry_url";

    private RememberedLoginStore() {
    }

    static String registryUrl(Context context) throws IOException {
        String saved = preferences(context).getString(PREF_REGISTRY_URL, "");
        return saved == null || saved.isEmpty() ? AgentAuthConfig.bundledRegistryUrl(context) : saved;
    }

    static Login load(Context context, String registryUrl) {
        SharedPreferences preferences = preferences(context);
        if (registryUrl.isEmpty()
                || !registryUrl.equals(preferences.getString(PREF_REGISTRY_URL, registryUrl))) {
            return null;
        }
        String username = preferences.getString(PREF_USERNAME, "");
        String password = preferences.getString(PREF_PASSWORD, "");
        if (username == null || username.trim().isEmpty()
                || password == null || password.length() < 8) {
            return null;
        }
        return new Login(username, password);
    }

    static boolean save(Context context, String registryUrl, String username, String password,
                        boolean rememberLogin) {
        SharedPreferences.Editor editor = preferences(context).edit()
                .putString(PREF_REGISTRY_URL, registryUrl);
        if (rememberLogin) {
            editor.putString(PREF_USERNAME, username.trim()).putString(PREF_PASSWORD, password);
        } else {
            editor.remove(PREF_USERNAME).remove(PREF_PASSWORD);
        }
        return editor.commit();
    }

    static boolean clear(Context context) {
        return preferences(context).edit()
                .remove(PREF_USERNAME)
                .remove(PREF_PASSWORD)
                .commit();
    }

    private static SharedPreferences preferences(Context context) {
        return context.getSharedPreferences(PREFERENCES_NAME, Context.MODE_PRIVATE);
    }

    static final class Login {
        final String username;
        final String password;

        Login(String username, String password) {
            this.username = username;
            this.password = password;
        }
    }
}
