package com.ppaass.ai.agent;

import android.content.Intent;
import android.net.Uri;
import android.text.Editable;
import android.text.InputType;
import android.text.TextWatcher;
import android.text.method.PasswordTransformationMethod;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.inputmethod.EditorInfo;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import java.io.IOException;

abstract class MainActivityLoginForm extends MainActivityScreens {
    private EditText loginRegistry;
    private LinearLayout registryEditor;
    private Button changeRegistryButton;
    private String savedRegistryUrl;
    private EditText loginUsername;
    private EditText loginPassword;
    private CheckBox rememberCredentials;
    private Button loginButton;
    private Button registrationButton;
    private TextView loginError;
    protected boolean authenticationInProgress;
    protected boolean loginUiVisible;

    protected abstract void authenticate(
            String registryUrl, String username, String password, boolean rememberLogin);

    protected boolean hasLoginErrorView() {
        return loginError != null;
    }

    private String registryUrlFromForm() {
        String address = registryEditor.getVisibility() == View.VISIBLE
                ? loginRegistry.getText().toString() : savedRegistryUrl;
        return AgentAuthConfig.normalizeProxyRegistryUrl(address);
    }

    protected void buildLoginUi() {
        loginUiVisible = true;
        authenticationInProgress = false;
        editableControls.clear();

        ScrollView scroll = new ScrollView(this);
        scroll.setFillViewport(true);
        scroll.setClipToPadding(false);
        scroll.setBackground(appBackground());

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setGravity(Gravity.CENTER_VERTICAL);
        int horizontalPadding = dp(20);
        int topPadding = dp(24);
        int bottomPadding = dp(24);
        root.setPadding(
                horizontalPadding,
                topPadding + systemBarInsetFallback("status_bar_height"),
                horizontalPadding,
                bottomPadding + systemBarInsetFallback("navigation_bar_height"));
        applySystemBarPadding(
                root,
                horizontalPadding,
                topPadding,
                horizontalPadding,
                bottomPadding);
        scroll.addView(root, new ScrollView.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT));

        LinearLayout card = panel(root);
        card.setPadding(dp(22), dp(24), dp(22), dp(24));
        card.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS);

        TextView brand = titleText("PPAASS Android Agent", 14f);
        brand.setTextColor(COLOR_ACCENT);
        card.addView(brand, matchWrap());

        TextView title = titleText("连接你的代理账户", 25f);
        LinearLayout.LayoutParams titleParams = matchWrap();
        titleParams.setMargins(0, dp(12), 0, 0);
        card.addView(title, titleParams);

        TextView subtitle = mutedText(
                "登录后自动下载并应用当前账户获批的代理凭据。",
                14f);
        LinearLayout.LayoutParams subtitleParams = matchWrap();
        subtitleParams.setMargins(0, dp(6), 0, dp(8));
        card.addView(subtitle, subtitleParams);

        try {
            savedRegistryUrl = RememberedLoginStore.registryUrl(this);
        } catch (IOException error) {
            savedRegistryUrl = "";
        }

        RememberedLoginStore.Login remembered = RememberedLoginStore.load(this, savedRegistryUrl);
        loginUsername = loginField(
                card,
                "用户名",
                remembered == null ? "" : remembered.username,
                false);
        loginUsername.setHint(tr("输入 Proxy Registry 用户名"));
        loginUsername.setImeOptions(EditorInfo.IME_ACTION_NEXT);

        loginPassword = loginField(
                card,
                "密码",
                remembered == null ? "" : remembered.password,
                true);
        loginPassword.setHint(tr("至少 8 位"));
        loginPassword.setImeOptions(EditorInfo.IME_ACTION_DONE);
        loginPassword.setOnEditorActionListener((view, actionId, event) -> {
            if (actionId == EditorInfo.IME_ACTION_DONE) {
                authenticateFromForm();
                return true;
            }
            return false;
        });

        rememberCredentials = new CheckBox(this);
        rememberCredentials.setText(tr("记住用户名和密码"));
        rememberCredentials.setTextColor(COLOR_TEXT);
        rememberCredentials.setTextSize(14f);
        rememberCredentials.setChecked(remembered != null);
        rememberCredentials.setOnClickListener(view -> {
            if (!rememberCredentials.isChecked() && !RememberedLoginStore.clear(this)) {
                showLoginError("无法清除已记住的登录信息");
            }
        });
        LinearLayout.LayoutParams rememberParams = matchWrap();
        rememberParams.setMargins(0, dp(10), 0, 0);
        card.addView(rememberCredentials, rememberParams);
        addRegistryEditor(card, remembered);

        loginError = mutedText("", 13f);
        loginError.setTextColor(COLOR_ACTION_STOP);
        loginError.setVisibility(View.GONE);
        loginError.setGravity(Gravity.START);
        LinearLayout.LayoutParams errorParams = matchWrap();
        errorParams.setMargins(0, dp(10), 0, 0);
        card.addView(loginError, errorParams);

        loginButton = actionButton("登录并配置 Agent", COLOR_ACTION_START);
        loginButton.setOnClickListener(view -> authenticateFromForm());
        LinearLayout.LayoutParams loginParams = matchWrap();
        loginParams.height = dp(50);
        loginParams.setMargins(0, dp(16), 0, 0);
        card.addView(loginButton, loginParams);

        registrationButton = secondaryButton("注册和账户管理");
        registrationButton.setOnClickListener(view -> openRegistrationPage());
        LinearLayout.LayoutParams registrationParams = matchWrap();
        registrationParams.height = dp(48);
        registrationParams.setMargins(0, dp(10), 0, 0);
        card.addView(registrationButton, registrationParams);

        TextView securityNote = mutedText(
                "私钥会从 Proxy Registry 自动下载到应用私有目录，不会显示在界面中。",
                12.5f);
        securityNote.setGravity(Gravity.CENTER);
        LinearLayout.LayoutParams noteParams = matchWrap();
        noteParams.setMargins(0, dp(16), 0, 0);
        card.addView(securityNote, noteParams);

        setContentView(scroll);
        loginUsername.requestFocus();
        root.requestApplyInsets();
    }

    private void addRegistryEditor(LinearLayout card, RememberedLoginStore.Login remembered) {
        changeRegistryButton = secondaryButton(changeRegistryLabel());
        changeRegistryButton.setOnClickListener(view -> toggleRegistryEditor());
        LinearLayout.LayoutParams toggleParams = matchWrap();
        toggleParams.setMargins(0, dp(6), 0, 0);
        card.addView(changeRegistryButton, toggleParams);

        registryEditor = new LinearLayout(this);
        registryEditor.setOrientation(LinearLayout.VERTICAL);
        registryEditor.setVisibility(View.GONE);
        card.addView(registryEditor, matchWrap());
        loginRegistry = loginField(registryEditor, "Proxy Registry URL", "", false);
        loginRegistry.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI);
        loginRegistry.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
        loginRegistry.setImeOptions(EditorInfo.IME_ACTION_DONE);
        loginRegistry.addTextChangedListener(new TextWatcher() {
            private boolean prefilled = remembered != null;

            @Override
            public void beforeTextChanged(CharSequence text, int start, int count, int after) {
            }

            @Override
            public void onTextChanged(CharSequence text, int start, int before, int count) {
                if (prefilled && registryEditor.getVisibility() == View.VISIBLE
                        && !text.toString().equals(savedRegistryUrl)) {
                    prefilled = false;
                    if (loginPassword.getText().toString().equals(remembered.password)) {
                        loginUsername.setText("");
                        loginPassword.setText("");
                        rememberCredentials.setChecked(false);
                    }
                }
            }

            @Override
            public void afterTextChanged(Editable text) {
            }
        });
    }

    private String changeRegistryLabel() {
        return UiLanguage.languageIndex(this) == 1 ? "Change Registry URL" : "更改 Registry 地址";
    }

    private void toggleRegistryEditor() {
        boolean opening = registryEditor.getVisibility() == View.GONE;
        registryEditor.setVisibility(opening ? View.VISIBLE : View.GONE);
        changeRegistryButton.setText(opening ? tr("取消") : changeRegistryLabel());
        loginError.setVisibility(View.GONE);
        if (opening) {
            loginRegistry.requestFocus();
        } else {
            loginRegistry.setText("");
            loginUsername.requestFocus();
        }
    }

    private EditText loginField(
            LinearLayout root,
            String title,
            String value,
            boolean password) {
        root.addView(controlLabel(title), labelParams());
        EditText field = new EditText(this);
        field.setText(value);
        field.setSingleLine(true);
        field.setTextSize(16f);
        field.setTextColor(COLOR_TEXT);
        field.setHintTextColor(COLOR_MUTED);
        field.setPadding(dp(12), 0, dp(12), 0);
        field.setMinHeight(dp(48));
        field.setInputType(password
                ? InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD
                : InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_NORMAL);
        if (password) {
            field.setTransformationMethod(PasswordTransformationMethod.getInstance());
        }
        styleInput(field);
        root.addView(field, matchWrap());
        return field;
    }

    private void authenticateFromForm() {
        if (authenticationInProgress) {
            return;
        }
        String username = loginUsername.getText().toString().trim();
        String password = loginPassword.getText().toString();
        boolean rememberLogin = rememberCredentials.isChecked();
        if (username.isEmpty()) {
            showLoginError("请输入用户名");
            return;
        }
        if (password.length() < 8) {
            showLoginError("密码至少需要 8 位");
            return;
        }
        final String registryUrl;
        try {
            registryUrl = registryUrlFromForm();
        } catch (IllegalArgumentException error) {
            showLoginError("Proxy Registry 地址格式无效");
            return;
        }

        authenticate(registryUrl, username, password, rememberLogin);
    }

    protected void setAuthenticationBusy(boolean busy) {
        authenticationInProgress = busy;
        loginRegistry.setEnabled(!busy);
        changeRegistryButton.setEnabled(!busy);
        loginUsername.setEnabled(!busy);
        loginPassword.setEnabled(!busy);
        rememberCredentials.setEnabled(!busy);
        registrationButton.setEnabled(!busy);
        loginButton.setEnabled(!busy);
        loginButton.setText(tr(busy ? "正在登录" : "登录并配置 Agent"));
        if (busy) {
            loginError.setVisibility(View.GONE);
        }
    }

    protected void showLoginError(String message) {
        loginError.setText(tr(message));
        loginError.setVisibility(View.VISIBLE);
    }

    private void openRegistrationPage() {
        try {
            Intent intent = new Intent(
                    Intent.ACTION_VIEW,
                    Uri.parse(registryUrlFromForm() + "/"));
            startActivity(intent);
        } catch (IllegalArgumentException error) {
            showLoginError("Proxy Registry 地址格式无效");
        } catch (RuntimeException error) {
            showLoginError("无法打开注册和账户管理页面");
        }
    }

}
