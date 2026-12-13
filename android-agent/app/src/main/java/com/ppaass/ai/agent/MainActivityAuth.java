package com.ppaass.ai.agent;

import android.widget.Toast;

import java.io.IOException;

abstract class MainActivityAuth extends MainActivityLoginForm {
    private long authenticationAttempt;

    protected void showAgentEntry() {
        if (AgentAuthSession.isActive(this)) {
            loginUiVisible = false;
            buildUi();
        } else {
            AgentAuthenticationCoordinator.cancelAll();
            AgentAuthSession.clear();
            boolean credentialsCleared = ManagedCredentials.clear(this);
            buildLoginUi();
            if (!credentialsCleared) {
                showLoginError("无法完全清理旧的 Agent 私钥，请重试登录");
            }
        }
        UiLanguage.watch(this);
    }

    protected boolean hasAuthenticatedAgentSession() {
        return AgentAuthSession.isActive(this);
    }

    protected boolean isAgentAuthenticationInProgress() {
        return authenticationInProgress;
    }
    @Override
    protected void authenticate(
            String registryUrl, String username, String password, boolean rememberLogin) {
        long attempt = AgentAuthenticationCoordinator.begin();
        authenticationAttempt = attempt;
        setAuthenticationBusy(true);
        new Thread(() -> {
            try {
                AgentAuthClient.LoginResult result =
                        new AgentAuthClient(this, registryUrl).authenticate(username, password);
                boolean committed = AgentAuthenticationCoordinator.commitIfCurrent(
                        attempt,
                        () -> commitAuthenticatedResult(
                                result,
                                registryUrl,
                                username,
                                password,
                                rememberLogin));
                if (!committed) {
                    return;
                }

                runOnUiThread(() -> completeAuthenticationUi(attempt));
            } catch (AgentAuthClient.AuthException | IOException | RuntimeException error) {
                AgentAuthenticationCoordinator.cancel(attempt);
                runOnUiThread(() -> {
                    if (attempt != authenticationAttempt
                            || !AgentAuthenticationCoordinator.isLatest(attempt)
                            || isFinishing()
                            || isDestroyed()) {
                        return;
                    }
                    authenticationAttempt = 0;
                    setAuthenticationBusy(false);
                    String message = error instanceof RuntimeException
                            ? "登录或应用 Agent 凭据失败"
                            : error.getMessage();
                    showLoginError(message == null ? "登录或应用 Agent 凭据失败" : message);
                });
            }
        }, "ppaass-agent-auth").start();
    }

    private boolean isCurrentAuthenticationAttempt(long attempt) {
        return attempt == authenticationAttempt
                && AgentAuthenticationCoordinator.isLatest(attempt);
    }

    private void completeAuthenticationUi(long attempt) {
        if (!isCurrentAuthenticationAttempt(attempt)
                || isFinishing()
                || isDestroyed()) {
            return;
        }
        authenticationAttempt = 0;
        stopAgentsForCredentialReplacement();
        setAuthenticationBusy(false);
        loginUiVisible = false;
        buildUi();
        UiLanguage.watch(this);
        if (activityResumed) {
            startStatusRefresh();
        }
    }

    private void commitAuthenticatedResult(
            AgentAuthClient.LoginResult result,
            String registryUrl,
            String username,
            String password,
            boolean rememberLogin) throws IOException {
        try {
            ManagedCredentials.install(this, result, registryUrl);
            AgentAuthSession.authenticate(result);
            AgentAuthSession.applyVerifiedServerStatus(
                    this,
                    NativeAgent.AUTHENTICATION_VERIFIED_ACTIVE);
            AgentPermissionConfigEnforcer.enforce(this, false);
            if (!RememberedLoginStore.save(this, registryUrl, username, password, rememberLogin)) {
                throw new IOException("无法保存登录配置");
            }
            AgentProfileSyncManager.start(this);
        } catch (IOException | RuntimeException error) {
            AgentAuthSession.clear();
            boolean credentialsCleared = ManagedCredentials.clear(this);
            if (rememberLogin) {
                RememberedLoginStore.clear(this);
            }
            if (!credentialsCleared) {
                error.addSuppressed(new IOException("无法清理失败登录遗留的 Agent 私钥"));
            }
            throw error;
        }
    }

    @Override
    protected void logoutAgentAccount() {
        AgentAuthenticationCoordinator.cancelAll();
        AgentProfileSyncManager.stop();
        authenticationAttempt = 0;
        authenticationInProgress = false;
        stopAgentsForCredentialReplacement();
        prefs.edit()
                .putBoolean(PpaassHttpProxyService.PREF_ENABLED, false)
                .apply();
        AgentAuthSession.clear();
        boolean credentialsCleared = ManagedCredentials.clear(this);
        statusHandler.removeCallbacks(statusRefresh);
        buildLoginUi();
        if (!credentialsCleared) {
            showLoginError("无法完全删除 Agent 私钥；代理已停止，请重试登录以再次清理");
        }
        UiLanguage.watch(this);
        Toast.makeText(this, tr("已退出 Agent"), Toast.LENGTH_SHORT).show();
    }

    @Override
    protected void onAgentSessionInvalidated() {
        statusHandler.removeCallbacks(statusRefresh);
        AgentAuthenticationCoordinator.cancelAll();
        AgentProfileSyncManager.stop();
        authenticationAttempt = 0;
        authenticationInProgress = false;
        AgentAuthSession.clear();
        boolean credentialsCleared = ManagedCredentials.clear(this);
        stopAgentsForCredentialReplacement();
        if (loginUiVisible || isFinishing()) {
            if (!credentialsCleared && hasLoginErrorView()) {
                showLoginError("无法完全删除已失效的 Agent 私钥");
            }
            return;
        }
        buildLoginUi();
        if (!credentialsCleared) {
            showLoginError("无法完全删除已失效的 Agent 私钥");
        }
        UiLanguage.watch(this);
        Toast.makeText(
                this,
                tr("登录状态或代理凭据已过期，请重新登录"),
                Toast.LENGTH_LONG).show();
    }
    @Override
    protected void onDestroy() {
        AgentAuthenticationCoordinator.cancel(authenticationAttempt);
        authenticationAttempt = 0;
        super.onDestroy();
    }
}
