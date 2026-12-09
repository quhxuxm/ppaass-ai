use super::*;

pub fn load_agent_config(
    _services: AppServices,
    runtime: Arc<AgentRuntime>,
    path: Option<String>,
) -> impl std::future::Future<Output = Result<LoadedAgentConfig, String>> + Send + 'static {
    crate::services::on_tokio(async move {
        let loaded = run_blocking("加载配置", move || {
            runtime.require_authenticated()?;
            load_agent_config_inner(&runtime, path)
        })
        .await?;
        sync_tray_tun_checked(loaded.summary.tun_enabled);
        Ok(loaded)
    })
}

pub fn save_agent_config(
    _services: AppServices,
    runtime: Arc<AgentRuntime>,
    path: String,
    raw: String,
) -> impl std::future::Future<Output = Result<LoadedAgentConfig, String>> + Send + 'static {
    crate::services::on_tokio(async move {
        let loaded = run_blocking("保存配置", move || {
            runtime.require_authenticated()?;
            save_agent_config_inner(&runtime, path, raw)
        })
        .await?;
        sync_tray_tun_checked(loaded.summary.tun_enabled);
        Ok(loaded)
    })
}

pub fn save_agent_config_summary(
    _services: AppServices,
    runtime: Arc<AgentRuntime>,
    path: String,
    summary: AgentConfigSummary,
) -> impl std::future::Future<Output = Result<LoadedAgentConfig, String>> + Send + 'static {
    crate::services::on_tokio(async move {
        let loaded = run_blocking("保存结构化配置", move || {
            save_agent_config_summary_inner(&runtime, path, summary)
        })
        .await?;
        sync_tray_tun_checked(loaded.summary.tun_enabled);
        Ok(loaded)
    })
}

pub fn load_default_agent_config(
    services: AppServices,
    runtime: Arc<AgentRuntime>,
    path: Option<String>,
) -> impl std::future::Future<Output = Result<LoadedAgentConfig, String>> + Send + 'static {
    crate::services::on_tokio(async move {
        let paths = services.paths().clone();
        run_blocking("加载默认配置", move || {
            let session = runtime.require_authenticated_session()?;
            prepare_config_for_account(
                load_default_config(&paths, path.as_deref())?,
                &session.account,
            )
        })
        .await
    })
}

pub fn get_agent_state(
    runtime: Arc<AgentRuntime>,
) -> impl std::future::Future<Output = Result<AgentState, String>> + Send + 'static {
    crate::services::on_tokio(async move {
        run_blocking("读取 Agent 状态", move || {
            runtime.require_authenticated()?;
            get_agent_state_inner(&runtime)
        })
        .await
    })
}

pub fn start_agent(
    runtime: Arc<AgentRuntime>,
    config_path: String,
) -> impl std::future::Future<Output = Result<AgentState, String>> + Send + 'static {
    crate::services::on_tokio(async move {
        run_blocking("启动 Agent", move || {
            let session = runtime.require_authenticated_session()?;
            let config_path = current_ui_config_path(&runtime)
                .unwrap_or_else(|| make_absolute_path(Path::new(&config_path)));
            let (candidate, _) = enforce_config_path_for_account(&config_path, &session.account)?;
            validate_config_candidate_against_trusted_baseline(
                &runtime,
                &session.account,
                &candidate,
            )?;
            let loaded = apply_managed_credentials_to_config(
                &config_path,
                &session.account.username,
                &session.private_key_path,
            )?;
            remember_trusted_ui_config(&runtime, &loaded)?;
            start_agent_command(&runtime, loaded.path)
        })
        .await
    })
}

pub fn stop_agent(
    runtime: Arc<AgentRuntime>,
) -> impl std::future::Future<Output = Result<AgentState, String>> + Send + 'static {
    crate::services::on_tokio(async move {
        run_blocking("停止 Agent", move || stop_agent_inner_command(&runtime)).await
    })
}
