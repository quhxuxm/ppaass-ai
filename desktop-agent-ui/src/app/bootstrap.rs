use gpui::{px, AppContext as _};

use super::*;

pub fn run() {
    #[cfg(target_os = "macos")]
    {
        if std::env::args().any(|arg| arg == TUN_HELPER_SERVICE_ARG) {
            if let Err(err) = run_macos_tun_helper_service_from_args() {
                eprintln!("{err}");
                std::process::exit(1);
            }
            return;
        }
    }

    #[cfg(windows)]
    {
        if std::env::args().any(|arg| arg == INSTALL_SERVICE_ARG) {
            if let Err(err) =
                service_config_root_from_args().and_then(install_and_start_windows_service)
            {
                eprintln!("{err}");
                std::process::exit(1);
            }
            return;
        }
        if std::env::args().any(|arg| arg == SERVICE_ARG) {
            if let Err(err) = service_config_root_from_args().and_then(run_windows_service) {
                eprintln!("{err}");
                std::process::exit(1);
            }
            return;
        }
    }

    let paths = match crate::services::AppPaths::install() {
        Ok(paths) => paths.clone(),
        Err(error) => {
            eprintln!("初始化应用数据目录失败：{error}");
            std::process::exit(1);
        }
    };

    let runtime = Arc::new(AgentRuntime::new());
    runtime.logs.install_tracing();

    let tokio_runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("创建异步运行时失败：{error}");
            std::process::exit(1);
        }
    };
    let (events_sender, events_receiver) = tokio::sync::mpsc::unbounded_channel();
    let services = AppServices::new(paths, events_sender, tokio_runtime.handle().clone());
    if !crate::single_instance::claim_primary(&services) {
        return;
    }

    if let Err(error) = install_bundled_agent_assets(services.paths(), &runtime.logs) {
        eprintln!("{error}");
        std::process::exit(1);
    }
    if let Err(error) = restore_agent_login_on_startup(&services, &runtime) {
        let message = format!("恢复 Agent 长期登录状态失败：{error}；旧会话不再兼容，请重新登录");
        runtime.logs.push(message.clone());
        let _ = runtime.set_permission_sync_error(Some(message));
        if let Err(stop_error) = stop_agent_inner_command(&runtime) {
            runtime
                .logs
                .push(format!("停止旧 Agent 失败：{stop_error}"));
        }
    }
    start_agent_server_events(services.clone(), runtime.clone());
    start_verified_proxy_auth_status_listener(services.clone(), runtime.clone());
    #[cfg(windows)]
    start_windows_service_auth_failure_listener(services.clone(), runtime.clone());
    #[cfg(target_os = "macos")]
    check_macos_tun_helper_on_startup(&runtime.logs);

    let application_services = services.clone();
    let application_runtime = runtime.clone();
    let tray_services = services.clone();
    let tray_runtime = runtime.clone();
    let exit_services = services.clone();
    let exit_runtime = runtime.clone();
    gpui::Application::with_platform(gpui_platform::current_platform(false))
        .with_assets(gpuikit::assets())
        .run(move |cx| {
            gpuikit::init(cx);
            cx.set_app_identity("com.ppaass.agent", "PPAASS Desktop Agent");
            let bounds = gpui::Bounds::centered(None, gpui::size(px(1180.0), px(760.0)), cx);
            cx.open_window(
                gpui::WindowOptions {
                    window_bounds: Some(gpui::WindowBounds::Windowed(bounds)),
                    titlebar: Some(gpui::TitlebarOptions {
                        title: Some("PPAASS Desktop Agent".into()),
                        ..Default::default()
                    }),
                    window_min_size: Some(gpui::size(px(960.0), px(640.0))),
                    ..Default::default()
                },
                |window, cx| {
                    let view = cx.new(|cx| {
                        crate::ui::root::RootView::new(
                            application_services,
                            application_runtime,
                            events_receiver,
                            cx,
                        )
                    });
                    cx.activate(true);
                    window.on_window_should_close(cx, move |window, _| {
                        if cfg!(any(target_os = "macos", target_os = "windows"))
                            && crate::tray_setup::tray_available()
                        {
                            window.minimize_window();
                            return false;
                        }
                        crate::tray::request_exit(exit_runtime.clone(), exit_services.clone());
                        false
                    });
                    cx.spawn(async move |cx: &mut gpui::AsyncApp| {
                        cx.background_executor()
                            .timer(std::time::Duration::from_millis(300))
                            .await;
                        if let Err(error) =
                            crate::tray_setup::setup_system_tray(tray_services, tray_runtime)
                        {
                            eprintln!("{error}；可继续使用主窗口");
                        }
                    })
                    .detach();
                    view
                },
            )
            .expect("创建主窗口失败");
        });
}
