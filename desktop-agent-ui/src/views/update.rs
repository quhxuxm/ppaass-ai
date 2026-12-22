use crate::reactive::prelude::*;

use crate::components::icon::icon;
use crate::components::ui::toggle;
use crate::desktop;
use crate::formatters::{format_bytes, format_timestamp};
use crate::models::AgentUpdatePhase;
use crate::state::expect_state;

fn phase_summary(phase: AgentUpdatePhase, latest: Option<&str>) -> String {
    match phase {
        AgentUpdatePhase::Idle => "尚未检查更新".to_string(),
        AgentUpdatePhase::Checking => "正在检查更新…".to_string(),
        AgentUpdatePhase::UpToDate => "当前已是最新版本".to_string(),
        AgentUpdatePhase::Available => match latest {
            Some(version) => format!("发现新版本 v{version}"),
            None => "发现新版本".to_string(),
        },
        AgentUpdatePhase::Downloading => "正在下载更新…".to_string(),
        AgentUpdatePhase::Installing => "正在安装更新…".to_string(),
        AgentUpdatePhase::Failed => "上次检查或安装失败".to_string(),
    }
}

fn phase_class(phase: AgentUpdatePhase) -> &'static str {
    match phase {
        AgentUpdatePhase::Failed => "failed",
        AgentUpdatePhase::Available => "available",
        AgentUpdatePhase::Checking
        | AgentUpdatePhase::Downloading
        | AgentUpdatePhase::Installing => "busy",
        AgentUpdatePhase::Idle | AgentUpdatePhase::UpToDate => "idle",
    }
}

fn operation_active(state: crate::state::AppState) -> bool {
    state.update_busy.get()
        || matches!(
            state.update_status.get().phase,
            AgentUpdatePhase::Checking
                | AgentUpdatePhase::Downloading
                | AgentUpdatePhase::Installing
        )
}

pub fn update_banner() -> Element {
    let state = expect_state();
    let status = state.update_status.get();
    let phase = status.phase;
    let latest = status.latest_version.clone().unwrap_or_default();
    let dismissed = state.update_dismissed_version.get();
    let visible = match phase {
        AgentUpdatePhase::Available => dismissed.as_deref() != Some(latest.as_str()),
        AgentUpdatePhase::Downloading | AgentUpdatePhase::Installing => true,
        _ => false,
    };
    if !visible {
        return rsx! {};
    }

    let current = status.current_version.clone();
    let auto_install = state.update_auto_install.get();
    let notes = status
        .notes
        .clone()
        .filter(|notes| !notes.trim().is_empty());
    let title = match phase {
        AgentUpdatePhase::Downloading => format!("正在下载 v{latest}"),
        AgentUpdatePhase::Installing => format!("正在安装 v{latest}"),
        _ => format!("发现新版本 v{latest}"),
    };
    let subtitle = match phase {
        AgentUpdatePhase::Available if auto_install => {
            "代理停止且配置已保存时会自动安装并重启应用，也可立即更新。"
        }
        AgentUpdatePhase::Available => "安装前会停止代理并重启应用，当前配置与登录状态会保留。",
        AgentUpdatePhase::Downloading => "下载完成后将停止代理并安装更新。",
        _ => "正在替换应用文件，完成后将自动重启。",
    };
    let percent = match (status.downloaded_bytes, status.total_bytes) {
        (downloaded, Some(total)) if total > 0 => {
            ((downloaded.min(total) as f64 / total as f64) * 100.0).round() as u32
        }
        _ => 0,
    };
    let progress_text = match phase {
        AgentUpdatePhase::Downloading => match status.total_bytes {
            Some(total) => format!(
                "{} / {} · {percent}%",
                format_bytes(status.downloaded_bytes),
                format_bytes(total)
            ),
            None => format!("已下载 {}", format_bytes(status.downloaded_bytes)),
        },
        AgentUpdatePhase::Installing => "正在安装，应用即将重启".to_string(),
        _ => String::new(),
    };
    let indeterminate = phase == AgentUpdatePhase::Downloading && status.total_bytes.is_none();
    let progress_style = if indeterminate {
        styles([("width", Some("35%".to_string()))])
    } else {
        styles([("width", Some(format!("{percent}%")))])
    };
    let busy = state.update_busy.get();
    let install = move |_| desktop::start_install(state, false);
    let dismissed_version = latest.clone();
    let later = move |_| desktop::dismiss_update(state, dismissed_version.clone());

    rsx! {
        section { class: "update-banner", "aria-live": "polite",
            div { class: "update-banner-icon",
                {
                    icon(
                        if matches!(phase, AgentUpdatePhase::Downloading | AgentUpdatePhase::Installing) {
                            "loader"
                        } else {
                            "package"
                        },
                        if matches!(phase, AgentUpdatePhase::Downloading | AgentUpdatePhase::Installing) {
                            "app-icon-spin"
                        } else {
                            ""
                        },
                    )
                }
            }
            div { class: "update-banner-copy",
                div { class: "update-banner-title",
                    strong { {title} }
                    span { {format!("v{current} → v{latest}")} }
                }
                p { {subtitle} }
                if let Some(notes) = notes {
                    p { class: "update-banner-notes", {notes} }
                }
                if matches!(phase, AgentUpdatePhase::Downloading | AgentUpdatePhase::Installing) {
                    div { class: "update-progress",
                        div { class: "update-progress-track",
                            div {
                                class: classes(
                                    "update-progress-bar",
                                    &[("indeterminate", indeterminate)],
                                ),
                                style: progress_style,
                            }
                        }
                        span { class: "update-progress-text", {progress_text} }
                    }
                }
            }
            if phase == AgentUpdatePhase::Available {
                div { class: "update-banner-actions",
                    button {
                        class: "p-button",
                        disabled: busy,
                        onclick: move |event: MouseEvent| (install)(event.data().as_web_event()),
                        {icon("package", "p-button-icon")}
                        span { "立即更新" }
                    }
                    button {
                        class: "p-button p-button-text p-button-secondary",
                        onclick: move |event: MouseEvent| (later)(event.data().as_web_event()),
                        "稍后"
                    }
                }
            }
        }
    }
}

pub fn update_section() -> Element {
    let state = expect_state();
    let status = state.update_status.get();
    let phase = status.phase;
    let latest = status.latest_version.clone();
    let busy = operation_active(state);
    let checking = phase == AgentUpdatePhase::Checking;
    let summary = phase_summary(phase, latest.as_deref());
    let dot_class = phase_class(phase);
    let check = move |_| desktop::start_check(state, true);
    let install = move |_| desktop::start_install(state, false);
    let install_label = latest
        .as_deref()
        .map(|version| format!("安装 v{version}"))
        .unwrap_or_else(|| "安装更新".to_string());

    rsx! {
        section { class: "topbar-more-section topbar-update-section",
            div { class: "topbar-more-heading",
                div {
                    strong { "软件更新" }
                    span { {summary} }
                }
                i { class: dot_class }
            }
            dl { class: "topbar-runtime-facts",
                div {
                    dt { "当前版本" }
                    dd { {format!("v{}", status.current_version)} }
                }
                if let Some(latest) = latest.clone() {
                    div {
                        dt { "最新版本" }
                        dd { {format!("v{latest}")} }
                    }
                }
                if let Some(checked_at) = status.checked_at {
                    div {
                        dt { "上次检查" }
                        dd { {format_timestamp(checked_at as u128)} }
                    }
                }
            }
            if let Some(error) = status.error.clone() {
                p { class: "update-panel-error", {error} }
            }
            div { class: "topbar-update-actions",
                button {
                    class: "p-button p-button-outlined",
                    disabled: busy,
                    onclick: move |event: MouseEvent| (check)(event.data().as_web_event()),
                    {
                        icon(
                            if checking { "loader" } else { "refresh" },
                            if checking {
                                "p-button-icon app-icon-spin"
                            } else {
                                "p-button-icon"
                            },
                        )
                    }
                    span { {if checking { "检查中" } else { "检查更新" }} }
                }
                if phase == AgentUpdatePhase::Available {
                    button {
                        class: "p-button",
                        disabled: busy,
                        onclick: move |event: MouseEvent| (install)(event.data().as_web_event()),
                        {icon("package", "p-button-icon")}
                        span { {install_label} }
                    }
                }
            }
            div { class: "update-auto-install",
                div {
                    strong { "自动安装更新" }
                    span { "代理停止时自动安装并重启" }
                }
                {
                    toggle(
                        "自动安装更新",
                        move || state.update_auto_install.get(),
                        Callback::new(move |enabled: bool| desktop::set_auto_install(state, enabled)),
                        move || {
                            state.update_busy.get()
                                || matches!(
                                    state.update_status.get().phase,
                                    AgentUpdatePhase::Downloading | AgentUpdatePhase::Installing
                                )
                        },
                    )
                }
            }
        }
    }
}
