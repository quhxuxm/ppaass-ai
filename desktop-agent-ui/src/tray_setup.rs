use std::cell::RefCell;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use tray_icon::menu::accelerator::Accelerator;
use tray_icon::menu::{CheckMenuItem, Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, TrayIcon, TrayIconBuilder, TrayIconEvent};

use crate::runtime::AgentRuntime;
use crate::services::{AppServices, UiEvent};

const TRAY_ID: &str = "main";
const TRAY_SHOW_ID: &str = "show";
const TRAY_TUN_ID: &str = "tun-enabled";
const TRAY_EXIT_ID: &str = "exit";

static TRAY_AVAILABLE: AtomicBool = AtomicBool::new(false);

thread_local! {
    static TRAY_ICON: RefCell<Option<TrayIcon>> = const { RefCell::new(None) };
    static TUN_ITEM: RefCell<Option<CheckMenuItem>> = const { RefCell::new(None) };
}

pub fn tray_available() -> bool {
    TRAY_AVAILABLE.load(Ordering::SeqCst)
}

pub fn apply_tun_checked(enabled: bool) {
    TUN_ITEM.with(|slot| {
        if let Some(item) = slot.borrow().as_ref() {
            item.set_checked(enabled);
        }
    });
}

pub fn setup_system_tray(services: AppServices, runtime: Arc<AgentRuntime>) -> Result<(), String> {
    let image = image::load_from_memory(include_bytes!("../icons/tray-icon.png"))
        .map_err(|error| format!("解码托盘图标失败：{error}"))?
        .to_rgba8();
    let (width, height) = image.dimensions();
    let icon = Icon::from_rgba(image.into_raw(), width, height)
        .map_err(|error| format!("创建托盘图标失败：{error}"))?;

    let show = MenuItem::with_id(TRAY_SHOW_ID, "显示", true, None::<Accelerator>);
    let tun = CheckMenuItem::with_id(
        TRAY_TUN_ID,
        "启用 TUN 模式",
        true,
        false,
        None::<Accelerator>,
    );
    let separator = PredefinedMenuItem::separator();
    let exit = MenuItem::with_id(TRAY_EXIT_ID, "退出", true, None::<Accelerator>);
    let menu = Menu::new();
    menu.append_items(&[&show, &tun, &separator, &exit])
        .map_err(|error| format!("创建托盘菜单失败：{error}"))?;
    TUN_ITEM.with(|slot| *slot.borrow_mut() = Some(tun));

    let builder = TrayIconBuilder::new()
        .with_id(TRAY_ID)
        .with_menu(Box::new(menu))
        .with_tooltip("PPAASS Desktop Agent")
        .with_menu_on_left_click(cfg!(any(target_os = "macos", target_os = "linux")));
    #[cfg(target_os = "macos")]
    let builder = builder.with_icon_templated(icon);
    #[cfg(not(target_os = "macos"))]
    let builder = builder.with_icon(icon);
    let tray = builder
        .build()
        .map_err(|error| format!("创建系统托盘失败：{error}"))?;
    TRAY_ICON.with(|slot| *slot.borrow_mut() = Some(tray));

    let menu_services = services.clone();
    let menu_runtime = runtime.clone();
    MenuEvent::set_event_handler(Some(Arc::new(move |event: MenuEvent| {
        match event.id().as_ref() {
            TRAY_SHOW_ID => menu_services.emit(UiEvent::ShowWindow),
            TRAY_TUN_ID => {
                crate::tray::request_tun_toggle(menu_runtime.clone(), menu_services.clone())
            }
            TRAY_EXIT_ID => crate::tray::request_exit(menu_runtime.clone(), menu_services.clone()),
            _ => {}
        }
    })));

    let tun_services = services.clone();
    crate::tray::set_tun_checked_handler(move |enabled| {
        tun_services.emit(UiEvent::TrayTunState(enabled));
    });
    let restore_services = services.clone();
    crate::tray::set_restore_handler(move || {
        restore_services.emit(UiEvent::ShowWindow);
    });

    let click_services = services;
    TrayIconEvent::set_event_handler(Some(move |event: TrayIconEvent| {
        if cfg!(target_os = "macos") {
            return;
        }
        if let TrayIconEvent::Click {
            button: tray_icon::MouseButton::Left,
            button_state: tray_icon::MouseButtonState::Up,
            ..
        } = event
        {
            click_services.emit(UiEvent::ShowWindow);
        }
    }));

    apply_tun_checked(crate::tray::current_tun_enabled(&runtime));
    TRAY_AVAILABLE.store(true, Ordering::SeqCst);
    Ok(())
}
