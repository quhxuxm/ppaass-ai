use gpui::Context;

use super::i18n::{tr, Locale};
use super::settings::{load, save, UiSettings};
use super::theme::{apply_theme, is_color_theme, resolve_color_theme, COLOR_THEMES};
use crate::services::AppServices;

pub struct Preferences {
    services: AppServices,
    settings: UiSettings,
    locale: Locale,
}

impl Preferences {
    pub fn new(services: AppServices, cx: &mut Context<Self>) -> Self {
        let mut settings = load(services.paths());
        let locale = Locale::from_code(settings.locale.as_deref().unwrap_or_default());
        let theme_value = settings
            .color_theme
            .clone()
            .filter(|value| is_color_theme(value))
            .unwrap_or_else(|| COLOR_THEMES[0].value.to_string());
        settings.color_theme = Some(theme_value.clone());
        apply_theme(&theme_value, cx);
        Self {
            services,
            settings,
            locale,
        }
    }

    pub fn locale(&self) -> Locale {
        self.locale
    }

    pub fn text(&self, source: &str) -> String {
        tr(self.locale, source).to_string()
    }

    pub fn theme_value(&self) -> &str {
        self.settings.color_theme.as_deref().unwrap_or("midnight")
    }

    pub fn theme_label(&self) -> String {
        self.text(resolve_color_theme(self.theme_value()).label)
    }

    pub fn toggle_locale(&mut self, cx: &mut Context<Self>) {
        self.locale = match self.locale {
            Locale::ZhCn => Locale::En,
            Locale::En => Locale::ZhCn,
        };
        self.settings.locale = Some(self.locale.code().to_string());
        self.persist();
        cx.notify();
    }

    pub fn cycle_theme(&mut self, cx: &mut Context<Self>) {
        let index = COLOR_THEMES
            .iter()
            .position(|theme| theme.value == self.theme_value())
            .unwrap_or(0);
        let next = &COLOR_THEMES[(index + 1) % COLOR_THEMES.len()];
        self.settings.color_theme = Some(next.value.to_string());
        apply_theme(next.value, cx);
        self.persist();
        cx.notify();
    }

    pub fn set_sidebar_collapsed(&mut self, collapsed: bool, cx: &mut Context<Self>) {
        if self.settings.sidebar_collapsed != collapsed {
            self.settings.sidebar_collapsed = collapsed;
            self.persist();
            cx.notify();
        }
    }

    pub fn sidebar_collapsed(&self) -> bool {
        self.settings.sidebar_collapsed
    }

    pub fn overview_card_order(&self) -> Vec<String> {
        crate::logic::overview_layout::normalize_overview_card_order(
            &self.settings.overview_card_order,
        )
    }

    pub fn move_overview_card(&mut self, key: &str, direction: isize, cx: &mut Context<Self>) {
        let mut order = self.overview_card_order();
        let Some(index) = order.iter().position(|item| item == key) else {
            return;
        };
        let target = index as isize + direction;
        if target < 0 || target as usize >= order.len() {
            return;
        }
        order.swap(index, target as usize);
        self.settings.overview_card_order = order;
        self.persist();
        cx.notify();
    }

    pub fn reorder_overview_card(&mut self, from: &str, to: &str, cx: &mut Context<Self>) {
        if from == to {
            return;
        }
        let mut order = self.overview_card_order();
        let Some(from_index) = order.iter().position(|item| item == from) else {
            return;
        };
        let Some(to_index) = order.iter().position(|item| item == to) else {
            return;
        };
        let key = order.remove(from_index);
        order.insert(to_index, key);
        self.settings.overview_card_order = order;
        self.persist();
        cx.notify();
    }

    fn persist(&self) {
        if let Err(error) = save(self.services.paths(), &self.settings) {
            tracing::warn!(%error, "保存界面设置失败");
        }
    }
}
