use crate::reactive::prelude::*;
use web_sys::KeyboardEvent;

use crate::bridge::{storage_get, storage_set};

const STORAGE_KEY: &str = "ppaass-agent-ui:overview-card-order:v1";
const CARDS: [&str; 7] = [
    "status", "proxy", "speed", "traffic", "dns", "tun", "policy",
];

#[derive(Clone, Copy)]
pub(super) struct OverviewLayout {
    pub order: UiSignal<Vec<&'static str>>,
}

impl OverviewLayout {
    pub fn new() -> Self {
        let saved = storage_get(STORAGE_KEY)
            .and_then(|value| serde_json::from_str::<Vec<String>>(&value).ok())
            .unwrap_or_default();
        let mut order = Vec::new();
        for key in saved.iter().map(String::as_str) {
            if let Some(card) = card_key(key) {
                if !order.contains(&card) {
                    order.push(card);
                }
            }
        }
        for card in CARDS {
            if !order.contains(&card) {
                order.push(card);
            }
        }
        Self {
            order: UiSignal::new(order),
        }
    }

    pub fn span(self, key: &str) -> String {
        self.order.with(|order| {
            let mut cards = order.iter().copied().peekable();
            while let Some(card) = cards.next() {
                if card == "dns" || cards.peek().is_none() {
                    if card == key {
                        return "12".into();
                    }
                } else if let Some(next) = cards.next() {
                    if card == key || next == key {
                        return "6".into();
                    }
                }
            }
            "6".into()
        })
    }

    pub fn move_with_arrow(self, key: &'static str, event: KeyboardEvent) {
        let order = self.order.get_untracked();
        let Some(index) = order.iter().position(|card| *card == key) else {
            return;
        };
        let (target, after) = match event.key().as_str() {
            "ArrowLeft" | "ArrowUp" => (index.checked_sub(1), false),
            "ArrowRight" | "ArrowDown" => (Some(index + 1), true),
            _ => return,
        };
        event.prevent_default();
        if let Some(target) = target.and_then(|target| order.get(target))
            && self.move_card(key, target, after)
        {
            self.save_order();
        }
    }

    pub fn move_card(self, source: &str, target: &str, after: bool) -> bool {
        if source == target {
            return false;
        }
        let original = self.order.get_untracked();
        let mut order = original.clone();
        let Some(from) = order.iter().position(|card| *card == source) else {
            return false;
        };
        let card = order.remove(from);
        let Some(to) = order.iter().position(|card| *card == target) else {
            return false;
        };
        order.insert(to + usize::from(after), card);
        if order == original {
            return false;
        }
        self.order.set(order);
        true
    }

    pub fn save_order(self) {
        if let Ok(encoded) = self.order.with_untracked(serde_json::to_string) {
            storage_set(STORAGE_KEY, &encoded);
        }
    }
}

pub(super) fn card_key(key: &str) -> Option<&'static str> {
    CARDS.into_iter().find(|card| *card == key)
}
