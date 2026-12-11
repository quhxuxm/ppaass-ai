use leptos::{html, prelude::*};
use wasm_bindgen::JsCast;
use web_sys::{Element, PointerEvent};

use super::layout::{OverviewLayout, card_key};

const DRAG_THRESHOLD: f64 = 4.0;
const CARD_SELECTOR: &str = "[data-overview-card]";
const INTERACTIVE: &str = "input, textarea, select, a, button:not(.overview-drag-handle), [contenteditable], [role=checkbox]";

#[derive(Clone, Copy)]
pub(super) struct DragGhost {
    pub key: &'static str,
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
}

struct Gesture {
    id: i32,
    origin_x: f64,
    origin_y: f64,
    initial_box: DragGhost,
    initial_order: Vec<&'static str>,
}

#[derive(Clone, Copy)]
pub(super) struct OverviewDrag {
    pub grid: NodeRef<html::Div>,
    pub ghost: RwSignal<Option<DragGhost>>,
    pub hovered: RwSignal<Option<&'static str>>,
    gesture: RwSignal<Option<Gesture>>,
    layout: OverviewLayout,
}

impl OverviewDrag {
    pub fn new(layout: OverviewLayout) -> Self {
        Self {
            grid: NodeRef::new(),
            ghost: RwSignal::new(None),
            hovered: RwSignal::new(None),
            gesture: RwSignal::new(None),
            layout,
        }
    }

    pub fn start(self, event: PointerEvent) {
        if !event.is_primary()
            || event.button() != 0
            || self.gesture.with_untracked(Option::is_some)
        {
            return;
        }
        let Some(target) = event
            .target()
            .and_then(|target| target.dyn_into::<Element>().ok())
        else {
            return;
        };
        if target.closest(INTERACTIVE).ok().flatten().is_some() {
            return;
        }
        if event.pointer_type() == "touch"
            && target
                .closest(".overview-drag-handle")
                .ok()
                .flatten()
                .is_none()
        {
            return;
        }
        let Some(card) = target.closest(CARD_SELECTOR).ok().flatten() else {
            return;
        };
        let Some(key) = key_for_card(&card) else {
            return;
        };
        let Some(grid) = self.grid.get_untracked() else {
            return;
        };

        // Capture on the grid so moving a card in the DOM keeps the gesture active.
        let id = event.pointer_id();
        if grid.set_pointer_capture(id).is_err() {
            return;
        }
        event.prevent_default();
        let rect = card.get_bounding_client_rect();
        self.gesture.set(Some(Gesture {
            id,
            origin_x: f64::from(event.client_x()),
            origin_y: f64::from(event.client_y()),
            initial_box: DragGhost {
                key,
                x: rect.left(),
                y: rect.top(),
                width: rect.width(),
                height: rect.height(),
            },
            initial_order: self.layout.order.get_untracked(),
        }));
    }

    pub fn update(self, event: PointerEvent) {
        let x = f64::from(event.client_x());
        let y = f64::from(event.client_y());
        let Some((mut ghost, dx, dy)) = self.gesture.with_untracked(|gesture| {
            gesture
                .as_ref()
                .filter(|gesture| gesture.id == event.pointer_id())
                .map(|gesture| {
                    (
                        gesture.initial_box,
                        x - gesture.origin_x,
                        y - gesture.origin_y,
                    )
                })
        }) else {
            return;
        };
        if self.ghost.with_untracked(Option::is_none) && dx.hypot(dy) < DRAG_THRESHOLD {
            return;
        }
        ghost.x += dx;
        ghost.y += dy;
        self.ghost.set(Some(ghost));

        let target = self.drop_target(event.client_x(), event.client_y());
        let Some((card, target)) = target.filter(|(_, key)| *key != ghost.key) else {
            self.hovered.set(None);
            return;
        };
        self.hovered.set(Some(target));
        let rect = card.get_bounding_client_rect();
        let after = x > rect.left() + rect.width() / 2.0 || y > rect.top() + rect.height() / 2.0;
        self.layout.move_card(ghost.key, target, after);
    }

    pub fn finish(self, event: PointerEvent, cancelled: bool) {
        if !self.gesture.with_untracked(|gesture| {
            gesture
                .as_ref()
                .is_some_and(|gesture| gesture.id == event.pointer_id())
        }) {
            return;
        }
        let Some(gesture) = self.gesture.try_update(Option::take).flatten() else {
            return;
        };
        self.ghost.set(None);
        self.hovered.set(None);

        if self
            .layout
            .order
            .with_untracked(|order| *order != gesture.initial_order)
        {
            if cancelled {
                self.layout.order.set(gesture.initial_order);
            } else {
                self.layout.save_order();
            }
        }
    }

    fn drop_target(self, x: i32, y: i32) -> Option<(Element, &'static str)> {
        let grid = self.grid.get_untracked()?;
        let card = grid
            .owner_document()?
            .element_from_point(x as f32, y as f32)?
            .closest(CARD_SELECTOR)
            .ok()??;
        if !grid.contains(Some(&card)) {
            return None;
        }
        let key = key_for_card(&card)?;
        Some((card, key))
    }
}

fn key_for_card(card: &Element) -> Option<&'static str> {
    card.get_attribute("data-overview-card")
        .as_deref()
        .and_then(card_key)
}
