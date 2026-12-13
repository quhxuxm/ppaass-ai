//! Reactive state and DOM handles shared by the desktop views.

use dioxus::prelude::*;
use wasm_bindgen::JsCast;

pub mod prelude {
    pub use super::{DomRef, UiSignal, classes, event_target_checked, event_target_value, styles};
    pub use dioxus::{prelude::*, web::WebEventExt};
}

pub struct UiSignal<T: 'static>(Signal<T>);

impl<T> Copy for UiSignal<T> {}

impl<T> Clone for UiSignal<T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T> PartialEq for UiSignal<T> {
    fn eq(&self, rhs: &Self) -> bool {
        self.0 == rhs.0
    }
}

impl<T> UiSignal<T> {
    pub fn new(value: T) -> Self {
        Self(Signal::new(value))
    }

    pub fn use_value(init: impl FnOnce() -> T) -> Self {
        Self(use_signal(init))
    }

    pub fn get(self) -> T
    where
        T: Clone,
    {
        self.0.cloned()
    }

    pub fn get_untracked(self) -> T
    where
        T: Clone,
    {
        self.0.peek().clone()
    }

    pub fn with<R>(self, read: impl FnOnce(&T) -> R) -> R {
        self.0.with(read)
    }

    pub fn with_untracked<R>(self, read: impl FnOnce(&T) -> R) -> R {
        self.0.with_peek(read)
    }

    pub fn set(self, value: T) {
        if let Ok(mut target) = self.0.try_write_unchecked() {
            *target = value;
        }
    }

    pub fn take(self) -> Option<T>
    where
        T: Default,
    {
        self.0
            .try_write_unchecked()
            .ok()
            .map(|mut value| std::mem::take(&mut *value))
    }

    pub fn update(self, update: impl FnOnce(&mut T)) {
        if let Ok(mut target) = self.0.try_write_unchecked() {
            update(&mut target);
        }
    }
}

pub struct DomRef<T: 'static>(UiSignal<Option<T>>);

impl<T> Copy for DomRef<T> {}

impl<T> Clone for DomRef<T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T: JsCast + Clone> DomRef<T> {
    pub fn new() -> Self {
        Self(UiSignal::new(None))
    }

    pub fn use_ref() -> Self {
        Self(UiSignal::use_value(|| None))
    }

    pub fn mount(self, dom: web_sys::Element) {
        self.0.set(dom.dyn_into().ok());
    }

    pub fn get(self) -> Option<T> {
        self.0.get()
    }

    pub fn get_untracked(self) -> Option<T> {
        self.0.get_untracked()
    }
}

pub fn classes(base: impl AsRef<str>, flags: &[(&str, bool)]) -> String {
    let mut class = base.as_ref().to_owned();
    for (name, active) in flags {
        if *active {
            class.push(' ');
            class.push_str(name);
        }
    }
    class
}

pub fn styles<const N: usize>(rules: [(&str, Option<String>); N]) -> String {
    rules
        .into_iter()
        .filter_map(|(name, value)| value.map(|value| format!("{name}:{value};")))
        .collect()
}

pub fn event_target_value(event: &web_sys::Event) -> String {
    event
        .target()
        .and_then(|target| {
            js_sys::Reflect::get(&target, &"value".into())
                .ok()?
                .as_string()
        })
        .unwrap_or_default()
}

pub fn event_target_checked(event: &web_sys::Event) -> bool {
    event
        .target()
        .and_then(|target| target.dyn_into::<web_sys::HtmlInputElement>().ok())
        .is_some_and(|input| input.checked())
}
