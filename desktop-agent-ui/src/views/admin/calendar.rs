use crate::reactive::prelude::*;
use js_sys::Date;
use wasm_bindgen::JsValue;

use crate::components::icon::icon;

const MONTHS: [&str; 12] = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];
const WEEKDAYS: [&str; 7] = ["Su", "Mo", "Tu", "We", "Th", "Fr", "Sa"];

#[derive(Clone, Copy, PartialEq)]
enum Page {
    Days,
    Months,
    Years,
}

pub(super) fn expiry_picker(expiry: UiSignal<String>, disabled: bool) -> Element {
    rsx! {
        ExpiryPicker { expiry, disabled }
    }
}

#[component]
fn ExpiryPicker(expiry: UiSignal<String>, disabled: bool) -> Element {
    let can_popover = web_sys::window()
        .and_then(|window| window.document())
        .and_then(|document| document.create_element("div").ok())
        .is_some_and(|element| {
            js_sys::Reflect::has(&element, &JsValue::from_str("showPopover")).unwrap_or(false)
        });
    if !can_popover {
        return rsx! {
            input {
                r#type: "datetime-local",
                "aria-label": "新密钥有效期",
                value: expiry.get(),
                disabled,
                oninput: move |event: FormEvent| {
                    let event = event.data().as_web_event();
                    expiry.set(event_target_value(&event))
                },
                class: "p-inputtext",

            }
        };
    }
    let panel = DomRef::<web_sys::HtmlDivElement>::use_ref();
    let trigger = DomRef::<web_sys::HtmlButtonElement>::use_ref();
    let date = selected(expiry);
    let month = UiSignal::use_value(|| date.get_month() as i32);
    let year = UiSignal::use_value(|| date.get_full_year());
    let page = UiSignal::use_value(|| Page::Days);
    let open = move |_| {
        let (Some(panel), Some(trigger)) = (panel.get_untracked(), trigger.get_untracked()) else {
            return;
        };
        if panel.matches(":popover-open").unwrap_or(false) {
            let _ = panel.hide_popover();
            return;
        }
        let date = selected(expiry);
        month.set(date.get_month() as i32);
        year.set(date.get_full_year());
        page.set(Page::Days);
        let Some(container) = trigger.parent_element() else {
            return;
        };
        let rect = container.get_bounding_client_rect();
        let vh = web_sys::window()
            .and_then(|window| window.inner_height().ok())
            .and_then(|height| height.as_f64())
            .unwrap_or(760.0);
        let style = panel.style();
        let _ = style.set_property("left", &format!("{}px", rect.left()));
        let _ = style.set_property("width", &format!("{}px", rect.width().round()));
        let _ = style.set_property("top", "0px");
        if panel.show_popover().is_ok() {
            let height = f64::from(panel.offset_height());
            let below = vh - rect.bottom();
            let top = if below < height && rect.top() > below {
                (rect.bottom() + 4.0 - height).max(-2.0)
            } else {
                rect.top()
            };
            let _ = style.set_property("top", &format!("{top}px"));
        }
    };
    let navigate = move |step: i32| match page.get_untracked() {
        Page::Days => {
            let next = Date::new_with_year_month_day(
                year.get_untracked(),
                month.get_untracked() + step,
                1,
            );
            year.set(next.get_full_year());
            month.set(next.get_month() as i32);
        }
        Page::Months => year.update(|year| *year = year.saturating_add_signed(step)),
        Page::Years => year.update(|year| *year = year.saturating_add_signed(step * 10)),
    };

    rsx! {
        div { class: "p-datepicker desktop-datepicker",
            input {
                readonly: true,
                "aria-label": "新密钥有效期",
                value: {
                    let date = selected(expiry);
                    format!(
                        "{:02}/{:02}/{} {:02}:{:02}",
                        date.get_month() + 1,
                        date.get_date(),
                        date.get_full_year(),
                        date.get_hours(),
                        date.get_minutes(),
                    )
                },
                disabled,
                onclick: move |event: MouseEvent| (open)(event.data().as_web_event()),
                class: "p-inputtext p-datepicker-input",

            }
            button {
                r#type: "button",
                onmounted: move |event: MountedEvent| (trigger).mount(event.data().as_web_event()),
                "aria-label": "打开日历",
                disabled,
                onclick: move |event: MouseEvent| (open)(event.data().as_web_event()),
                class: "p-datepicker-dropdown",
                span { "aria-hidden": "true", class: "calendar-glyph" }
            }
        }
        div {
            onmounted: move |event: MountedEvent| (panel).mount(event.data().as_web_event()),
            popover: "auto",
            role: "dialog",
            "aria-label": "新密钥有效期",
            class: "p-datepicker-panel desktop-calendar",
            header { class: "p-datepicker-header",
                button {
                    r#type: "button",
                    "aria-label": "上一页",
                    onclick: move |_| { navigate(-1) },
                    class: "calendar-arrow",
                    {icon("chevron-left", "")}
                }
                div {

                    button {
                        r#type: "button",
                        onclick: move |_| { page.set(Page::Months) },
                        {MONTHS[month.get() as usize]}
                    }
                    button {
                        r#type: "button",
                        onclick: move |_| { page.set(Page::Years) },
                        "{year.get()}"
                    }
                }
                button {
                    r#type: "button",
                    "aria-label": "下一页",
                    onclick: move |_| { navigate(1) },
                    class: "calendar-arrow",
                    {icon("chevron-right", "")}
                }
            }
            {
                match page.get() {
                    Page::Days => day_grid(expiry, year.get(), month.get()),
                    Page::Months => rsx! {
                        div { class: "calendar-month-grid",
                            {MONTHS.iter().enumerate().map(|(index, name)| rsx! {
                                button {
                                    r#type: "button",
                                    onclick: move |_| {
                                        {
                                            month.set(index as i32);
                                            page.set(Page::Days);
                                        }
                                    },
                                    {&name[..3]}
                                }
                            }).into_iter()}
                        }
                    },
                    Page::Years => rsx! {
                        div { class: "calendar-month-grid",
                            {
                                (year.get() / 10 * 10..year.get() / 10 * 10 + 10)
                                    .map(|item| rsx! {
                                        button {
                                            r#type: "button",
                                            onclick: move |_| {
                                                {
                                                    year.set(item);
                                                    page.set(Page::Months);
                                                }
                                            },
                                            "{item}"
                                        }
                                    })
                                    .into_iter()
                            }
                        }
                    },
                }
            }
            div { class: "p-datepicker-time-picker",
                {time_column(expiry, true)}
                span { ":" }
                {time_column(expiry, false)}
            }
        }
    }
}

fn day_grid(expiry: UiSignal<String>, year: u32, month: i32) -> Element {
    let first = Date::new_with_year_month_day(year, month, 1).get_day() as i32;
    rsx! {
        div { class: "p-datepicker-calendar",
            {WEEKDAYS.into_iter().map(|day| rsx! {
                span { class: "calendar-weekday", {day} }
            }).into_iter()}
            {
                (1 - first..43 - first)
                    .map(|day| {
                        let date = Date::new_with_year_month_day(year, month, day);
                        let (y, m, d) = (
                            date.get_full_year(),
                            date.get_month(),
                            date.get_date(),
                        );
                        let out_of_month = m as i32 != month;
                        let active = move || {
                            let date = selected(expiry);
                            date.get_full_year() == y && date.get_month() == m
                                && date.get_date() == d
                        };
                        let too_old = date.get_time() + 86_400_000.0 <= Date::now();
                        rsx! {
                            button {
                                r#type: "button",
                                "aria-label": format!("{y}-{:02}-{d:02}", m + 1),
                                disabled: too_old,
                                onclick: move |_| {
                                    {
                                        let date = selected(expiry);
                                        date.set_full_year_with_month_date(y, m as i32, d as i32);
                                        write_date(expiry, &date);
                                    }
                                },
                                class: classes(
                                    "calendar-day",
                                    &[("calendar-other-month", out_of_month), ("calendar-selected", active())],
                                ),
                                "{d}"
                            }
                        }
                    })
                    .into_iter()
            }
        }
    }
}

fn time_column(expiry: UiSignal<String>, hour: bool) -> Element {
    let update = move |step: i32| {
        let date = selected(expiry);
        if hour {
            date.set_hours((date.get_hours() as i32 + step).rem_euclid(24) as u32);
        } else {
            date.set_minutes((date.get_minutes() as i32 + step).rem_euclid(60) as u32);
        }
        write_date(expiry, &date);
    };
    rsx! {
        div {

            button {
                r#type: "button",
                "aria-label": if hour { "增加小时" } else { "增加分钟" },
                onclick: move |_| { update(1) },
                class: "calendar-arrow calendar-up",
                {icon("chevron-down", "")}
            }
            span {

                {
                    {
                        let date = selected(expiry);
                        format!("{:02}", if hour { date.get_hours() } else { date.get_minutes() })
                    }
                }
            }
            button {
                r#type: "button",
                "aria-label": if hour { "减少小时" } else { "减少分钟" },
                onclick: move |_| { update(-1) },
                class: "calendar-arrow",
                {icon("chevron-down", "")}
            }
        }
    }
}

fn selected(expiry: UiSignal<String>) -> Date {
    Date::new(&JsValue::from_f64(expiry.with(|value| Date::parse(value))))
}

fn write_date(expiry: UiSignal<String>, date: &Date) {
    expiry.set(format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}",
        date.get_full_year(),
        date.get_month() + 1,
        date.get_date(),
        date.get_hours(),
        date.get_minutes()
    ));
}
