use js_sys::Date;
use leptos::{html, prelude::*};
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

pub(super) fn expiry_picker(
    expiry: RwSignal<String>,
    disabled: impl Fn() -> bool + Copy + Send + 'static,
) -> AnyView {
    let can_popover = web_sys::window()
        .and_then(|window| window.document())
        .and_then(|document| document.create_element("div").ok())
        .is_some_and(|element| {
            js_sys::Reflect::has(&element, &JsValue::from_str("showPopover")).unwrap_or(false)
        });
    if !can_popover {
        return view! {
            <input class="p-inputtext" type="datetime-local" aria-label="新密钥有效期"
                prop:value=expiry disabled=disabled on:input=move |event| expiry.set(event_target_value(&event)) />
        }.into_any();
    }
    let panel = NodeRef::<html::Div>::new();
    let trigger = NodeRef::<html::Button>::new();
    let date = selected(expiry);
    let month = RwSignal::new(date.get_month() as i32);
    let year = RwSignal::new(date.get_full_year());
    let page = RwSignal::new(Page::Days);
    let bounds = RwSignal::new((0.0, 0.0, 0.0, false));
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
        let above = vh - rect.bottom() < 445.0 && rect.top() > vh - rect.bottom();
        bounds.set((
            rect.left(),
            if above {
                rect.bottom() + 4.0
            } else {
                rect.top()
            },
            rect.width(),
            above,
        ));
        let _ = panel.show_popover();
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

    view! {
        <div class="p-datepicker desktop-datepicker">
            <input class="p-inputtext p-datepicker-input" readonly aria-label="新密钥有效期"
                prop:value=move || {
                    let date = selected(expiry);
                    format!("{:02}/{:02}/{} {:02}:{:02}", date.get_month()+1, date.get_date(), date.get_full_year(), date.get_hours(), date.get_minutes())
                } disabled=disabled on:click=open />
            <button class="p-datepicker-dropdown" type="button" node_ref=trigger aria-label="打开日历"
                disabled=disabled on:click=open>
                <span class="calendar-glyph" aria-hidden="true"></span>
            </button>
        </div>
        <div class="p-datepicker-panel desktop-calendar" node_ref=panel popover="auto" role="dialog" aria-label="新密钥有效期"
            style:left=move || format!("{}px", bounds.get().0)
            style:top=move || (!bounds.get().3).then(|| format!("{}px", bounds.get().1))
            style:bottom=move || bounds.get().3.then(|| {
                let vh = web_sys::window().and_then(|window| window.inner_height().ok()).and_then(|height| height.as_f64()).unwrap_or(760.0);
                format!("{}px", (vh - bounds.get().1).max(0.0))
            })
            style:width=move || format!("{}px", bounds.get().2)>
            <header class="p-datepicker-header">
                <button type="button" class="calendar-arrow" aria-label="上一页" on:click=move |_| navigate(-1)>{icon("chevron-left", "")}</button>
                <div>
                    <button type="button" on:click=move |_| page.set(Page::Months)>{move || MONTHS[month.get() as usize]}</button>
                    <button type="button" on:click=move |_| page.set(Page::Years)>{move || year.get()}</button>
                </div>
                <button type="button" class="calendar-arrow" aria-label="下一页" on:click=move |_| navigate(1)>{icon("chevron-right", "")}</button>
            </header>
            {move || match page.get() {
                Page::Days => day_grid(expiry, year.get(), month.get()).into_any(),
                Page::Months => view! {
                    <div class="calendar-month-grid">
                        {MONTHS.iter().enumerate().map(|(index, name)| view! {
                            <button type="button" on:click=move |_| { month.set(index as i32); page.set(Page::Days); }>{&name[..3]}</button>
                        }).collect_view()}
                    </div>
                }.into_any(),
                Page::Years => view! {
                    <div class="calendar-month-grid">
                        {(year.get() / 10 * 10..year.get() / 10 * 10 + 10).map(|item| view! {
                            <button type="button" on:click=move |_| { year.set(item); page.set(Page::Months); }>{item}</button>
                        }).collect_view()}
                    </div>
                }.into_any(),
            }}
            <div class="p-datepicker-time-picker">
                {time_column(expiry, true)}<span>":"</span>{time_column(expiry, false)}
            </div>
        </div>
    }.into_any()
}

fn day_grid(expiry: RwSignal<String>, year: u32, month: i32) -> impl IntoView {
    let first = Date::new_with_year_month_day(year, month, 1).get_day() as i32;
    view! {
        <div class="p-datepicker-calendar">
            {WEEKDAYS.into_iter().map(|day| view! { <span class="calendar-weekday">{day}</span> }).collect_view()}
            {(1-first..43-first).map(|day| {
                let date = Date::new_with_year_month_day(year, month, day);
                let (y, m, d) = (date.get_full_year(), date.get_month(), date.get_date());
                let out_of_month = m as i32 != month;
                let active = move || {
                    let date = selected(expiry);
                    date.get_full_year() == y && date.get_month() == m && date.get_date() == d
                };
                let too_old = date.get_time() + 86_400_000.0 <= Date::now();
                view! {
                    <button type="button" class="calendar-day" class:calendar-other-month=out_of_month
                        class:calendar-selected=active aria-label=format!("{y}-{:02}-{d:02}",m+1)
                        disabled=too_old on:click=move |_| {
                            let date = selected(expiry);
                            date.set_full_year_with_month_date(y, m as i32, d as i32);
                            write_date(expiry, &date);
                        }>{d}</button>
                }
            }).collect_view()}
        </div>
    }
}

fn time_column(expiry: RwSignal<String>, hour: bool) -> impl IntoView {
    let update = move |step: i32| {
        let date = selected(expiry);
        if hour {
            date.set_hours((date.get_hours() as i32 + step).rem_euclid(24) as u32);
        } else {
            date.set_minutes((date.get_minutes() as i32 + step).rem_euclid(60) as u32);
        }
        write_date(expiry, &date);
    };
    view! {
        <div>
            <button type="button" class="calendar-arrow calendar-up" aria-label=if hour { "增加小时" } else { "增加分钟" }
                on:click=move |_| update(1)>{icon("chevron-down", "")}</button>
            <span>{move || {
                let date = selected(expiry);
                format!("{:02}", if hour { date.get_hours() } else { date.get_minutes() })
            }}</span>
            <button type="button" class="calendar-arrow" aria-label=if hour { "减少小时" } else { "减少分钟" }
                on:click=move |_| update(-1)>{icon("chevron-down", "")}</button>
        </div>
    }
}

fn selected(expiry: RwSignal<String>) -> Date {
    Date::new(&JsValue::from_f64(expiry.with(|value| Date::parse(value))))
}

fn write_date(expiry: RwSignal<String>, date: &Date) {
    expiry.set(format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}",
        date.get_full_year(),
        date.get_month() + 1,
        date.get_date(),
        date.get_hours(),
        date.get_minutes()
    ));
}
