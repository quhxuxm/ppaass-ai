pub const OVERVIEW_CARD_DEFINITIONS: &[(&str, usize)] = &[
    ("status", 6),
    ("proxy", 6),
    ("speed", 6),
    ("traffic", 6),
    ("dns", 12),
    ("tun", 6),
    ("policy", 6),
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OverviewCardView {
    pub key: String,
    pub base_span: usize,
    pub span: usize,
}

pub fn default_overview_card_order() -> Vec<String> {
    OVERVIEW_CARD_DEFINITIONS
        .iter()
        .map(|(key, _)| (*key).to_string())
        .collect()
}

pub fn normalize_overview_card_order(order: &[String]) -> Vec<String> {
    let defaults = default_overview_card_order();
    let mut normalized = Vec::new();
    for key in order {
        if defaults.iter().any(|default| default == key)
            && !normalized.iter().any(|existing| existing == key)
        {
            normalized.push(key.clone());
        }
    }
    for key in defaults {
        if !normalized.iter().any(|existing| existing == &key) {
            normalized.push(key);
        }
    }
    normalized
}

pub fn build_overview_cards(order: &[String]) -> Vec<OverviewCardView> {
    let cards = normalize_overview_card_order(order)
        .into_iter()
        .map(|key| {
            let base_span = OVERVIEW_CARD_DEFINITIONS
                .iter()
                .find(|(definition_key, _)| *definition_key == key)
                .map(|(_, span)| *span)
                .unwrap_or(12);
            OverviewCardView {
                key,
                base_span,
                span: base_span,
            }
        })
        .collect::<Vec<_>>();

    let mut result = Vec::new();
    let mut row: Vec<OverviewCardView> = Vec::new();
    let mut row_span = 0;

    for card in cards {
        if row_span > 0 && row_span + card.base_span > 12 {
            if row.len() == 1 {
                let mut only = row.remove(0);
                only.span = 6;
                let mut next = card;
                next.span = 6;
                result.push(only);
                result.push(next);
                row_span = 0;
                continue;
            }
            flush_overview_row(&mut result, &mut row, &mut row_span);
        }
        row_span += card.base_span;
        row.push(card);
        if row_span == 12 {
            flush_overview_row(&mut result, &mut row, &mut row_span);
        }
    }

    flush_overview_row(&mut result, &mut row, &mut row_span);
    result
}

fn flush_overview_row(
    result: &mut Vec<OverviewCardView>,
    row: &mut Vec<OverviewCardView>,
    row_span: &mut usize,
) {
    if row.is_empty() {
        return;
    }
    if let Some(last) = row.last_mut() {
        last.span += 12 - *row_span;
    }
    result.extend(row.drain(..));
    *row_span = 0;
}
