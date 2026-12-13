use std::collections::HashSet;
use std::net::IpAddr;

use crate::models::DnsResolutionRecord;

pub(super) fn domain(record: &DnsResolutionRecord) -> String {
    record.query.trim().trim_end_matches('.').to_lowercase()
}

pub(super) fn covers(rule: &str, domain: &str) -> bool {
    let rule = rule.trim().to_ascii_lowercase();
    rule == domain
        || rule.strip_prefix("*.").is_some_and(|suffix| {
            domain
                .strip_suffix(suffix)
                .is_some_and(|prefix| prefix.ends_with('.'))
        })
}

pub(super) fn changes<'a>(
    displayed: impl IntoIterator<Item = &'a DnsResolutionRecord>,
    selected: &HashSet<String>,
    existing: &[String],
) -> (Vec<String>, Vec<String>) {
    let current = existing
        .iter()
        .map(|rule| rule.trim().to_lowercase())
        .collect::<HashSet<_>>();
    let mut additions = Vec::new();
    let mut addresses = HashSet::new();
    for record in displayed {
        let domain = domain(record);
        if !selected.contains(&domain) || domain.is_empty() {
            continue;
        }
        let direct = existing.iter().any(|rule| covers(rule, &domain));
        if !direct {
            let rule = domain
                .split_once('.')
                .filter(|(_, parent)| {
                    parent.parse::<IpAddr>().is_err() && psl::domain_str(parent).is_some()
                })
                .map_or_else(|| domain.clone(), |(_, parent)| format!("*.{parent}"));
            if !current.contains(&rule) {
                additions.push(rule);
            }
        }
        for address in &record.answers {
            let address = address.trim();
            if address.parse::<IpAddr>().is_ok() {
                let address = address.to_ascii_lowercase();
                if !direct && !current.contains(&address) {
                    additions.push(address.clone());
                }
                addresses.insert(address);
            }
        }
    }
    let removals = existing
        .iter()
        .filter(|rule| {
            addresses.contains(&rule.trim().to_lowercase())
                || selected.iter().any(|domain| covers(rule, domain))
        })
        .cloned()
        .collect();
    (crate::desktop::normalize_rules(additions), removals)
}
