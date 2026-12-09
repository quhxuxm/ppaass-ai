use std::net::Ipv6Addr;

pub fn domain_to_direct_rule(domain: &str) -> String {
    let normalized = domain.trim().trim_end_matches('.').to_lowercase();
    let Some(first_dot) = normalized.find('.') else {
        return normalized;
    };
    if first_dot == 0 {
        return normalized;
    }
    let parent = &normalized[first_dot + 1..];
    if psl::domain_str(parent).is_some() {
        format!("*.{parent}")
    } else {
        normalized
    }
}

pub fn domains_to_direct_rules(domains: &[String]) -> Vec<String> {
    let mut rules: Vec<String> = Vec::new();
    for domain in domains {
        let rule = domain_to_direct_rule(domain);
        if !rule.is_empty() && !rules.contains(&rule) {
            rules.push(rule);
        }
    }
    rules
}

pub fn domains_and_addresses_to_direct_rules(
    domains: &[String],
    addresses: &[String],
) -> Vec<String> {
    let mut rules = domains_to_direct_rules(domains);
    for value in addresses {
        let address = value.trim();
        if is_ip_address(address) && !rules.iter().any(|rule| rule == address) {
            rules.push(address.to_string());
        }
    }
    rules
}

pub fn selected_domains_to_new_direct_rules(
    selected_domains: &[String],
    addresses: &[String],
    existing_rules: &[String],
) -> Vec<String> {
    let mut unique_domains: Vec<(String, String)> = Vec::new();
    for domain in selected_domains {
        let trimmed = domain.trim().trim_end_matches('.');
        if trimmed.is_empty() {
            continue;
        }
        let key = trimmed.to_lowercase();
        if let Some(existing) = unique_domains.iter_mut().find(|(k, _)| *k == key) {
            existing.1 = trimmed.to_string();
        } else {
            unique_domains.push((key, trimmed.to_string()));
        }
    }
    let domains = unique_domains
        .into_iter()
        .map(|(_, domain)| domain)
        .filter(|domain| {
            !existing_rules
                .iter()
                .any(|rule| direct_rule_covers_domain(rule, domain))
        })
        .collect::<Vec<_>>();
    let existing_rule_keys = existing_rules
        .iter()
        .map(|rule| rule.trim().to_lowercase())
        .collect::<Vec<_>>();

    domains_and_addresses_to_direct_rules(&domains, addresses)
        .into_iter()
        .filter(|rule| {
            !existing_rule_keys
                .iter()
                .any(|key| key == &rule.trim().to_lowercase())
        })
        .collect()
}

pub fn is_ip_address(value: &str) -> bool {
    let candidate = value.trim();
    if candidate.contains(':') {
        return candidate.parse::<Ipv6Addr>().is_ok();
    }
    let octets = candidate.split('.').collect::<Vec<_>>();
    octets.len() == 4
        && octets.iter().all(|octet| {
            (1..=3).contains(&octet.len())
                && octet.chars().all(|c| c.is_ascii_digit())
                && octet.parse::<u32>().is_ok_and(|value| value <= 255)
        })
}

pub fn direct_rule_covers_domain(rule: &str, domain: &str) -> bool {
    let normalized_rule = rule.trim().to_lowercase();
    let normalized_domain = domain.trim().trim_end_matches('.').to_lowercase();
    if normalized_rule == normalized_domain {
        return true;
    }
    let Some(suffix) = normalized_rule.strip_prefix("*.") else {
        return false;
    };
    normalized_domain != suffix && normalized_domain.ends_with(&format!(".{suffix}"))
}

pub fn direct_rules_matching_domains_and_addresses(
    existing_rules: &[String],
    domains: &[String],
    addresses: &[String],
) -> Vec<String> {
    let normalized_domains = domains
        .iter()
        .map(|domain| domain.trim().trim_end_matches('.'))
        .filter(|domain| !domain.is_empty())
        .collect::<Vec<_>>();
    let address_keys = addresses
        .iter()
        .map(|address| address.trim())
        .filter(|address| is_ip_address(address))
        .map(|address| address.to_lowercase())
        .collect::<Vec<_>>();

    existing_rules
        .iter()
        .filter(|rule| {
            let normalized_rule = rule.trim().to_lowercase();
            address_keys.iter().any(|key| key == &normalized_rule)
                || normalized_domains
                    .iter()
                    .any(|domain| direct_rule_covers_domain(rule, domain))
        })
        .cloned()
        .collect()
}
