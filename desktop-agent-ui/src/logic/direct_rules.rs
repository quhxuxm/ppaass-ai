pub struct DirectRulePreset {
    pub label: &'static str,
    pub icon: &'static str,
    pub rules: &'static [&'static str],
}

const TEAMS_RULES: &[&str] = &[
    "teams.microsoft.com",
    "*.teams.microsoft.com",
    "teams.cloud.microsoft",
    "*.teams.cloud.microsoft",
    "*.lync.com",
    "*.skype.com",
    "cloud.microsoft",
    "*.cloud.microsoft",
    "static.microsoft",
    "*.static.microsoft",
    "usercontent.microsoft",
    "*.usercontent.microsoft",
    "*.auth.microsoft.com",
    "*.msftidentity.com",
    "*.msidentity.com",
    "account.activedirectory.windowsazure.com",
    "accounts.accesscontrol.windows.net",
    "adminwebservice.microsoftonline.com",
    "api.passwordreset.microsoftonline.com",
    "autologon.microsoftazuread-sso.com",
    "becws.microsoftonline.com",
    "ccs.login.microsoftonline.com",
    "clientconfig.microsoftonline-p.net",
    "companymanager.microsoftonline.com",
    "device.login.microsoftonline.com",
    "graph.microsoft.com",
    "graph.windows.net",
    "login-us.microsoftonline.com",
    "login.microsoft.com",
    "login.microsoftonline-p.com",
    "login.microsoftonline.com",
    "login.windows.net",
    "logincert.microsoftonline.com",
    "loginex.microsoftonline.com",
    "nexus.microsoftonline-p.com",
    "passwordreset.microsoftonline.com",
    "provisioningapi.microsoftonline.com",
    "*.hip.live.com",
    "*.microsoftonline-p.com",
    "*.microsoftonline.com",
    "*.msauth.net",
    "*.msauthimages.net",
    "*.msecnd.net",
    "*.msftauth.net",
    "*.msftauthimages.net",
    "*.phonefactor.net",
    "enterpriseregistration.windows.net",
    "account.live.com",
    "login.live.com",
    "aka.ms",
    "*.keydelivery.mediaservices.windows.net",
    "*.streaming.mediaservices.windows.net",
    "join.secure.skypeassets.com",
    "mlccdnprod.azureedge.net",
    "52.112.0.0/14",
    "52.122.0.0/15",
    "20.20.32.0/19",
    "20.190.128.0/18",
    "20.231.128.0/19",
    "40.126.0.0/18",
    "2603:1006:2000::/48",
    "2603:1007:200::/48",
    "2603:1016:1400::/48",
    "2603:1017::/48",
    "2603:1026:3000::/48",
    "2603:1027::/48",
    "2603:1027:1::/48",
    "2603:1036:3000::/48",
    "2603:1037::/48",
    "2603:1037:1::/48",
    "2603:1046:2000::/48",
    "2603:1047::/48",
    "2603:1047:1::/48",
    "2603:1056:2000::/48",
    "2603:1057:2::/48",
    "2603:1057::/48",
    "2603:1063::/38",
    "2620:1ec:6::/48",
    "2620:1ec:40::/42",
];

static DIRECT_RULE_PRESETS: &[DirectRulePreset] = &[
    DirectRulePreset {
        label: "本机",
        icon: "monitor",
        rules: &["localhost", "127.0.0.0/8", "::1"],
    },
    DirectRulePreset {
        label: "私网",
        icon: "building",
        rules: &["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"],
    },
    DirectRulePreset {
        label: "中国",
        icon: "map-pin",
        rules: &["*.cn"],
    },
    DirectRulePreset {
        label: "Microsoft",
        icon: "cloud",
        rules: &["*.microsoft.com", "*.bing.com"],
    },
    DirectRulePreset {
        label: "Teams",
        icon: "cloud",
        rules: TEAMS_RULES,
    },
    DirectRulePreset {
        label: "Skype",
        icon: "cloud",
        rules: &["skype.com", "*.skype.com"],
    },
    DirectRulePreset {
        label: "Outlook",
        icon: "cloud",
        rules: &[
            "outlook.com",
            "*.outlook.com",
            "outlook.office.com",
            "*.outlook.office.com",
        ],
    },
    DirectRulePreset {
        label: "Office",
        icon: "cloud",
        rules: &[
            "office.com",
            "*.office.com",
            "office365.com",
            "*.office365.com",
        ],
    },
];

pub fn direct_rule_presets() -> &'static [DirectRulePreset] {
    DIRECT_RULE_PRESETS
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectRuleItem {
    pub rule: String,
    pub index: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectRuleGroup {
    pub key: String,
    pub label: String,
    pub icon: String,
    pub modes: Vec<String>,
    pub items: Vec<DirectRuleItem>,
}

pub fn normalize_rules(rules: &[String]) -> Vec<String> {
    let mut seen = Vec::new();
    let mut normalized = Vec::new();
    for rule in rules {
        let rule = rule.trim();
        if rule.is_empty() {
            continue;
        }
        let key = rule.to_lowercase();
        if seen.iter().any(|existing: &String| existing == &key) {
            continue;
        }
        seen.push(key);
        normalized.push(rule.to_string());
    }
    normalized
}

pub fn parse_rule_input(value: &str) -> Vec<String> {
    value
        .split(|character: char| {
            character.is_whitespace() || matches!(character, ',' | '，' | ';' | '；')
        })
        .filter(|item| !item.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

pub fn build_direct_rule_groups(rules: &[String]) -> Vec<DirectRuleGroup> {
    let mut groups = vec![
        direct_rule_group(
            "wildcard",
            "通配符",
            "asterisk",
            &["HTTP/SOCKS5", "TUN + DNS 缓存"],
        ),
        direct_rule_group("network", "IP / CIDR", "hash", &["TUN", "已解析 IP 目标"]),
        direct_rule_group(
            "domain",
            "域名",
            "globe",
            &["HTTP/SOCKS5", "TUN + DNS 缓存"],
        ),
        direct_rule_group("other", "其他", "ellipsis", &["按规则内容匹配"]),
    ];
    for (index, rule) in rules.iter().enumerate() {
        let key = direct_rule_group_key(rule);
        if let Some(group) = groups.iter_mut().find(|group| group.key == key) {
            group.items.push(DirectRuleItem {
                rule: rule.clone(),
                index,
            });
        }
    }
    groups
}

fn direct_rule_group(key: &str, label: &str, icon: &str, modes: &[&str]) -> DirectRuleGroup {
    DirectRuleGroup {
        key: key.to_string(),
        label: label.to_string(),
        icon: icon.to_string(),
        modes: modes.iter().map(|mode| (*mode).to_string()).collect(),
        items: Vec::new(),
    }
}

fn direct_rule_group_key(rule: &str) -> &'static str {
    let normalized = rule.trim().to_lowercase();
    if normalized.contains('*') {
        return "wildcard";
    }
    if is_network_rule(&normalized) {
        return "network";
    }
    if is_domain_rule(&normalized) {
        return "domain";
    }
    "other"
}

fn is_network_rule(rule: &str) -> bool {
    is_ipv4_rule(rule) || is_ipv6_rule(rule)
}

fn is_ipv4_rule(rule: &str) -> bool {
    let (address, prefix) = match rule.split_once('/') {
        Some((address, prefix)) => (address, Some(prefix)),
        None => (rule, None),
    };
    let octets = address.split('.').collect::<Vec<_>>();
    if octets.len() != 4
        || !octets.iter().all(|octet| {
            (1..=3).contains(&octet.len()) && octet.chars().all(|c| c.is_ascii_digit())
        })
    {
        return false;
    }
    prefix.is_none_or(|prefix| {
        (1..=2).contains(&prefix.len()) && prefix.chars().all(|c| c.is_ascii_digit())
    })
}

fn is_ipv6_rule(rule: &str) -> bool {
    let address = rule.split_once('/').map_or(rule, |(address, _)| address);
    if !address.contains(':') {
        return false;
    }
    let mut groups = 0;
    for group in address.split(':') {
        if group.len() > 4 || !group.chars().all(|c| c.is_ascii_hexdigit()) {
            return false;
        }
        groups += 1;
    }
    groups >= 2
}

fn is_domain_rule(rule: &str) -> bool {
    if rule.is_empty() {
        return false;
    }
    rule.split('.').all(|label| {
        !label.is_empty()
            && label
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
    })
}
