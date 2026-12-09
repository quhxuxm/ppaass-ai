pub struct DirectRulePreset {
    pub label: &'static str,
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
    "nexus.microsoftonline-p.net",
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

pub const DIRECT_RULE_PRESETS: &[DirectRulePreset] = &[
    DirectRulePreset {
        label: "本机",
        rules: &["localhost", "127.0.0.0/8", "::1"],
    },
    DirectRulePreset {
        label: "私网",
        rules: &["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"],
    },
    DirectRulePreset {
        label: "中国",
        rules: &["*.cn"],
    },
    DirectRulePreset {
        label: "Microsoft",
        rules: &["*.microsoft.com", "*.bing.com"],
    },
    DirectRulePreset {
        label: "Teams",
        rules: TEAMS_RULES,
    },
    DirectRulePreset {
        label: "Skype",
        rules: &["skype.com", "*.skype.com"],
    },
    DirectRulePreset {
        label: "Outlook",
        rules: &[
            "outlook.com",
            "*.outlook.com",
            "outlook.office.com",
            "*.outlook.office.com",
        ],
    },
    DirectRulePreset {
        label: "Office",
        rules: &[
            "office.com",
            "*.office.com",
            "office365.com",
            "*.office365.com",
        ],
    },
];

pub fn rule_group_key(rule: &str) -> &'static str {
    let normalized = rule.trim().to_lowercase();
    if normalized.contains('*') {
        return "wildcard";
    }
    if is_network_rule(&normalized) {
        return "network";
    }
    if normalized
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-'))
    {
        return "domain";
    }
    "other"
}

fn is_network_rule(rule: &str) -> bool {
    let (address, prefix) = rule.split_once('/').unwrap_or((rule, ""));
    if !prefix.is_empty() && !prefix.chars().all(|ch| ch.is_ascii_digit()) {
        return false;
    }
    if address.contains(':') {
        return address
            .chars()
            .all(|ch| ch.is_ascii_hexdigit() || ch == ':')
            && !address.is_empty();
    }
    let parts = address.split('.').collect::<Vec<_>>();
    parts.len() == 4
        && parts
            .iter()
            .all(|part| !part.is_empty() && part.chars().all(|ch| ch.is_ascii_digit()))
}
