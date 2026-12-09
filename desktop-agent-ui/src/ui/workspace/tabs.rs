use gpui::Svg;
use gpuikit::DefaultIcons;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Overview,
    AdminRequests,
    Forwarding,
    Egress,
    Routing,
    Capture,
    Diagnostics,
    Logs,
    Toml,
}

pub const TABS: [Tab; 9] = [
    Tab::Overview,
    Tab::AdminRequests,
    Tab::Forwarding,
    Tab::Egress,
    Tab::Routing,
    Tab::Capture,
    Tab::Diagnostics,
    Tab::Logs,
    Tab::Toml,
];

impl Tab {
    pub fn key(self) -> &'static str {
        match self {
            Tab::Overview => "overview",
            Tab::AdminRequests => "admin-requests",
            Tab::Forwarding => "forwarding",
            Tab::Egress => "egress",
            Tab::Routing => "routing",
            Tab::Capture => "capture",
            Tab::Diagnostics => "diagnostics",
            Tab::Logs => "logs",
            Tab::Toml => "toml",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Tab::Overview => "总览",
            Tab::AdminRequests => "密钥申请",
            Tab::Forwarding => "转发",
            Tab::Egress => "出口",
            Tab::Routing => "系统",
            Tab::Capture => "抓包",
            Tab::Diagnostics => "诊断",
            Tab::Logs => "日志",
            Tab::Toml => "TOML",
        }
    }

    pub fn icon(self) -> Svg {
        match self {
            Tab::Overview => DefaultIcons::dashboard(),
            Tab::AdminRequests => DefaultIcons::id_card(),
            Tab::Forwarding => DefaultIcons::arrow_right(),
            Tab::Egress => DefaultIcons::external_link(),
            Tab::Routing => DefaultIcons::gear(),
            Tab::Capture => DefaultIcons::download(),
            Tab::Diagnostics => DefaultIcons::activity_log(),
            Tab::Logs => DefaultIcons::reader(),
            Tab::Toml => DefaultIcons::code(),
        }
    }
}
