use core_types::ProtocolKind;
use eframe::egui::{self, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, Stroke, Style, Visuals};
use std::sync::Arc;

pub const BG_ROOT: Color32 = Color32::from_rgb(10, 14, 22);
pub const BG_SIDEBAR: Color32 = Color32::from_rgb(15, 21, 33);
pub const BG_RAIL: Color32 = Color32::from_rgb(11, 16, 26);
pub const BG_TOOLBAR: Color32 = Color32::from_rgb(18, 26, 40);
pub const BG_SURFACE: Color32 = Color32::from_rgb(24, 34, 52);
pub const BG_SURFACE_HOVER: Color32 = Color32::from_rgb(33, 47, 71);
pub const BG_ACTIVE_ROW: Color32 = Color32::from_rgb(24, 53, 84);
pub const BG_TERMINAL: Color32 = Color32::from_rgb(10, 14, 20);
pub const BORDER: Color32 = Color32::from_rgb(35, 48, 70);
pub const ACCENT: Color32 = Color32::from_rgb(56, 189, 248);
pub const TEXT_PRIMARY: Color32 = Color32::from_rgb(230, 237, 246);
pub const TEXT_SECONDARY: Color32 = Color32::from_rgb(148, 163, 184);
pub const TEXT_DIM: Color32 = Color32::from_rgb(100, 116, 139);
pub const GREEN: Color32 = Color32::from_rgb(52, 211, 153);
pub const AMBER: Color32 = Color32::from_rgb(251, 191, 36);
pub const RED: Color32 = Color32::from_rgb(248, 113, 113);
pub const PURPLE: Color32 = Color32::from_rgb(192, 132, 252);
pub const BLUE: Color32 = Color32::from_rgb(96, 165, 250);
pub const ORANGE: Color32 = Color32::from_rgb(251, 146, 60);

pub fn install_fonts_and_theme(ctx: &egui::Context) {
    // 1. Load native Windows Chinese (Microsoft YaHei) + Crisp Monospace (Cascadia Mono / Consolas)
    let mut fonts = FontDefinitions::default();

    let cjk_candidates = [
        r"C:\Windows\Fonts\msyh.ttc",
        r"C:\Windows\Fonts\msyh.ttf",
        r"C:\Windows\Fonts\simhei.ttf",
        r"C:\Windows\Fonts\simsun.ttc",
    ];
    let mut loaded_cjk = false;
    for path in cjk_candidates {
        if let Ok(bytes) = std::fs::read(path) {
            fonts
                .font_data
                .insert("win_cjk".to_owned(), Arc::new(FontData::from_owned(bytes)));
            loaded_cjk = true;
            break;
        }
    }

    let mono_candidates = [
        r"C:\Windows\Fonts\CascadiaMono.ttf",
        r"C:\Windows\Fonts\CascadiaCode.ttf",
        r"C:\Windows\Fonts\consola.ttf",
        r"C:\Windows\Fonts\lucon.ttf",
    ];
    let mut loaded_mono = false;
    for path in mono_candidates {
        if let Ok(bytes) = std::fs::read(path) {
            fonts
                .font_data
                .insert("win_mono".to_owned(), Arc::new(FontData::from_owned(bytes)));
            loaded_mono = true;
            break;
        }
    }

    // Windows built-in Segoe UI Symbol for crisp geometric/UI symbols (arrows, checkmarks, gears, etc.)
    let mut loaded_sym = false;
    if let Ok(bytes) = std::fs::read(r"C:\Windows\Fonts\seguisym.ttf") {
        fonts
            .font_data
            .insert("win_sym".to_owned(), Arc::new(FontData::from_owned(bytes)));
        loaded_sym = true;
    }

    // Proportional: Microsoft YaHei first for crisp Chinese + Latin, Segoe UI Symbol second
    if let Some(fam) = fonts.families.get_mut(&FontFamily::Proportional) {
        if loaded_cjk {
            fam.insert(0, "win_cjk".to_owned());
        }
        if loaded_sym {
            let pos = if loaded_cjk { 1 } else { 0 };
            fam.insert(pos, "win_sym".to_owned());
        }
    }

    // Monospace: Cascadia Mono / Consolas first, CJK second, Symbol third
    if let Some(fam) = fonts.families.get_mut(&FontFamily::Monospace) {
        let mut pos = 0;
        if loaded_mono {
            fam.insert(pos, "win_mono".to_owned());
            pos += 1;
        }
        if loaded_cjk {
            fam.insert(pos, "win_cjk".to_owned());
            pos += 1;
        }
        if loaded_sym {
            fam.insert(pos, "win_sym".to_owned());
        }
    }

    ctx.set_fonts(fonts);

    // 2. Apply refined native dark theme (FerrumTerm Pro Slate)
    let mut visuals = Visuals::dark();
    visuals.dark_mode = true;
    visuals.panel_fill = BG_SIDEBAR;
    visuals.window_fill = Color32::from_rgb(17, 24, 39);
    visuals.extreme_bg_color = BG_ROOT;
    visuals.faint_bg_color = BG_SURFACE;
    visuals.window_stroke = Stroke::new(1.0, Color32::from_rgb(51, 68, 96));
    visuals.window_corner_radius = CornerRadius::same(6);
    visuals.menu_corner_radius = CornerRadius::same(5);
    visuals.override_text_color = Some(TEXT_PRIMARY);
    visuals.selection.bg_fill = Color32::from_rgba_unmultiplied(56, 189, 248, 70);
    visuals.selection.stroke = Stroke::new(1.0, ACCENT);
    visuals.hyperlink_color = ACCENT;

    visuals.widgets.noninteractive.bg_fill = BG_SIDEBAR;
    visuals.widgets.noninteractive.weak_bg_fill = BG_SURFACE;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0, BORDER);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0, TEXT_PRIMARY);
    visuals.widgets.noninteractive.corner_radius = CornerRadius::same(4);

    visuals.widgets.inactive.bg_fill = BG_SURFACE;
    visuals.widgets.inactive.weak_bg_fill = BG_SURFACE;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0, BORDER);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0, TEXT_PRIMARY);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(4);

    visuals.widgets.hovered.bg_fill = BG_SURFACE_HOVER;
    visuals.widgets.hovered.weak_bg_fill = BG_SURFACE_HOVER;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0, ACCENT);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0, Color32::WHITE);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(4);

    visuals.widgets.active.bg_fill = BG_ACTIVE_ROW;
    visuals.widgets.active.weak_bg_fill = BG_ACTIVE_ROW;
    visuals.widgets.active.bg_stroke = Stroke::new(1.0, ACCENT);
    visuals.widgets.active.fg_stroke = Stroke::new(1.0, Color32::WHITE);
    visuals.widgets.active.corner_radius = CornerRadius::same(4);

    let mut style = Style::default();
    style.visuals = visuals;
    style.spacing.item_spacing = egui::vec2(6.0, 4.0);
    style.spacing.button_padding = egui::vec2(8.0, 4.0);
    style.spacing.window_margin = egui::Margin::same(12);
    style.spacing.menu_margin = egui::Margin::same(6);
    style.spacing.scroll.bar_width = 8.0;
    ctx.set_theme(egui::Theme::Dark);
    ctx.set_style_of(egui::Theme::Dark, style);
}

pub fn protocol_badge(proto: ProtocolKind) -> (&'static str, Color32) {
    match proto {
        ProtocolKind::Ssh => ("SSH", GREEN),
        ProtocolKind::Rdp => ("RDP", BLUE),
        ProtocolKind::FerrumDesk => ("FDP", Color32::from_rgb(20, 184, 166)),
        ProtocolKind::Vnc => ("VNC", PURPLE),
        ProtocolKind::Telnet => ("TEL", AMBER),
        ProtocolKind::Serial => ("COM", ORANGE),
        ProtocolKind::Wsl => ("WSL", Color32::from_rgb(249, 115, 22)),
        ProtocolKind::LocalShell => ("SH", ACCENT),
        ProtocolKind::Sftp => ("FTP", GREEN),
        ProtocolKind::Browser => ("WEB", TEXT_SECONDARY),
    }
}

pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.1} MB", b / MB)
    } else if b >= KB {
        format!("{:.1} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}
