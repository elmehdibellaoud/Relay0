use iced::widget::{button, container, text_input};
use iced::{Background, Border, Color, Shadow, Theme};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColorMode {
    Dark,
    Light,
}

#[derive(Debug, Clone, Copy)]
pub struct Palette {
    pub bg_canvas: Color,
    pub bg_pane: Color,
    pub bg_bar: Color,
    pub bg_hover: Color,
    pub bg_selected: Color,
    pub border: Color,
    pub border_focus: Color,
    pub text_primary: Color,
    pub text_secondary: Color,
    pub text_muted: Color,
    pub accent: Color,
    pub self_nick: Color,
    pub peer_nick: Color,
    pub ok: Color,
    pub warn: Color,
    pub err: Color,
}

pub fn palette(mode: ColorMode) -> Palette {
    match mode {
        ColorMode::Dark => Palette {
            bg_canvas: Color::from_rgb8(0x0A, 0x0C, 0x10),
            bg_pane: Color::from_rgb8(0x0F, 0x12, 0x17),
            bg_bar: Color::from_rgb8(0x14, 0x18, 0x1F),
            bg_hover: Color::from_rgb8(0x18, 0x1D, 0x26),
            bg_selected: Color::from_rgb8(0x1B, 0x24, 0x30),
            border: Color::from_rgb8(0x2A, 0x31, 0x3D),
            border_focus: Color::from_rgb8(0x5C, 0xE1, 0xE6),
            text_primary: Color::from_rgb8(0xE6, 0xEA, 0xF0),
            text_secondary: Color::from_rgb8(0x9A, 0xA4, 0xB2),
            text_muted: Color::from_rgb8(0x63, 0x6D, 0x7B),
            accent: Color::from_rgb8(0x5C, 0xE1, 0xE6),
            self_nick: Color::from_rgb8(0x5C, 0xE1, 0xE6),
            peer_nick: Color::from_rgb8(0xC6, 0xA0, 0xF6),
            ok: Color::from_rgb8(0x98, 0xC3, 0x79),
            warn: Color::from_rgb8(0xE5, 0xC0, 0x7B),
            err: Color::from_rgb8(0xE0, 0x6C, 0x75),
        },
        ColorMode::Light => Palette {
            bg_canvas: Color::from_rgb8(0xF6, 0xF7, 0xF9),
            bg_pane: Color::from_rgb8(0xFF, 0xFF, 0xFF),
            bg_bar: Color::from_rgb8(0xEB, 0xEE, 0xF3),
            bg_hover: Color::from_rgb8(0xE4, 0xE8, 0xF0),
            bg_selected: Color::from_rgb8(0xDC, 0xE6, 0xF5),
            border: Color::from_rgb8(0xC0, 0xC8, 0xD4),
            border_focus: Color::from_rgb8(0x0B, 0x6E, 0x99),
            text_primary: Color::from_rgb8(0x16, 0x1B, 0x22),
            text_secondary: Color::from_rgb8(0x4B, 0x55, 0x63),
            text_muted: Color::from_rgb8(0x74, 0x7F, 0x8F),
            accent: Color::from_rgb8(0x0B, 0x6E, 0x99),
            self_nick: Color::from_rgb8(0x0B, 0x6E, 0x99),
            peer_nick: Color::from_rgb8(0x7C, 0x3A, 0xED),
            ok: Color::from_rgb8(0x1F, 0x7A, 0x3E),
            warn: Color::from_rgb8(0xA6, 0x63, 0x00),
            err: Color::from_rgb8(0xC0, 0x2A, 0x33),
        },
    }
}

pub fn box_style(bg: Color, border: Option<Color>) -> impl Fn(&Theme) -> container::Style {
    move |_theme| container::Style {
        background: Some(Background::Color(bg)),
        border: Border {
            color: border.unwrap_or(Color::TRANSPARENT),
            width: if border.is_some() { 1.0 } else { 0.0 },
            radius: 0.0.into(),
        },
        shadow: Shadow::default(),
        text_color: None,
    }
}

pub fn tui_row_button(p: Palette, selected: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_theme, status| {
        let bg = if selected {
            p.bg_selected
        } else if matches!(status, button::Status::Hovered | button::Status::Pressed) {
            p.bg_hover
        } else {
            Color::TRANSPARENT
        };
        button::Style {
            background: Some(Background::Color(bg)),
            text_color: if selected { p.accent } else { p.text_primary },
            border: Border {
                color: Color::TRANSPARENT,
                width: 0.0,
                radius: 0.0.into(),
            },
            shadow: Shadow::default(),
        }
    }
}

pub fn tui_cmd_button(p: Palette, active: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_theme, status| {
        let hovered = matches!(status, button::Status::Hovered | button::Status::Pressed);
        let bg = if hovered {
            p.bg_selected
        } else if active {
            p.bg_hover
        } else {
            Color::TRANSPARENT
        };
        button::Style {
            background: Some(Background::Color(bg)),
            text_color: if active || hovered { p.accent } else { p.text_secondary },
            border: Border {
                color: if active || hovered { p.border_focus } else { p.border },
                width: 1.0,
                radius: 0.0.into(),
            },
            shadow: Shadow::default(),
        }
    }
}

pub fn tui_input_style(p: Palette) -> impl Fn(&Theme, text_input::Status) -> text_input::Style {
    move |_theme, status| {
        let border_color = match status {
            text_input::Status::Focused => p.border_focus,
            text_input::Status::Hovered => p.text_muted,
            _ => p.border,
        };
        text_input::Style {
            background: Background::Color(p.bg_canvas),
            border: Border {
                color: border_color,
                width: 1.0,
                radius: 0.0.into(),
            },
            icon: p.text_muted,
            placeholder: p.text_muted,
            value: p.text_primary,
            selection: p.bg_selected,
        }
    }
}

pub fn tui_bare_input_style(p: Palette) -> impl Fn(&Theme, text_input::Status) -> text_input::Style {
    move |_theme, _status| text_input::Style {
        background: Background::Color(Color::TRANSPARENT),
        border: Border {
            color: Color::TRANSPARENT,
            width: 0.0,
            radius: 0.0.into(),
        },
        icon: p.text_muted,
        placeholder: p.text_muted,
        value: p.text_primary,
        selection: p.bg_selected,
    }
}
