//! One accent, one dim, three state colours, and a symbol set that degrades to
//! ASCII. Nothing here knows about layout.

use ratatui::style::{Color, Modifier, Style};
use ratatui::symbols::border;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Depth {
    True,
    Ansi256,
    Ansi16,
    None,
}

#[derive(Debug, Clone, Copy)]
pub struct Theme {
    pub depth: Depth,
    pub ascii: bool,
}

impl Theme {
    /// `COLORTERM` is the only reliable hint; `TERM` covers the rest.
    pub fn detect(no_color: bool, ascii: bool) -> Self {
        let depth = if no_color || std::env::var("NO_COLOR").is_ok() {
            Depth::None
        } else {
            let colorterm = std::env::var("COLORTERM")
                .unwrap_or_default()
                .to_lowercase();
            let term = std::env::var("TERM").unwrap_or_default().to_lowercase();
            if colorterm.contains("truecolor") || colorterm.contains("24bit") {
                Depth::True
            } else if term.contains("256") || colorterm.contains("256") {
                Depth::Ansi256
            } else if term.contains("color") || term.contains("xterm") || term.contains("screen") {
                Depth::Ansi16
            } else {
                Depth::None
            }
        };
        Theme { depth, ascii }
    }

    fn colour(&self, truecolour: (u8, u8, u8), indexed: u8, basic: Color) -> Color {
        match self.depth {
            Depth::True => Color::Rgb(truecolour.0, truecolour.1, truecolour.2),
            Depth::Ansi256 => Color::Indexed(indexed),
            Depth::Ansi16 => basic,
            Depth::None => Color::Reset,
        }
    }

    pub fn accent(&self) -> Style {
        Style::default().fg(self.colour((0x7d, 0xd3, 0xfc), 117, Color::Cyan))
    }

    pub fn dim(&self) -> Style {
        Style::default().fg(self.colour((0x6b, 0x72, 0x80), 244, Color::DarkGray))
    }

    pub fn ok(&self) -> Style {
        Style::default().fg(self.colour((0x4a, 0xde, 0x80), 114, Color::Green))
    }

    pub fn warn(&self) -> Style {
        Style::default().fg(self.colour((0xfb, 0xbf, 0x24), 221, Color::Yellow))
    }

    pub fn bad(&self) -> Style {
        Style::default().fg(self.colour((0xf8, 0x71, 0x71), 203, Color::Red))
    }

    pub fn strong(&self) -> Style {
        Style::default().add_modifier(Modifier::BOLD)
    }

    pub fn selected_row(&self) -> Style {
        match self.depth {
            Depth::True => Style::default()
                .bg(Color::Rgb(0x1e, 0x29, 0x3b))
                .add_modifier(Modifier::BOLD),
            Depth::Ansi256 => Style::default()
                .bg(Color::Indexed(236))
                .add_modifier(Modifier::BOLD),
            Depth::Ansi16 => Style::default().add_modifier(Modifier::BOLD),
            Depth::None => Style::default().add_modifier(Modifier::BOLD),
        }
    }

    pub fn border_set(&self) -> border::Set {
        if self.ascii {
            border::Set {
                top_left: "+",
                top_right: "+",
                bottom_left: "+",
                bottom_right: "+",
                vertical_left: "|",
                vertical_right: "|",
                horizontal_top: "-",
                horizontal_bottom: "-",
            }
        } else {
            border::PLAIN
        }
    }

    pub fn marker(&self) -> &'static str {
        if self.ascii {
            "> "
        } else {
            "▸ "
        }
    }

    pub fn rule(&self) -> &'static str {
        if self.ascii {
            "-"
        } else {
            "─"
        }
    }

    pub fn dot(&self, tone: Tone) -> (&'static str, Style) {
        let symbol = if self.ascii { "*" } else { "●" };
        let style = match tone {
            Tone::Ok => self.ok(),
            Tone::Warn => self.warn(),
            Tone::Bad => self.bad(),
        };
        (symbol, style)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    Ok,
    Warn,
    Bad,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_colour_is_respected() {
        std::env::set_var("NO_COLOR", "1");
        let theme = Theme::detect(false, false);
        assert_eq!(theme.depth, Depth::None);
        std::env::remove_var("NO_COLOR");
    }

    #[test]
    fn ascii_swaps_the_glyphs() {
        let theme = Theme {
            depth: Depth::None,
            ascii: true,
        };
        assert_eq!(theme.marker(), "> ");
        assert_eq!(theme.rule(), "-");
        assert_eq!(theme.dot(Tone::Ok).0, "*");
    }

    #[test]
    fn unicode_is_the_default() {
        let theme = Theme {
            depth: Depth::None,
            ascii: false,
        };
        assert_eq!(theme.marker(), "▸ ");
        assert_eq!(theme.dot(Tone::Bad).0, "●");
    }
}
