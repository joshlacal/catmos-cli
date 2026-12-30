use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;
use ratatui::Frame;

use catmos_core::sanitize::sanitize_single_line;

use crate::app::{App, SecurityBannerSeverity};

/// Render the persistent, non-dismissible top-level P0 S4 security alert banner.
pub fn render(frame: &mut Frame, app: &App, area: Rect) {
    let Some(banner) = app.security_banner_for_width(area.width) else {
        return;
    };
    let (head_style, hint_style) = match banner.severity {
        SecurityBannerSeverity::Critical => (
            Style::default()
                .bg(Color::Red)
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
            Style::default().bg(Color::Red).fg(Color::Yellow),
        ),
        SecurityBannerSeverity::Warning => (
            Style::default()
                .bg(Color::Yellow)
                .fg(Color::Black)
                .add_modifier(Modifier::BOLD),
            Style::default().bg(Color::Yellow).fg(Color::Black),
        ),
    };

    let pad = |s: &str| {
        let len = s.chars().count();
        let width = area.width as usize;
        if width > len {
            format!("{s}{}", " ".repeat(width - len))
        } else {
            s.to_string()
        }
    };

    let clean_headline = sanitize_single_line(&banner.headline);
    let clean_hint = sanitize_single_line(&banner.action_hint);

    let line1 = Line::from(Span::styled(
        pad(&format!(" ! {clean_headline}")),
        head_style,
    ));
    let line2 = Line::from(Span::styled(pad(&format!("   {clean_hint}")), hint_style));

    let widget = Paragraph::new(vec![line1, line2]);
    frame.render_widget(widget, area);
}
