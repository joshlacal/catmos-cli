use ratatui::layout::Rect;
use ratatui::style::{Color, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;
use ratatui::Frame;

use catmos_core::sanitize::sanitize_single_line;

use crate::app::{short_prefix, App};

/// Pick a semantic foreground color for the status message based on severity.
pub fn status_color(status: &str) -> Color {
    let lower = status.to_ascii_lowercase();
    if lower.contains("failed")
        || lower.contains("unavailable")
        || lower.contains("paused")
        || lower.contains("error")
        || lower.starts_with("no active conversation")
    {
        Color::LightRed
    } else if lower.contains("disabled")
        || lower.contains("pending")
        || lower.contains("waiting")
        || lower.contains("sending")
        || lower.contains("approving")
        || lower.contains("revoking")
        || lower.contains("fetching")
        || lower.contains("proposed")
    {
        Color::Yellow
    } else {
        Color::LightGreen
    }
}

/// Render the 1-line status bar at the top of the screen.
pub fn render(frame: &mut Frame, app: &App, area: Rect) {
    let bg = Style::default().bg(Color::DarkGray).fg(Color::White);

    let account = sanitize_single_line(app.service.did());
    let account_display = if account.is_empty() {
        "not logged in".to_string()
    } else {
        account
    };
    let status_text = sanitize_single_line(&app.status);
    let status_fg = status_color(&status_text);

    let mut parts: Vec<Span> = vec![
        Span::styled(" catmos", bg.fg(Color::Cyan)),
        Span::styled(" \u{00b7} ", bg),
        Span::styled(account_display, bg),
    ];

    if let Some(convo) = app.active_conversation() {
        let raw_name = convo
            .alias
            .as_deref()
            .or(convo.name.as_deref())
            .unwrap_or_else(|| short_prefix(&convo.group_id, 8));
        let name = sanitize_single_line(raw_name);

        parts.push(Span::styled(" \u{00b7} ", bg));
        parts.push(Span::styled(name, bg.fg(Color::Yellow)));
        parts.push(Span::styled(
            format!(
                " \u{00b7} epoch {} \u{00b7} {} members",
                convo.epoch,
                convo.members.len()
            ),
            bg,
        ));
    }

    parts.push(Span::styled(" \u{00b7} ", bg));
    parts.push(Span::styled(status_text.clone(), bg.fg(status_fg)));

    let mut line = Line::from(parts);
    if line.width() > usize::from(area.width) {
        line = Line::from(vec![
            Span::styled(" catmos · ", bg.fg(Color::Cyan)),
            Span::styled(status_text, bg.fg(status_fg)),
        ]);
    }
    let bar = Paragraph::new(line).style(bg);
    frame.render_widget(bar, area);
}
