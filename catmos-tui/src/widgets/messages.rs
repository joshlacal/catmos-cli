use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;
use ratatui::Frame;

use catmos_core::sanitize::{sanitize_multiline, sanitize_single_line};
use catmos_core::types::MessageContent;

use crate::app::{App, InlineNoticeSeverity};

/// Color palette for sender names, indexed by hashing the DID.
const SENDER_COLORS: &[Color] = &[
    Color::Cyan,
    Color::Green,
    Color::Yellow,
    Color::Blue,
    Color::Magenta,
    Color::Red,
    Color::LightCyan,
    Color::LightGreen,
    Color::LightYellow,
    Color::LightBlue,
    Color::LightMagenta,
    Color::LightRed,
];

/// Simple hash of a DID string to pick a consistent color.
fn did_color(did: &str) -> Color {
    let hash = did
        .bytes()
        .fold(0u32, |acc, b| acc.wrapping_mul(31).wrapping_add(b as u32));
    SENDER_COLORS[hash as usize % SENDER_COLORS.len()]
}

/// Render the message list and non-blocking inline P0 S4 security notices.
pub fn render(frame: &mut Frame, app: &App, area: Rect) {
    let inline_notices = app.active_inline_security_notices();
    if app.messages.is_empty() && inline_notices.is_empty() {
        let empty_copy = if app.active_conversation().is_none() {
            "  No conversation selected. Press ^N for group commands or ^K for shortcuts."
        } else {
            "  No messages yet. Send one with Enter."
        };
        let placeholder = Paragraph::new(empty_copy).style(Style::default().fg(Color::DarkGray));
        frame.render_widget(placeholder, area);
        return;
    }

    let my_did = app.service.did();
    let height = area.height as usize;

    // Build lines from messages, filtering out decryption failures
    let mut lines: Vec<Line> = Vec::new();
    let mut shown_join_marker = false;

    for msg in &app.messages {
        // Skip locally-recorded decryption failures (pre-join messages we can't read).
        // Peer-authored JSON payloads can never construct `LocalDecryptionFailure`.
        match &msg.content {
            MessageContent::LocalDecryptionFailure => {
                if !shown_join_marker {
                    shown_join_marker = true;
                    // We'll add the join marker after skipping all old messages
                }
                continue;
            }
            MessageContent::Unknown => continue,
            _ => {}
        }

        // Insert "joined" marker before first readable message
        if shown_join_marker {
            shown_join_marker = false; // only show once
            lines.push(Line::from(Span::styled(
                "  ── You joined this conversation ──",
                Style::default().fg(Color::DarkGray),
            )));
        }

        let timestamp = msg.created_at.format("%H:%M").to_string();
        let sender = msg.sender_did.as_deref().unwrap_or("unknown");
        let bare_sender = sender.split('#').next().unwrap_or(sender);

        let sender_display = if bare_sender == my_did {
            "you".to_string()
        } else {
            sanitize_single_line(&app.display_name(bare_sender))
        };

        let color = if bare_sender == my_did {
            Color::Cyan
        } else {
            did_color(bare_sender)
        };

        let content_text = match &msg.content {
            MessageContent::Text(text) => sanitize_multiline(text),
            MessageContent::Reaction { emoji, .. } => {
                format!("[reaction: {}]", sanitize_single_line(emoji))
            }
            MessageContent::System(text) => sanitize_single_line(text),
            _ => continue,
        };

        let mut content_lines = content_text.split('\n');
        let first_line = content_lines.next().unwrap_or_default().to_string();
        lines.push(Line::from(vec![
            Span::styled(
                format!("{timestamp} "),
                Style::default().fg(Color::DarkGray),
            ),
            Span::styled(format!("{sender_display}: "), Style::default().fg(color)),
            Span::raw(first_line),
        ]));
        for continuation in content_lines {
            lines.push(Line::from(vec![
                Span::raw("      "),
                Span::raw(continuation.to_string()),
            ]));
        }
    }

    // If all messages were undecryptable, still show the join marker
    if shown_join_marker {
        lines.push(Line::from(Span::styled(
            "  ── You joined this conversation ──",
            Style::default().fg(Color::DarkGray),
        )));
    }

    // Append non-blocking inline security notices (peer new device, peer safety-key change,
    // witness anomaly, or unexpected own leaf).
    for notice in inline_notices {
        let (badge, style) = match notice.severity {
            InlineNoticeSeverity::Critical => (
                "[SECURITY] ",
                Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
            ),
            InlineNoticeSeverity::Warning => (
                "[SAFETY] ",
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD),
            ),
            InlineNoticeSeverity::Info => ("[NOTICE] ", Style::default().fg(Color::LightYellow)),
        };
        let clean_ts = sanitize_single_line(&notice.timestamp);
        let clean_text = sanitize_single_line(&notice.text);
        lines.push(Line::from(vec![
            Span::styled(format!("{clean_ts} "), Style::default().fg(Color::DarkGray)),
            Span::styled(badge, style),
            Span::styled(clean_text, style),
        ]));
        if let Some(hint) = notice.action_hint {
            let clean_hint = sanitize_single_line(&hint);
            lines.push(Line::from(vec![
                Span::styled("      ↳ ", Style::default().fg(Color::DarkGray)),
                Span::styled(clean_hint, style),
            ]));
        }
    }

    // Apply scroll offset: show lines ending at (len - scroll_offset)
    let total = lines.len();
    let end = total.saturating_sub(app.scroll_offset);
    let start = end.saturating_sub(height);
    let visible: Vec<Line> = lines.into_iter().skip(start).take(end - start).collect();

    let paragraph = Paragraph::new(visible);
    frame.render_widget(paragraph, area);
}
