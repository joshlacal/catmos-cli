use catbird_mls::client::{ChannelNotificationMode, ChannelScrollbackSource};
use catmos_core::groups::format_history_visibility_short;
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;
use ratatui::Frame;

use crate::app::App;

/// Render the 1-line status bar at the top of the screen.
pub fn render(frame: &mut Frame, app: &App, area: Rect) {
    let bg = Style::default().bg(Color::DarkGray).fg(Color::White);

    let account = app.service.did();
    let account_display = if account.is_empty() {
        "not logged in"
    } else {
        account
    };

    let mut parts: Vec<Span> = vec![
        Span::styled(" catmos", bg.fg(Color::Cyan)),
        Span::styled(" \u{00b7} ", bg),
        Span::styled(account_display, bg),
    ];

    if let Some((ws, ch)) = app.active_channel_context() {
        parts.push(Span::styled(" \u{00b7} ", bg));
        parts.push(Span::styled(
            format!("@{} #{}", ws.display_name, ch.name.trim_start_matches('#')),
            bg.fg(Color::Yellow),
        ));
        if let Some(convo) = app.active_conversation() {
            parts.push(Span::styled(
                format!(
                    " \u{00b7} epoch {} \u{00b7} {} members",
                    convo.epoch,
                    convo.members.len()
                ),
                bg,
            ));
        }
        if ch.archived {
            parts.push(Span::styled(" [archived]", bg.fg(Color::Gray)));
        }
        let push_mode = app.effective_channel_notification_mode(&ch.conversation_id);
        let push_style = match push_mode {
            ChannelNotificationMode::All => bg.fg(Color::Cyan),
            ChannelNotificationMode::Mentions => bg.fg(Color::Yellow),
            ChannelNotificationMode::Muted => bg.fg(Color::Gray),
        };
        parts.push(Span::styled(
            format!(" [push:{}]", push_mode.as_wire_str()),
            push_style,
        ));
        if let Some(vis) = app.active_channel_history_visibility() {
            parts.push(Span::styled(
                format!(" [hist:{}]", format_history_visibility_short(vis)),
                bg.fg(Color::LightCyan),
            ));
        }
        if let Some(era) = app.active_channel_era_state() {
            parts.push(Span::styled(
                format!(" [era:{}]", era.era_id),
                bg.fg(Color::Gray),
            ));
        }
        if let Some(src) = app.active_channel_scrollback_source() {
            let (src_lbl, src_color) = match src {
                ChannelScrollbackSource::ArchiveIndexer => ("indexer", Color::LightGreen),
                ChannelScrollbackSource::IndexerWithShardFallback => ("fallback", Color::Yellow),
                ChannelScrollbackSource::PerEraOwnerShards => ("shards", Color::Yellow),
            };
            parts.push(Span::styled(format!(" [src:{src_lbl}]"), bg.fg(src_color)));
        }
        if app.has_channel_auth_outage_banner() {
            parts.push(Span::styled(
                " [STALE-ALLOW]",
                bg.fg(Color::Yellow).add_modifier(Modifier::BOLD),
            ));
        }
    } else if let Some(convo) = app.active_conversation() {
        let name = convo
            .alias
            .as_deref()
            .or(convo.name.as_deref())
            .unwrap_or(&convo.group_id[..8.min(convo.group_id.len())]);

        parts.push(Span::styled(" \u{00b7} ", bg));
        parts.push(Span::styled(name.to_string(), bg.fg(Color::Yellow)));
        parts.push(Span::styled(
            format!(
                " \u{00b7} epoch {} \u{00b7} {} members",
                convo.epoch,
                convo.members.len()
            ),
            bg,
        ));
    }

    if let Some(progress) = app.active_channel_verification_progress() {
        let (d1_text, d1_color) =
            if progress.failed_leaves > 0 || !progress.quarantined_leaf_identities.is_empty() {
                (
                    format!(
                        " [D-1:! {}/{} ({} failed)]",
                        progress.verified_leaves, progress.total_leaves, progress.failed_leaves
                    ),
                    Color::LightRed,
                )
            } else if progress.fully_verified && progress.pending_leaves == 0 {
                (" [D-1:\u{2713}]".to_string(), Color::LightGreen)
            } else {
                (
                    format!(
                        " [D-1:{}/{}]",
                        progress.verified_leaves, progress.total_leaves
                    ),
                    Color::Yellow,
                )
            };
        parts.push(Span::styled(d1_text, bg.fg(d1_color)));
    }

    parts.push(Span::styled(" · ", bg));
    parts.push(Span::styled(app.status.clone(), bg.fg(Color::LightGreen)));

    // Pad the rest of the line with background color
    let content_len: usize = parts.iter().map(|s| s.content.len()).sum();
    let padding = if area.width as usize > content_len {
        " ".repeat(area.width as usize - content_len)
    } else {
        String::new()
    };
    parts.push(Span::styled(padding, bg));

    let line = Line::from(parts);
    let bar = Paragraph::new(line);
    frame.render_widget(bar, area);
}
