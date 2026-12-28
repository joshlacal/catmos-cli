//! Left Workspace Rail widget for `catmos-tui` (`W1-8`, Spec §4.1).
//!
//! Displays `[0] DMs` (DMs & private MLS groups with aggregate unread count) above a divider,
//! followed by numbered Atmosphere Group workspaces (`[1]`, `[2]`, ...). Auto-hidden when the user
//! has zero workspaces (`ctl #2`).

use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, List, ListItem};
use ratatui::Frame;

use crate::app::{ActiveWorkspaceScope, App};

pub fn render(frame: &mut Frame, app: &App, area: Rect) {
    let mut items: Vec<ListItem> = Vec::new();
    let max_label = (area.width as usize).saturating_sub(6).max(3);

    // 1. Top entry: DMs & Private Groups (`Alt+0`).
    let dm_active = app.active_scope == ActiveWorkspaceScope::DirectMessages;
    let dm_unread = app.dm_unread_count();
    let dm_style = if dm_active {
        Style::default()
            .fg(Color::Cyan)
            .add_modifier(Modifier::BOLD)
    } else if dm_unread > 0 {
        Style::default().fg(Color::White)
    } else {
        Style::default().fg(Color::Gray)
    };
    let mut dm_spans = vec![
        Span::styled(
            if dm_active { "\u{25b8}" } else { " " },
            Style::default().fg(Color::Cyan),
        ),
        Span::styled("[0] DMs", dm_style),
    ];
    if dm_unread > 0 {
        dm_spans.push(Span::styled(
            format!(" ({dm_unread})"),
            Style::default().fg(Color::Green),
        ));
    }
    items.push(ListItem::new(Line::from(dm_spans)));

    // 2. Divider.
    let divider_w = (area.width as usize).saturating_sub(2).max(4);
    items.push(ListItem::new(Line::from(Span::styled(
        "\u{2500}".repeat(divider_w),
        Style::default().fg(Color::DarkGray),
    ))));

    // 3. Atmosphere Group Workspaces (`Alt+1`..`Alt+9`).
    for (idx, ws) in app.workspaces.iter().enumerate() {
        let is_active = app.active_scope == ActiveWorkspaceScope::Workspace(idx);
        let unread = app.workspace_unread_count(idx);
        let style = if is_active {
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD)
        } else if unread > 0 {
            Style::default().fg(Color::White)
        } else {
            Style::default().fg(Color::Gray)
        };
        let label = compact_workspace_label(&ws.display_name, &ws.handle, max_label);
        let prefix = if idx < 9 {
            format!("[{}] ", idx + 1)
        } else {
            "[-] ".to_string()
        };
        let mut spans = vec![
            Span::styled(
                if is_active { "\u{25b8}" } else { " " },
                Style::default().fg(Color::Yellow),
            ),
            Span::styled(format!("{prefix}{label}"), style),
        ];
        if unread > 0 {
            spans.push(Span::styled(" \u{25cf}", Style::default().fg(Color::Green)));
        }
        items.push(ListItem::new(Line::from(spans)));
    }

    let block = Block::default()
        .borders(Borders::RIGHT)
        .border_style(Style::default().fg(Color::DarkGray))
        .title(" Spaces ");

    let list = List::new(items).block(block);
    frame.render_widget(list, area);
}

fn compact_workspace_label(display_name: &str, handle: &str, max_chars: usize) -> String {
    let raw = if !display_name.trim().is_empty() {
        display_name.trim()
    } else {
        handle.split('.').next().unwrap_or(handle).trim()
    };
    let mut out = String::new();
    for (i, ch) in raw.chars().enumerate() {
        if i + 1 >= max_chars && raw.chars().count() > max_chars {
            out.push('\u{2026}');
            break;
        }
        out.push(ch);
    }
    out
}
