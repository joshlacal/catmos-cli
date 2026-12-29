use std::collections::HashSet;

use catbird_mls::client::ChannelNotificationMode;
use catbird_mls::metadata::ChannelPostPolicy;
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, List, ListItem};
use ratatui::Frame;

use crate::app::{ActiveWorkspaceScope, App, WorkspaceChannelItem, WorkspacePaneState};

/// Render the conversation or Workspace Category/`#channel` sidebar (`W1-8`, Spec §4.1).
///
/// - In `DirectMessages` scope: renders DMs & private MLS groups (preserving 100% existing UX
///   when zero workspaces exist).
/// - In `Workspace(idx)` scope: renders workspace header, collapsible `blue.catbird.chat.category`
///   sections, and `#channel` rows with `#` / lock (unlisted) / megaphone (`postPolicy != allMembers`)
///   / archived / muted indicators.
pub fn render(frame: &mut Frame, app: &App, area: Rect) {
    match app.active_scope {
        ActiveWorkspaceScope::DirectMessages => render_dm_sidebar(frame, app, area),
        ActiveWorkspaceScope::Workspace(ws_idx) => {
            if let Some(ws) = app.workspaces.get(ws_idx) {
                render_workspace_sidebar(frame, app, ws, area);
            } else {
                render_dm_sidebar(frame, app, area);
            }
        }
    }
}

fn render_dm_sidebar(frame: &mut Frame, app: &App, area: Rect) {
    let indices = app.visible_dm_convo_indices();
    let items: Vec<ListItem> = indices
        .into_iter()
        .filter_map(|i| app.conversations.get(i).map(|c| (i, c)))
        .map(|(i, convo)| {
            let is_active = i == app.active_convo;
            let has_unread = convo.unread_count > 0;

            let name = convo
                .alias
                .as_deref()
                .or(convo.name.as_deref())
                .unwrap_or(&convo.group_id[..8.min(convo.group_id.len())]);

            let style = if is_active {
                Style::default()
                    .fg(Color::White)
                    .add_modifier(Modifier::BOLD)
            } else if has_unread {
                Style::default().fg(Color::White)
            } else {
                Style::default().fg(Color::Gray)
            };

            let mut title_spans = Vec::new();
            if is_active {
                title_spans.push(Span::styled("\u{25b8} ", Style::default().fg(Color::Cyan)));
            } else if has_unread {
                title_spans.push(Span::styled("\u{25cf} ", Style::default().fg(Color::Green)));
            } else {
                title_spans.push(Span::raw("  "));
            }
            title_spans.push(Span::styled(name.to_string(), style));

            let mut lines = vec![Line::from(title_spans)];
            let dim = Style::default().fg(Color::DarkGray);
            let detail_text = match (convo.description.as_deref(), convo.avatar_bytes.is_some()) {
                (Some(desc), _) if !desc.is_empty() => {
                    Some(truncate_for_sidebar(desc, area.width as usize))
                }
                (_, true) => Some("[avatar]".to_string()),
                _ => None,
            };
            if let Some(detail) = detail_text {
                lines.push(Line::from(vec![Span::raw("  "), Span::styled(detail, dim)]));
            }

            ListItem::new(lines)
        })
        .collect();

    let title = if app.workspaces.is_empty() {
        " Conversations "
    } else {
        " DMs & Groups "
    };
    let block = Block::default()
        .borders(Borders::RIGHT)
        .border_style(Style::default().fg(Color::DarkGray))
        .title(title);

    let list = List::new(items).block(block);
    frame.render_widget(list, area);
}

fn render_workspace_sidebar(frame: &mut Frame, app: &App, ws: &WorkspacePaneState, area: Rect) {
    let active_convo_id = app
        .active_conversation()
        .map(|c| c.conversation_id.as_str());
    let mut items: Vec<ListItem> = Vec::new();

    // Workspace handle / offline subtitle.
    let mut header_spans = vec![Span::styled(
        truncate_for_sidebar(&format!("@{}", ws.handle), area.width as usize),
        Style::default().fg(Color::DarkGray),
    )];
    if ws.host_unreachable {
        header_spans.push(Span::styled(
            " [offline]",
            Style::default().fg(Color::Yellow),
        ));
    }
    items.push(ListItem::new(Line::from(header_spans)));

    let known_cats: HashSet<&str> = ws.categories.iter().map(|c| c.rkey.as_str()).collect();
    for cat in &ws.categories {
        let arrow = if cat.collapsed {
            "\u{25b8}"
        } else {
            "\u{25be}"
        };
        items.push(ListItem::new(Line::from(vec![Span::styled(
            format!("{arrow} {}", cat.name.to_uppercase()),
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        )])));
        if cat.collapsed {
            continue;
        }
        for ch in &ws.channels {
            if ch.category_rkey.as_deref() == Some(cat.rkey.as_str()) {
                items.push(render_channel_item(
                    app,
                    ch,
                    active_convo_id,
                    area.width as usize,
                ));
            }
        }
    }

    // Uncategorized channels.
    let uncategorized: Vec<&WorkspaceChannelItem> = ws
        .channels
        .iter()
        .filter(|ch| {
            ch.category_rkey
                .as_deref()
                .is_none_or(|rk| !known_cats.contains(rk))
        })
        .collect();
    if !uncategorized.is_empty() {
        if !ws.categories.is_empty() {
            items.push(ListItem::new(Line::from(vec![Span::styled(
                "\u{25be} CHANNELS",
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            )])));
        }
        for ch in uncategorized {
            items.push(render_channel_item(
                app,
                ch,
                active_convo_id,
                area.width as usize,
            ));
        }
    }

    let title = format!(
        " {} ",
        truncate_for_sidebar(&ws.display_name, area.width as usize)
    );
    let block = Block::default()
        .borders(Borders::RIGHT)
        .border_style(Style::default().fg(Color::DarkGray))
        .title(title);

    let list = List::new(items).block(block);
    frame.render_widget(list, area);
}

fn render_channel_item(
    app: &App,
    ch: &WorkspaceChannelItem,
    active_convo_id: Option<&str>,
    width: usize,
) -> ListItem<'static> {
    let is_active = active_convo_id == Some(ch.conversation_id.as_str());
    let unread = app
        .conversations
        .iter()
        .find(|c| c.conversation_id == ch.conversation_id)
        .map(|c| c.unread_count)
        .unwrap_or(0);

    let icon = if ch.unlisted {
        "\u{1f512}"
    } else if ch.post_policy != ChannelPostPolicy::AllMembers {
        "\u{1f4e3}"
    } else {
        "#"
    };

    let mode = app.effective_channel_notification_mode(&ch.conversation_id);
    let is_muted = ch.muted || mode == ChannelNotificationMode::Muted;

    let mut suffix = String::new();
    if ch.archived {
        suffix.push_str(" [arch]");
    } else if is_muted {
        suffix.push_str(" [muted]");
    } else if mode == ChannelNotificationMode::Mentions {
        suffix.push_str(" [@]");
    }
    if let Some(progress) = app.channel_verification_progress.get(&ch.conversation_id) {
        if progress.failed_leaves > 0 || !progress.quarantined_leaf_identities.is_empty() {
            suffix.push_str(" [D1!]");
        } else if !progress.fully_verified && progress.pending_leaves > 0 {
            suffix.push_str(" [D1~]");
        }
    }
    if !ch.joined {
        suffix.push_str(" [+]");
    }

    let style = if is_active {
        Style::default()
            .fg(Color::White)
            .add_modifier(Modifier::BOLD)
    } else if ch.archived || is_muted {
        Style::default().fg(Color::DarkGray)
    } else if unread > 0 && mode == ChannelNotificationMode::All {
        Style::default()
            .fg(Color::White)
            .add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(Color::Gray)
    };

    let marker = if is_active {
        Span::styled(" \u{25b8}", Style::default().fg(Color::Cyan))
    } else if unread > 0 && !is_muted && mode == ChannelNotificationMode::All {
        Span::styled(" \u{25cf}", Style::default().fg(Color::Green))
    } else {
        Span::raw("  ")
    };

    let base = format!("{icon}{}", ch.name.trim_start_matches('#'));
    let clipped = format_channel_label_preserving_suffix(&base, &suffix, width);
    ListItem::new(Line::from(vec![marker, Span::styled(clipped, style)]))
}

#[cfg(test)]
#[allow(clippy::items_after_test_module)]
mod tests {
    use super::{format_channel_label_preserving_suffix, truncate_for_sidebar};

    #[test]
    fn truncate_returns_empty_when_width_below_padding() {
        assert_eq!(truncate_for_sidebar("hello world", 0), "");
        assert_eq!(truncate_for_sidebar("hello world", 3), "");
        assert_eq!(truncate_for_sidebar("hello world", 4), "");
    }

    #[test]
    fn truncate_keeps_short_strings_intact() {
        assert_eq!(truncate_for_sidebar("hi", 22), "hi");
    }

    #[test]
    fn truncate_appends_ellipsis_when_clipping() {
        let out = truncate_for_sidebar("aaaaaaaaaaaaaaaaaaaa", 10);
        assert!(out.ends_with('\u{2026}'));
        // budget = 10 - 4 = 6; output must be at most 6 chars including ellipsis.
        assert!(out.chars().count() <= 6);
    }

    #[test]
    fn channel_label_preserves_status_suffix_when_name_is_long() {
        let out = format_channel_label_preserving_suffix("#engineering", " [@] [D1~]", 24);
        assert!(out.ends_with(" [@] [D1~]"), "unexpected label: {out}");
        assert!(out.chars().count() <= 20, "exceeded budget: {out}");

        let exact = format_channel_label_preserving_suffix("#engineering", " [muted]", 24);
        assert_eq!(exact, "#engineering [muted]");
    }
}

/// Format a channel label for the sidebar, truncating the channel name before
/// any status suffix (`[@]`, `[muted]`, `[D1~]`, `[D1!]`) so push-mode and D-1
/// indicators remain visible at standard sidebar widths.
fn format_channel_label_preserving_suffix(base: &str, suffix: &str, width: usize) -> String {
    let budget = width.saturating_sub(4);
    if budget == 0 {
        return String::new();
    }
    let suffix_len = suffix.chars().count();
    if suffix_len == 0 {
        return truncate_for_sidebar(base, width);
    }
    if base.chars().count() + suffix_len <= budget {
        return format!("{base}{suffix}");
    }
    if budget <= suffix_len + 2 {
        return truncate_for_sidebar(&format!("{base}{suffix}"), width);
    }
    let name_budget = budget - suffix_len;
    let mut clipped_name = String::with_capacity(name_budget);
    for (taken, ch) in base.chars().enumerate() {
        if taken + 1 >= name_budget {
            clipped_name.push('\u{2026}');
            break;
        }
        clipped_name.push(ch);
    }
    format!("{clipped_name}{suffix}")
}

/// Trim `s` to fit roughly within the sidebar's width, accounting for the
/// 2-char indent + 1-char border on the right. Adds a Unicode ellipsis when
/// truncated. `width` is the area width, may be zero on first render.
fn truncate_for_sidebar(s: &str, width: usize) -> String {
    let budget = width.saturating_sub(4); // 2 for indent, 2 slack for border/ellipsis
    if budget == 0 {
        return String::new();
    }
    let mut out = String::with_capacity(budget);
    for (taken, ch) in s.chars().enumerate() {
        if taken + 1 >= budget {
            out.push('\u{2026}');
            return out;
        }
        out.push(ch);
    }
    out
}
