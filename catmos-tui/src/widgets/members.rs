use ratatui::layout::Rect;
use ratatui::style::{Color, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, List, ListItem};
use ratatui::Frame;

use crate::app::App;

/// Render the member panel on the right side.
pub fn render(frame: &mut Frame, app: &App, area: Rect) {
    let members = app
        .active_conversation()
        .map(|c| &c.members[..])
        .unwrap_or(&[]);

    let inner_width = area.width.saturating_sub(1) as usize;
    let items: Vec<ListItem> = members
        .iter()
        .map(|member| {
            let display = app.display_name(&member.user_did);
            let is_dormant = app.is_member_dormant_in_active_convo(&member.user_did);
            let name_style = if is_dormant {
                Style::default().fg(Color::DarkGray)
            } else {
                Style::default().fg(Color::White)
            };

            let mut badge_spans: Vec<Span<'static>> = Vec::new();
            if member.is_admin {
                badge_spans.push(Span::styled("[admin]", Style::default().fg(Color::Yellow)));
            } else if member.is_moderator {
                badge_spans.push(Span::styled("[mod]", Style::default().fg(Color::Cyan)));
            }
            if is_dormant {
                if !badge_spans.is_empty() {
                    badge_spans.push(Span::raw(" "));
                }
                badge_spans.push(Span::styled(
                    "[dormant]",
                    Style::default().fg(Color::DarkGray),
                ));
            }

            if badge_spans.is_empty() {
                return ListItem::new(Line::from(vec![Span::styled(display, name_style)]));
            }

            let badge_len: usize = badge_spans.iter().map(|s| s.content.chars().count()).sum();
            if display.chars().count() + 1 + badge_len <= inner_width {
                let mut spans = vec![Span::styled(display, name_style), Span::raw(" ")];
                spans.extend(badge_spans);
                ListItem::new(Line::from(spans))
            } else {
                let mut second_line = vec![Span::raw("  ")];
                second_line.extend(badge_spans);
                ListItem::new(vec![
                    Line::from(vec![Span::styled(display, name_style)]),
                    Line::from(second_line),
                ])
            }
        })
        .collect();

    let block = Block::default()
        .borders(Borders::LEFT)
        .border_style(Style::default().fg(Color::DarkGray))
        .title(" Members ");

    let list = List::new(items).block(block);
    frame.render_widget(list, area);
}
