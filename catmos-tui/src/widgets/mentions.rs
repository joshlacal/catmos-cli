use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, List, ListItem};
use ratatui::Frame;

use catmos_core::sanitize::sanitize_single_line;

use crate::app::App;

/// Maximum number of suggestion rows shown simultaneously in the mention popup.
pub const MAX_VISIBLE_SUGGESTIONS: usize = 5;

/// Compute the popup rectangle anchored directly above `input_area` and bounded
/// within `middle_area` vertically and `input_area` horizontally.
pub fn popup_rect(app: &App, middle_area: Rect, input_area: Rect) -> Option<Rect> {
    if !app.is_mention_popup_open() {
        return None;
    }

    let max_rows = (middle_area.height as usize)
        .saturating_sub(2)
        .min(MAX_VISIBLE_SUGGESTIONS);
    if max_rows == 0 || input_area.width < 6 {
        return None;
    }

    let visible_rows = app.mentions.suggestions.len().min(max_rows);
    let popup_height = (visible_rows + 2) as u16;

    let longest_item = app
        .mentions
        .suggestions
        .iter()
        .map(|c| {
            let clean_handle = sanitize_single_line(&c.handle);
            let mut len = 3 + clean_handle.chars().count(); // "▸ @" + handle
            if let Some(ref name) = c.display_name {
                let clean_name = sanitize_single_line(name);
                len += 2 + clean_name.chars().count();
            }
            len
        })
        .max()
        .unwrap_or(0);

    let max_width = input_area.width.min(56);
    let min_width = 24u16.min(max_width);
    let desired_width = (longest_item.saturating_add(4) as u16).clamp(min_width, max_width);

    // Anchor horizontally near the triggering `@` character column, clamped to input_area.
    let trigger_byte = app.mentions.trigger_start.min(app.input.len());
    let trigger_col = if app.input.is_char_boundary(trigger_byte) {
        app.input[..trigger_byte].chars().count() as u16
    } else {
        0
    };
    let max_x = input_area
        .x
        .saturating_add(input_area.width.saturating_sub(desired_width));
    let popup_x = input_area.x.saturating_add(trigger_col).min(max_x);
    let popup_y = input_area.y.saturating_sub(popup_height);

    Some(Rect {
        x: popup_x,
        y: popup_y,
        width: desired_width,
        height: popup_height,
    })
}

/// Render the local `@handle` mention autocomplete popup directly above the
/// input bar when active.
pub fn render(frame: &mut Frame, app: &App, middle_area: Rect, input_area: Rect) {
    let Some(rect) = popup_rect(app, middle_area, input_area) else {
        return;
    };

    let suggestions = &app.mentions.suggestions;
    let total = suggestions.len();
    let visible_rows = (rect.height as usize).saturating_sub(2).min(total);
    if visible_rows == 0 {
        return;
    }

    let selected = app.mentions.selected.min(total.saturating_sub(1));
    let window_start = if selected < visible_rows {
        0
    } else {
        (selected + 1).saturating_sub(visible_rows)
    };
    let window_end = (window_start + visible_rows).min(total);
    let inner_width = (rect.width as usize).saturating_sub(2);

    let items: Vec<ListItem> = suggestions[window_start..window_end]
        .iter()
        .enumerate()
        .map(|(offset, candidate)| {
            let idx = window_start + offset;
            let is_selected = idx == selected;

            let row_style = if is_selected {
                Style::default()
                    .bg(Color::DarkGray)
                    .fg(Color::White)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(Color::White)
            };

            let marker = if is_selected {
                Span::styled("\u{25b8} ", row_style.fg(Color::Cyan))
            } else {
                Span::raw("  ")
            };

            let handle_text = format!("@{}", candidate.handle);
            let budget_after_marker = inner_width.saturating_sub(2);
            let clipped_handle = truncate_chars(&handle_text, budget_after_marker);

            let mut spans = vec![marker, Span::styled(clipped_handle.clone(), row_style)];

            if let Some(ref display_name) = candidate.display_name {
                let used = 2 + clipped_handle.chars().count();
                let remaining = inner_width.saturating_sub(used);
                if remaining > 3 {
                    let clipped_name = truncate_chars(display_name, remaining.saturating_sub(2));
                    let name_style = if is_selected {
                        Style::default().bg(Color::DarkGray).fg(Color::Gray)
                    } else {
                        Style::default().fg(Color::DarkGray)
                    };
                    spans.push(Span::styled(format!("  {clipped_name}"), name_style));
                }
            }

            ListItem::new(Line::from(spans)).style(row_style)
        })
        .collect();

    let title = if total > visible_rows {
        format!(" Mentions ({}/{}) ", selected + 1, total)
    } else {
        " Mentions ".to_string()
    };

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Cyan))
        .title(title);

    let list = List::new(items).block(block);
    frame.render_widget(Clear, rect);
    frame.render_widget(list, rect);
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let sanitized = sanitize_single_line(s);
    let count = sanitized.chars().count();
    if count <= max_chars {
        return sanitized;
    }
    if max_chars == 1 {
        return "\u{2026}".to_string();
    }
    let mut out: String = sanitized.chars().take(max_chars - 1).collect();
    out.push('\u{2026}');
    out
}

#[cfg(test)]
mod tests {
    use super::truncate_chars;

    #[test]
    fn truncate_chars_sanitizes_before_truncating() {
        let out = truncate_chars("\x1b[31m@alice.bsky.social\x1b[0m\u{202E}", 8);
        assert_eq!(out, "@alice.…");
        assert!(!out.contains('\x1b'));
        assert!(!out.contains('\u{202E}'));
    }
}
