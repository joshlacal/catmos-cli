use ratatui::layout::Rect;
use ratatui::style::{Color, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph};
use ratatui::Frame;

use crate::app::{App, Screen};

/// Render the input bar at the bottom of the screen.
pub fn render(frame: &mut Frame, app: &App, area: Rect) {
    let hints = if !matches!(app.screen, Screen::Chat) {
        "Esc / Enter close guide  ^Q quit"
    } else if app.is_mention_popup_open() {
        "↑/↓ select  Tab/Enter insert  Esc dismiss"
    } else {
        "^Q quit  ^K help  ^N group  ^S sidebar  ^M members  Tab next  Enter send"
    };

    let block = Block::default()
        .borders(Borders::TOP)
        .border_style(Style::default().fg(Color::DarkGray))
        .title_bottom(Line::from(Span::styled(
            hints,
            Style::default().fg(Color::DarkGray),
        )));

    let inner = block.inner(area);
    frame.render_widget(block, area);

    // Keep the viewport on a grapheme boundary even for wide characters.
    let (start, column) = viewport(&app.input, app.cursor_pos, inner.width);

    if app.input.is_empty() {
        let placeholder_text = if app.active_conversation().is_none() {
            "No active conversation — press ^N for group commands or ^K for help"
        } else if app.can_restore_unassigned() {
            "^D bring your unaddressed draft here"
        } else {
            "Type a message... (@ to mention)"
        };
        let placeholder = Paragraph::new(Span::styled(
            placeholder_text,
            Style::default().fg(Color::DarkGray),
        ));
        frame.render_widget(placeholder, inner);
    } else {
        let text = Paragraph::new(&app.input[start..]);
        frame.render_widget(text, inner);
    }

    if matches!(app.screen, Screen::Chat) && inner.height > 0 && inner.width > 0 {
        frame.set_cursor_position((inner.x + column, inner.y));
    }
}

fn viewport(input: &str, cursor: usize, width: u16) -> (usize, u16) {
    let before = &input[..input.floor_char_boundary(cursor.min(input.len()))];
    let text = Span::raw(before);
    let mut column = text.width();
    let mut start = 0;
    for grapheme in text.styled_graphemes(Style::default()) {
        if column < usize::from(width) {
            break;
        }
        start += grapheme.symbol.len();
        column = column.saturating_sub(Span::raw(grapheme.symbol).width());
    }
    (start, column as u16)
}

#[cfg(test)]
mod tests {
    use super::viewport;

    #[test]
    fn scroll_keeps_whole_graphemes_and_tracks_display_columns() {
        assert_eq!(viewport("a界bc", 6, 4), (4, 2));
        assert_eq!(viewport("a界bc", 4, 4), (0, 3));
        assert_eq!(viewport("a\u{301}bc", 5, 3), (3, 2));
        let long = "x".repeat(70_000);
        assert_eq!(viewport(&long, long.len(), 18), (69_983, 17));
    }
}
