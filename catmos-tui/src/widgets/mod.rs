pub mod avatar;
pub mod input;
pub mod members;
pub mod mentions;
pub mod messages;
pub mod security_banner;
pub mod sidebar;
pub mod status_bar;
pub mod workspace_rail;

use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;
use ratatui::Frame;

use crate::app::App;

/// Render the full TUI layout into the terminal frame.
pub fn render(frame: &mut Frame, app: &App) {
    let size = frame.area();
    let show_security = app.has_security_banner();
    let show_outage = app.has_channel_auth_outage_banner();

    let mut constraints = vec![Constraint::Length(1)]; // status bar
    if show_security {
        constraints.push(Constraint::Length(2)); // persistent non-dismissible security alert banner (P0 S4)
    }
    if show_outage {
        constraints.push(Constraint::Length(1)); // non-blocking Policy B stale-allow outage bar (W4-2)
    }
    constraints.push(Constraint::Min(1)); // message area
    constraints.push(Constraint::Length(3)); // input bar

    let vertical = Layout::default()
        .direction(Direction::Vertical)
        .constraints(constraints)
        .split(size);

    let mut idx = 0;
    status_bar::render(frame, app, vertical[idx]);
    idx += 1;

    if show_security {
        security_banner::render(frame, app, vertical[idx]);
        idx += 1;
    }

    if show_outage {
        render_outage_banner(frame, app, vertical[idx]);
        idx += 1;
    }

    let middle_area = vertical[idx];
    let input_area = vertical[idx + 1];
    render_middle(frame, app, middle_area);
    input::render(frame, app, input_area);
    mentions::render(frame, app, middle_area, input_area);
}

/// Render a non-blocking 1-line Policy B stale-allow outage warning bar (`W4-2`, Review Focus #4).
fn render_outage_banner(frame: &mut Frame, app: &App, area: Rect) {
    let Some(outage) = app.active_channel_auth_outage() else {
        return;
    };
    let now_ms = chrono::Utc::now().timestamp_millis();
    let Some(text) = catmos_core::groups::format_channel_outage_notice(outage, now_ms) else {
        return;
    };
    let style = Style::default()
        .bg(Color::Yellow)
        .fg(Color::Black)
        .add_modifier(Modifier::BOLD);
    let label = format!(" ! {text}");
    let len = label.chars().count();
    let width = area.width as usize;
    let padded = if width > len {
        format!("{label}{}", " ".repeat(width - len))
    } else {
        label
    };
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(padded, style))),
        area,
    );
}

/// Render the middle section with optional workspace rail, sidebar, and member panel.
fn render_middle(frame: &mut Frame, app: &App, area: Rect) {
    let show_rail = app.sidebar_visible && app.should_show_workspace_rail() && area.width >= 56;
    let mut constraints = Vec::new();

    if show_rail {
        constraints.push(Constraint::Length(14));
    }

    if app.sidebar_visible {
        constraints.push(Constraint::Length(24));
    }

    constraints.push(Constraint::Min(1)); // messages

    if app.member_panel_visible {
        constraints.push(Constraint::Length(20));
    }

    let horizontal = Layout::default()
        .direction(Direction::Horizontal)
        .constraints(constraints)
        .split(area);

    let mut col = 0;

    if show_rail {
        workspace_rail::render(frame, app, horizontal[col]);
        col += 1;
    }

    if app.sidebar_visible {
        sidebar::render(frame, app, horizontal[col]);
        col += 1;
    }

    messages::render(frame, app, horizontal[col]);
    col += 1;

    if app.member_panel_visible {
        members::render(frame, app, horizontal[col]);
    }
}
