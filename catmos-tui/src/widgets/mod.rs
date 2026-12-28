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
use ratatui::Frame;

use crate::app::App;

/// Render the full TUI layout into the terminal frame.
pub fn render(frame: &mut Frame, app: &App) {
    let size = frame.area();

    if app.has_security_banner() {
        // Top-level vertical split: status bar | persistent security alert banner | middle | input
        let vertical = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(1), // status bar
                Constraint::Length(2), // persistent non-dismissible security alert banner (P0 S4)
                Constraint::Min(1),    // message area (fills remaining)
                Constraint::Length(3), // input bar
            ])
            .split(size);

        status_bar::render(frame, app, vertical[0]);
        security_banner::render(frame, app, vertical[1]);
        render_middle(frame, app, vertical[2]);
        input::render(frame, app, vertical[3]);
        mentions::render(frame, app, vertical[2], vertical[3]);
    } else {
        // Top-level vertical split: status bar | middle | input
        let vertical = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(1), // status bar
                Constraint::Min(1),    // message area (fills remaining)
                Constraint::Length(3), // input bar
            ])
            .split(size);

        // Status bar
        status_bar::render(frame, app, vertical[0]);

        // Middle: optional sidebar | messages | optional members
        render_middle(frame, app, vertical[1]);

        // Input bar
        input::render(frame, app, vertical[2]);

        // Local @handle mention autocomplete popup overlay directly above input
        mentions::render(frame, app, vertical[1], vertical[2]);
    }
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
