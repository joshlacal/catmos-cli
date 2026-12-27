pub mod avatar;
pub mod input;
pub mod members;
pub mod mentions;
pub mod messages;
pub mod security_banner;
pub mod sidebar;
pub mod status_bar;

use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Paragraph};
use ratatui::Frame;

use crate::app::{App, Screen};

/// Render the full TUI layout into the terminal frame.
pub fn render(frame: &mut Frame, app: &App) {
    // Guides and autocomplete only occupy the conversation pane. Device alerts
    // remain visible even when a terminal shrinks while a guide is open.
    let banner_rows = if app.has_security_banner() { 2 } else { 0 };
    let [status, banner, middle, composer] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Length(banner_rows),
        Constraint::Min(1),
        Constraint::Length(3),
    ])
    .areas(frame.area());
    status_bar::render(frame, app, status);
    if banner_rows > 0 {
        security_banner::render(frame, app, banner);
    }
    render_middle(frame, app, middle);
    input::render(frame, app, composer);
    match app.screen {
        Screen::Chat => mentions::render(frame, app, middle, composer),
        Screen::CommandPalette | Screen::NewConvo => render_guide(frame, middle, app.screen),
    }
}

fn render_guide(frame: &mut Frame, area: Rect, screen: Screen) {
    let key = Style::default()
        .fg(Color::Cyan)
        .add_modifier(Modifier::BOLD);
    let shortcut = |keys: &'static str, label: &'static str| {
        Line::from(vec![
            Span::styled(format!(" {keys:<14}"), key),
            Span::raw(label),
        ])
    };
    let (title, lines) = if screen == Screen::CommandPalette {
        (
            " Keyboard Shortcuts (Ctrl+K) ",
            vec![
                shortcut("Tab/Shift+Tab", "Next/previous chat"),
                shortcut("Ctrl+S/M", "Sidebar/members"),
                shortcut("PgUp/PgDn", "Scroll history"),
                shortcut("@handle", "Mention a member"),
                shortcut("Enter", "Send message"),
                shortcut("Esc", "Clear draft or reset scroll"),
                shortcut("Ctrl+A/X", "Approve/revoke device"),
                shortcut("Ctrl+R", "Inspect key change"),
                shortcut("Ctrl+N/J", "Group commands"),
                shortcut("Ctrl+Q", "Quit"),
            ],
        )
    } else {
        (
            " Create / Join Group (Ctrl+N) ",
            vec![
                Line::from(" Run in another terminal with this profile"),
                Line::from(""),
                Line::from(" Create a group or redeem an invite link"),
                Line::styled(" catmos convo create --help", key),
                Line::styled(" catmos convo redeem-invite --help", key),
                Line::from(""),
                Line::from(" Accept an invitation, then sync the room"),
                Line::styled(" catmos convo accept --help", key),
                Line::styled(" catmos convo join-welcome --help", key),
            ],
        )
    };

    let width = area.width.min(52);
    let height = (lines.len() as u16 + 2).min(area.height);
    let rect = Rect::new(
        area.x + (area.width - width) / 2,
        area.y + (area.height - height) / 2,
        width,
        height,
    );
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Cyan))
        .title(title)
        .title_bottom(" Esc or Enter to close ");
    let guide = if width < 44 || height < lines.len() as u16 + 2 {
        // Do not silently cut a command in half on narrow terminals.
        Paragraph::new(" Enlarge the terminal to see all commands. Esc closes this guide.")
            .wrap(ratatui::widgets::Wrap { trim: true })
    } else {
        Paragraph::new(lines)
    };
    frame.render_widget(Clear, rect);
    frame.render_widget(
        guide
            .block(block)
            .style(Style::default().bg(Color::Black).fg(Color::White)),
        rect,
    );
}

/// Render the middle section with optional sidebar and member panel.
fn render_middle(frame: &mut Frame, app: &App, area: Rect) {
    let mut constraints = Vec::new();

    if app.sidebar_visible {
        constraints.push(Constraint::Length(22));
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
