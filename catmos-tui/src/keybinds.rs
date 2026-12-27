use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

/// High-level actions the TUI can perform, mapped from key events.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    Quit,
    RestoreUnassignedDraft,
    ToggleSidebar,
    ToggleMembers,
    NewConvo,
    JoinConvo,
    CommandPalette,
    ApprovePendingDevice,
    RevokeAlertDevice,
    InspectPeerRepin,
    NextConvo,
    PrevConvo,
    SendMessage,
    ScrollUp,
    ScrollDown,
    Cancel,
    TypeChar(char),
    Backspace,
    Delete,
    CursorLeft,
    CursorRight,
    CursorHome,
    CursorEnd,
    MentionPrev,
    MentionNext,
    MentionAccept,
    MentionDismiss,
    /// Key press we don't handle.
    None,
}

/// Map a crossterm `KeyEvent` to a high-level `Action`, taking into account
/// whether the `@handle` mention popup is currently open.
pub fn map_key_with_mentions(key: KeyEvent, mention_popup_open: bool) -> Action {
    if mention_popup_open {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        let shift = key.modifiers.contains(KeyModifiers::SHIFT);
        match key.code {
            KeyCode::Up => return Action::MentionPrev,
            KeyCode::Down => return Action::MentionNext,
            KeyCode::Char('p') if ctrl => return Action::MentionPrev,
            KeyCode::Char('n') if ctrl => return Action::MentionNext,
            KeyCode::Tab if !shift => return Action::MentionAccept,
            KeyCode::Enter => return Action::MentionAccept,
            KeyCode::Esc => return Action::MentionDismiss,
            _ => {}
        }
    }

    map_key(key)
}

/// Map a crossterm `KeyEvent` to a high-level `Action`.
pub fn map_key(key: KeyEvent) -> Action {
    let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
    let shift = key.modifiers.contains(KeyModifiers::SHIFT);

    match key.code {
        // ── Ctrl combinations ───────────────────────────────────────
        KeyCode::Char('q') if ctrl => Action::Quit,
        KeyCode::Char('c') if ctrl => Action::Quit,
        KeyCode::Char('d') if ctrl => Action::RestoreUnassignedDraft,
        KeyCode::Char('s') if ctrl => Action::ToggleSidebar,
        KeyCode::Char('m') if ctrl => Action::ToggleMembers,
        KeyCode::Char('n') if ctrl => Action::NewConvo,
        KeyCode::Char('j') if ctrl => Action::JoinConvo,
        KeyCode::Char('k') if ctrl => Action::CommandPalette,
        KeyCode::Char('a') if ctrl => Action::ApprovePendingDevice,
        KeyCode::Char('x') if ctrl => Action::RevokeAlertDevice,
        KeyCode::Char('r') if ctrl => Action::InspectPeerRepin,

        // ── Tab navigation ──────────────────────────────────────────
        KeyCode::BackTab => Action::PrevConvo,
        KeyCode::Tab if shift => Action::PrevConvo,
        KeyCode::Tab => Action::NextConvo,

        // ── Enter ───────────────────────────────────────────────────
        KeyCode::Enter => Action::SendMessage,

        // ── Scroll ──────────────────────────────────────────────────
        KeyCode::PageUp => Action::ScrollUp,
        KeyCode::PageDown => Action::ScrollDown,

        // ── Escape ──────────────────────────────────────────────────
        KeyCode::Esc => Action::Cancel,

        // ── Text editing ────────────────────────────────────────────
        KeyCode::Char(c) if !ctrl => Action::TypeChar(c),
        KeyCode::Backspace => Action::Backspace,
        KeyCode::Delete => Action::Delete,

        // ── Cursor movement ─────────────────────────────────────────
        KeyCode::Left => Action::CursorLeft,
        KeyCode::Right => Action::CursorRight,
        KeyCode::Home => Action::CursorHome,
        KeyCode::End => Action::CursorEnd,

        _ => Action::None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(code: KeyCode, modifiers: KeyModifiers) -> KeyEvent {
        KeyEvent::new(code, modifiers)
    }

    #[test]
    fn mention_popup_open_intercepts_navigation_accept_and_dismiss() {
        assert_eq!(
            map_key_with_mentions(key(KeyCode::Up, KeyModifiers::NONE), true),
            Action::MentionPrev
        );
        assert_eq!(
            map_key_with_mentions(key(KeyCode::Down, KeyModifiers::NONE), true),
            Action::MentionNext
        );
        assert_eq!(
            map_key_with_mentions(key(KeyCode::Char('p'), KeyModifiers::CONTROL), true),
            Action::MentionPrev
        );
        assert_eq!(
            map_key_with_mentions(key(KeyCode::Char('n'), KeyModifiers::CONTROL), true),
            Action::MentionNext
        );
        assert_eq!(
            map_key_with_mentions(key(KeyCode::Tab, KeyModifiers::NONE), true),
            Action::MentionAccept
        );
        assert_eq!(
            map_key_with_mentions(key(KeyCode::Enter, KeyModifiers::NONE), true),
            Action::MentionAccept
        );
        assert_eq!(
            map_key_with_mentions(key(KeyCode::Esc, KeyModifiers::NONE), true),
            Action::MentionDismiss
        );
        // Normal typing still passes through while popup is open.
        assert_eq!(
            map_key_with_mentions(key(KeyCode::Char('a'), KeyModifiers::NONE), true),
            Action::TypeChar('a')
        );
    }

    #[test]
    fn mention_popup_closed_preserves_standard_keybinds() {
        assert_eq!(
            map_key_with_mentions(key(KeyCode::Up, KeyModifiers::NONE), false),
            Action::None
        );
        assert_eq!(
            map_key_with_mentions(key(KeyCode::Down, KeyModifiers::NONE), false),
            Action::None
        );
        assert_eq!(
            map_key_with_mentions(key(KeyCode::Char('p'), KeyModifiers::CONTROL), false),
            Action::None
        );
        assert_eq!(
            map_key_with_mentions(key(KeyCode::Char('n'), KeyModifiers::CONTROL), false),
            Action::NewConvo
        );
        assert_eq!(
            map_key_with_mentions(key(KeyCode::Tab, KeyModifiers::NONE), false),
            Action::NextConvo
        );
        assert_eq!(
            map_key_with_mentions(key(KeyCode::Enter, KeyModifiers::NONE), false),
            Action::SendMessage
        );
        assert_eq!(
            map_key_with_mentions(key(KeyCode::Esc, KeyModifiers::NONE), false),
            Action::Cancel
        );
    }
}
