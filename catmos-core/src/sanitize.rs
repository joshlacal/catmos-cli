//! Shared terminal output sanitizer for CLI and TUI display surfaces.
//!
//! Strips complete ANSI / ECMA-48 escape sequences (CSI, OSC, DCS, SOS, PM,
//! APC, nF, and 2-byte Fe/Fp/Fs sequences, including 8-bit C1 introducers),
//! C0 controls, DEL (`U+007F`), C1 controls (`U+0080..=U+009F`), and Unicode
//! BiDi control characters while preserving printable Unicode text (including
//! CJK, accented scripts, and standard emojis).
//!
//! This module is intentionally pure and only used at display boundaries so
//! stored SQLCipher records and `--json` outputs retain canonical UTF-8.

use std::iter::Peekable;
use std::str::Chars;

/// Returns `true` if `ch` is a Unicode BiDi formatting/override/isolate control
/// character that can visually reorder terminal text (Trojan Source / UAX #9).
pub fn is_bidi_control(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}' // ARABIC LETTER MARK
            | '\u{200E}' // LEFT-TO-RIGHT MARK
            | '\u{200F}' // RIGHT-TO-LEFT MARK
            | '\u{202A}'..='\u{202E}' // LRE, RLE, PDF, LRO, RLO
            | '\u{2066}'..='\u{2069}' // LRI, RLI, FSI, PDI
    )
}

/// Sanitize an untrusted string for single-line terminal display (labels,
/// titles, handles, device names, status bars, QR prompts, and headers).
///
/// - Strips complete escape sequences (ANSI/CSI/OSC/DCS/SOS/PM/APC/nF/Fe/Fp/Fs).
/// - Normalizes `\r\n`, `\n`, `\t`, `U+2028`, and `U+2029` to a single ASCII space `' '`.
/// - Strips standalone `\r`, all other C0 controls, DEL (`U+007F`), C1 controls
///   (`U+0080..=U+009F`), and Unicode BiDi controls.
pub fn sanitize_single_line(input: &str) -> String {
    sanitize_impl(input, false)
}

/// Sanitize an untrusted string for multiline terminal display (such as chat
/// message bodies), preserving only safe `\n` line breaks.
///
/// - Strips complete escape sequences (ANSI/CSI/OSC/DCS/SOS/PM/APC/nF/Fe/Fp/Fs).
/// - Normalizes `\r\n` to `\n` and preserves `\n`.
/// - Replaces `\t` with `' '` so no raw C0 control bytes reach the terminal.
/// - Strips standalone `\r`, all other C0 controls, DEL (`U+007F`), C1 controls
///   (`U+0080..=U+009F`), `U+2028`, `U+2029`, and Unicode BiDi controls.
pub fn sanitize_multiline(input: &str) -> String {
    sanitize_impl(input, true)
}

fn sanitize_impl(input: &str, preserve_newlines: bool) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        match ch {
            // 7-bit ESC introducer.
            '\x1b' => consume_esc_sequence(&mut chars),

            // 8-bit C1 sequence introducers.
            '\u{009B}' => consume_csi_sequence(&mut chars),
            '\u{009D}' => consume_string_sequence(&mut chars, true),
            '\u{0090}' | '\u{0098}' | '\u{009E}' | '\u{009F}' => {
                consume_string_sequence(&mut chars, false)
            }

            // Carriage return: collapse CRLF into newline (or space in single-line),
            // drop standalone CR to prevent line-overwrite spoofing.
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    let _ = chars.next();
                    out.push(if preserve_newlines { '\n' } else { ' ' });
                }
            }

            // Line feed.
            '\n' => {
                out.push(if preserve_newlines { '\n' } else { ' ' });
            }

            // Tab: replace with a single space to avoid emitting raw C0 0x09.
            '\t' => out.push(' '),

            // Unicode Line / Paragraph Separator.
            '\u{2028}' | '\u{2029}' => {
                if preserve_newlines {
                    out.push('\n');
                } else {
                    out.push(' ');
                }
            }

            // Remaining C0 controls, DEL, and C1 controls.
            '\u{0000}'..='\u{001F}' | '\u{007F}'..='\u{009F}' => {}

            // Unicode BiDi controls.
            c if is_bidi_control(c) => {}

            // Safe printable character (including CJK, accents, emojis, ZWJ, etc.).
            c => out.push(c),
        }
    }

    out
}

/// Consume the body of a 7-bit `ESC` (`\x1b`) escape sequence.
fn consume_esc_sequence(chars: &mut Peekable<Chars<'_>>) {
    let Some(&next) = chars.peek() else {
        return;
    };

    match next {
        // CSI: ESC [
        '[' => {
            let _ = chars.next();
            consume_csi_sequence(chars);
        }
        // OSC: ESC ] (terminated by BEL, ST = ESC \, or 8-bit ST = U+009C)
        ']' => {
            let _ = chars.next();
            consume_string_sequence(chars, true);
        }
        // DCS (ESC P), SOS (ESC X), PM (ESC ^), APC (ESC _)
        'P' | 'X' | '^' | '_' => {
            let _ = chars.next();
            consume_string_sequence(chars, false);
        }
        // nF sequence: intermediate bytes 0x20..=0x2F followed by final byte 0x30..=0x7E
        '\u{0020}'..='\u{002F}' => {
            while let Some(&c) = chars.peek() {
                if matches!(c, '\u{0020}'..='\u{002F}') {
                    let _ = chars.next();
                } else {
                    if matches!(c, '\u{0030}'..='\u{007E}') {
                        let _ = chars.next();
                    }
                    break;
                }
            }
        }
        // 2-byte Fe / Fp / Fs sequence: ESC + 0x30..=0x7E (e.g. ESC c, ESC 7, ESC M)
        '\u{0030}'..='\u{007E}' => {
            let _ = chars.next();
        }
        // Bare ESC before control or non-ASCII: drop only the ESC itself.
        _ => {}
    }
}

/// Consume a CSI sequence body (parameter bytes `0x30..=0x3F`, intermediate bytes
/// `0x20..=0x2F`, and final byte `0x40..=0x7E`).
fn consume_csi_sequence(chars: &mut Peekable<Chars<'_>>) {
    while let Some(&c) = chars.peek() {
        match c {
            '\u{0030}'..='\u{003F}' | '\u{0020}'..='\u{002F}' => {
                let _ = chars.next();
            }
            '\u{0040}'..='\u{007E}' => {
                let _ = chars.next();
                break;
            }
            // Malformed/interrupted CSI (e.g. another ESC or non-ASCII): stop without
            // consuming the interrupting character so the outer loop handles it.
            _ => break,
        }
    }
}

/// Consume a string-terminated escape sequence (OSC, DCS, SOS, PM, APC) until
/// ST (`ESC \`), 8-bit ST (`U+009C`), BEL (`\x07` when `allow_bel_terminator`),
/// CAN/SUB (`\x18`/`\x1A`), an interrupting `ESC`, or end of input.
fn consume_string_sequence(chars: &mut Peekable<Chars<'_>>, allow_bel_terminator: bool) {
    while let Some(c) = chars.next() {
        match c {
            '\x07' if allow_bel_terminator => break,
            '\u{009C}' | '\x18' | '\x1A' => break,
            '\x1b' => {
                if chars.peek() == Some(&'\\') {
                    let _ = chars.next();
                    break;
                }
                // Unescaped ESC starts a new escape sequence; consume it recursively
                // and terminate the interrupted string sequence.
                consume_esc_sequence(chars);
                break;
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_csi_color_and_cursor_sequences() {
        assert_eq!(
            sanitize_single_line("\x1b[31;1mDanger\x1b[0m \x1b[2J\x1b[Hok"),
            "Danger ok"
        );
        assert_eq!(
            sanitize_multiline("\x1b[32mhello\x1b[0m\n\x1b[1Aworld"),
            "hello\nworld"
        );
    }

    #[test]
    fn strips_osc_52_clipboard_and_osc_8_hyperlinks() {
        // BEL-terminated OSC 52 clipboard write
        assert_eq!(
            sanitize_single_line("\x1b]52;c;cHduZWQ=\x07benign"),
            "benign"
        );
        // ST-terminated OSC 8 hyperlink
        assert_eq!(
            sanitize_single_line("\x1b]8;;https://evil.example\x1b\\Click me\x1b]8;;\x1b\\"),
            "Click me"
        );
        // BEL-terminated OSC 8 hyperlink
        assert_eq!(
            sanitize_single_line("\x1b]8;;https://evil.example\x07Link\x1b]8;;\x07"),
            "Link"
        );
    }

    #[test]
    fn strips_dcs_apc_pm_sos_and_nf_and_two_byte_escapes() {
        assert_eq!(
            sanitize_single_line(
                "a\x1bP1$r0m\x1b\\b\x1b_Ga=T;AAAA\x1b\\c\x1b^pm\x1b\\d\x1bXsos\x1b\\e"
            ),
            "abcde"
        );
        // nF charset designation and 2-byte ESC c full reset
        assert_eq!(sanitize_single_line("\x1b(B\x1bcnormal"), "normal");
    }

    #[test]
    fn strips_c0_del_c1_and_eight_bit_csi_osc() {
        // 8-bit CSI (U+009B) and 8-bit OSC (U+009D ... U+009C)
        assert_eq!(
            sanitize_single_line("\u{009B}31mred\u{009B}0m \u{009D}0;title\u{009C}safe"),
            "red safe"
        );
        // 8-bit DCS/SOS/PM/APC
        assert_eq!(
            sanitize_single_line("x\u{0090}dcs\u{009C}y\u{009F}apc\u{009C}z"),
            "xyz"
        );
        // C0 controls, DEL, and standalone C1
        assert_eq!(
            sanitize_single_line("a\x00\x07\x08\x0b\x0c\x7f\u{0085}\u{0095}b"),
            "ab"
        );
    }

    #[test]
    fn strips_all_unicode_bidi_controls() {
        let bidi_chars = [
            '\u{061C}', '\u{200E}', '\u{200F}', '\u{202A}', '\u{202B}', '\u{202C}', '\u{202D}',
            '\u{202E}', '\u{2066}', '\u{2067}', '\u{2068}', '\u{2069}',
        ];
        let mut payload = String::from("user_");
        for c in bidi_chars {
            payload.push(c);
        }
        payload.push_str("name");
        assert_eq!(sanitize_single_line(&payload), "user_name");
        assert_eq!(sanitize_multiline(&payload), "user_name");
    }

    #[test]
    fn handles_newlines_tabs_and_carriage_returns() {
        // Standalone CR is stripped to prevent overwrite spoofing
        assert_eq!(sanitize_single_line("benign\rspoofed"), "benignspoofed");
        assert_eq!(sanitize_multiline("benign\rspoofed"), "benignspoofed");

        // CRLF and LF become space in single-line, LF in multiline
        assert_eq!(
            sanitize_single_line("line1\r\nline2\nline3"),
            "line1 line2 line3"
        );
        assert_eq!(
            sanitize_multiline("line1\r\nline2\nline3"),
            "line1\nline2\nline3"
        );

        // Tabs become space in both modes (no raw 0x09)
        assert_eq!(sanitize_single_line("a\tb"), "a b");
        assert_eq!(sanitize_multiline("a\tb"), "a b");
    }

    #[test]
    fn preserves_legitimate_unicode_cjk_accents_and_emojis() {
        let text = "Hello 世界! Café naïve résumé 🚀 👨‍👩‍👧‍👦 ❤️ 日本語 한국어";
        assert_eq!(sanitize_single_line(text), text);
        assert_eq!(sanitize_multiline(text), text);
    }

    #[test]
    fn handles_unterminated_and_back_to_back_escape_sequences() {
        assert_eq!(sanitize_single_line("safe\x1b]52;c;unterminated"), "safe");
        assert_eq!(sanitize_single_line("safe\x1b[31"), "safe");
        assert_eq!(sanitize_single_line("a\x1b]0;bad\x1b[31mb\x1b[0m"), "ab");
    }
}
