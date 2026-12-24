use std::collections::{HashMap, HashSet};

use catmos_core::types::Member;

/// Active `@query` span located immediately before the cursor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MentionQuery<'a> {
    /// Byte offset of the triggering `@` in `input`.
    pub start_byte: usize,
    /// UTF-8-safe byte offset of the cursor (end of the active `@query`).
    pub end_byte: usize,
    /// Substring after `@` up to `end_byte`.
    pub query: &'a str,
}

/// A single local mention candidate derived strictly from the active
/// conversation's member roster and local handle/profile caches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MentionCandidate {
    pub did: String,
    pub handle: String,
    pub display_name: Option<String>,
}

/// State of the `@handle` mention autocomplete popup for the TUI input bar.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MentionState {
    /// Whether the popup is currently open with at least one suggestion.
    pub open: bool,
    /// Byte index of the triggering `@` in `App::input`.
    pub trigger_start: usize,
    /// Active query string (without leading `@`).
    pub query: String,
    /// Ranked local candidates matching `query`.
    pub suggestions: Vec<MentionCandidate>,
    /// Selected index within `suggestions`.
    pub selected: usize,
    /// Byte offset of a `@` trigger explicitly dismissed via `Esc`.
    /// Prevents the popup from immediately re-opening for the same token.
    pub dismissed_trigger_start: Option<usize>,
}

impl MentionState {
    /// Returns true if the popup is open and has at least one candidate.
    pub fn is_open(&self) -> bool {
        self.open && !self.suggestions.is_empty()
    }

    /// Close the popup and clear any `Esc` dismissal state.
    pub fn reset(&mut self) {
        self.close();
        self.dismissed_trigger_start = None;
    }

    /// Close the popup while preserving `dismissed_trigger_start`.
    pub fn close(&mut self) {
        self.open = false;
        self.trigger_start = 0;
        self.query.clear();
        self.suggestions.clear();
        self.selected = 0;
    }

    /// Explicitly dismiss the popup for the current `@` trigger (e.g. on `Esc`).
    pub fn dismiss(&mut self) {
        if self.open {
            self.dismissed_trigger_start = Some(self.trigger_start);
        }
        self.close();
    }

    /// Move selection to the next suggestion (wrapping around).
    pub fn select_next(&mut self) {
        if !self.suggestions.is_empty() {
            self.selected = (self.selected + 1) % self.suggestions.len();
        }
    }

    /// Move selection to the previous suggestion (wrapping around).
    pub fn select_prev(&mut self) {
        if !self.suggestions.is_empty() {
            self.selected = if self.selected == 0 {
                self.suggestions.len() - 1
            } else {
                self.selected - 1
            };
        }
    }

    /// Currently highlighted candidate, if the popup is open.
    pub fn selected_candidate(&self) -> Option<&MentionCandidate> {
        if self.is_open() {
            self.suggestions.get(self.selected)
        } else {
            None
        }
    }

    /// Recompute popup visibility and ranked local candidates for the current
    /// input, cursor position, and active conversation roster.
    ///
    /// STRICT PRIVACY: 100% local — never performs network lookups.
    pub fn update(
        &mut self,
        input: &str,
        cursor_pos: usize,
        members: &[Member],
        own_did: &str,
        handle_cache: &HashMap<String, String>,
        display_name_cache: &HashMap<String, String>,
    ) {
        let Some(active) = detect_mention_query(input, cursor_pos) else {
            self.reset();
            return;
        };

        if self.dismissed_trigger_start == Some(active.start_byte) {
            self.close();
            return;
        }
        self.dismissed_trigger_start = None;

        let suggestions = local_mention_candidates(
            members,
            own_did,
            handle_cache,
            display_name_cache,
            active.query,
        );
        if suggestions.is_empty() {
            self.close();
            return;
        }

        let same_query =
            self.open && self.trigger_start == active.start_byte && self.query == active.query;
        let next_selected = if same_query {
            self.suggestions
                .get(self.selected)
                .and_then(|prev| suggestions.iter().position(|c| c.did == prev.did))
                .unwrap_or(0)
        } else {
            0
        };

        self.open = true;
        self.trigger_start = active.start_byte;
        self.query = active.query.to_string();
        self.suggestions = suggestions;
        self.selected = next_selected;
    }
}

/// Returns true if `ch` is allowed immediately before a triggering `@`
/// (whitespace or opening punctuation).
pub fn is_mention_trigger_boundary(ch: char) -> bool {
    ch.is_whitespace()
        || matches!(
            ch,
            '(' | '[' | '{' | '<' | '"' | '\'' | '`' | '\u{201C}' | '\u{2018}' | '«' | '「' | '（'
        )
}

/// Detect an active `@query` immediately preceding `cursor_pos` (UTF-8 safe).
///
/// Triggers only at the start of `input` or immediately after whitespace or
/// opening punctuation — never mid-word or inside an email address (`a@b.com`).
/// The active query contains no whitespace.
pub fn detect_mention_query(input: &str, cursor_pos: usize) -> Option<MentionQuery<'_>> {
    let mut end = cursor_pos.min(input.len());
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }

    let prefix = &input[..end];
    for (idx, ch) in prefix.char_indices().rev() {
        if ch.is_whitespace() {
            return None;
        }
        if ch == '@' {
            let prev = prefix[..idx].chars().next_back();
            let valid_boundary = prev.is_none_or(is_mention_trigger_boundary);
            if valid_boundary {
                return Some(MentionQuery {
                    start_byte: idx,
                    end_byte: end,
                    query: &input[idx + 1..end],
                });
            }
            return None;
        }
    }

    None
}

/// Strip any `#device` / `#fragment` suffix from a DID.
fn bare_did(did: &str) -> &str {
    did.split('#').next().unwrap_or(did)
}

/// Validate that a cached handle string is a real resolved handle (not empty,
/// no whitespace, not `handle.invalid`, and not an unresolved raw `did:...`
/// identifier).
fn is_valid_resolved_handle(handle: &str) -> bool {
    !handle.is_empty()
        && !handle.chars().any(char::is_whitespace)
        && !handle.eq_ignore_ascii_case("handle.invalid")
        && !handle
            .get(..4)
            .is_some_and(|p| p.eq_ignore_ascii_case("did:"))
}

/// Compute ranked local mention candidates strictly from `members` and local
/// handle/display-name caches.
///
/// - Excludes `own_did` (comparing bare DIDs).
/// - Deduplicates multi-device member rows by bare user DID.
/// - Skips members without a resolved handle (including raw `did:...` fallbacks).
/// - On bare `@` (`query.is_empty()`), returns all eligible local members sorted
///   case-insensitively by handle.
/// - Otherwise filters case-insensitively by handle and optional display name,
///   ranking prefix matches strictly before substring matches.
pub fn local_mention_candidates(
    members: &[Member],
    own_did: &str,
    handle_cache: &HashMap<String, String>,
    display_name_cache: &HashMap<String, String>,
    query: &str,
) -> Vec<MentionCandidate> {
    let own = bare_did(own_did);
    let q = query.to_lowercase();
    let mut seen_dids: HashSet<&str> = HashSet::new();
    let mut scored: Vec<(u8, String, MentionCandidate)> = Vec::new();

    for member in members {
        let raw_did = if member.user_did.is_empty() {
            member.did.as_str()
        } else {
            member.user_did.as_str()
        };
        let did = bare_did(raw_did);
        if did.is_empty() || did == own || !seen_dids.insert(did) {
            continue;
        }

        let Some(handle) = handle_cache
            .get(did)
            .or_else(|| handle_cache.get(raw_did))
            .map(|h| h.trim().trim_start_matches('@'))
            .filter(|h| is_valid_resolved_handle(h))
        else {
            continue;
        };

        let display_name = display_name_cache
            .get(did)
            .or_else(|| display_name_cache.get(raw_did))
            .map(|d| d.trim().to_string())
            .filter(|d| !d.is_empty());

        let handle_lc = handle.to_lowercase();
        let tier = if q.is_empty() || handle_lc.starts_with(&q) {
            Some(0u8)
        } else if display_name
            .as_deref()
            .is_some_and(|d| d.to_lowercase().starts_with(&q))
        {
            Some(1u8)
        } else if handle_lc.contains(&q) {
            Some(2u8)
        } else if display_name
            .as_deref()
            .is_some_and(|d| d.to_lowercase().contains(&q))
        {
            Some(3u8)
        } else {
            None
        };

        if let Some(tier) = tier {
            scored.push((
                tier,
                handle_lc,
                MentionCandidate {
                    did: did.to_string(),
                    handle: handle.to_string(),
                    display_name,
                },
            ));
        }
    }

    scored.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.2.did.cmp(&b.2.did))
    });

    scored.into_iter().map(|(_, _, c)| c).collect()
}

/// Replace the active `@query` byte range in `input` with `@<handle> `,
/// advancing `cursor_pos` to immediately after the inserted space while
/// preserving any trailing text.
pub fn apply_mention_replacement(input: &mut String, cursor_pos: &mut usize, handle: &str) -> bool {
    let Some(active) = detect_mention_query(input, *cursor_pos) else {
        return false;
    };
    let start_byte = active.start_byte;
    let end_byte = active.end_byte;

    let clean_handle = handle.trim().trim_start_matches('@');
    if !is_valid_resolved_handle(clean_handle) {
        return false;
    }

    let replacement = format!("@{clean_handle} ");
    input.replace_range(start_byte..end_byte, &replacement);
    *cursor_pos = start_byte + replacement.len();
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_member(user_did: &str, device_id: Option<&str>) -> Member {
        Member {
            did: match device_id {
                Some(dev) => format!("{user_did}#{dev}"),
                None => user_did.to_string(),
            },
            user_did: user_did.to_string(),
            device_id: device_id.map(str::to_string),
            device_name: None,
            is_admin: false,
            is_moderator: false,
            joined_at: chrono::Utc::now(),
        }
    }

    #[test]
    fn detect_mention_query_handles_start_whitespace_and_opening_punctuation() {
        assert_eq!(
            detect_mention_query("@", 1),
            Some(MentionQuery {
                start_byte: 0,
                end_byte: 1,
                query: "",
            })
        );
        assert_eq!(
            detect_mention_query("@ali", 4),
            Some(MentionQuery {
                start_byte: 0,
                end_byte: 4,
                query: "ali",
            })
        );
        assert_eq!(
            detect_mention_query("hello @bob", 10),
            Some(MentionQuery {
                start_byte: 6,
                end_byte: 10,
                query: "bob",
            })
        );
        assert_eq!(
            detect_mention_query("(@charlie", 9),
            Some(MentionQuery {
                start_byte: 1,
                end_byte: 9,
                query: "charlie",
            })
        );
        assert_eq!(
            detect_mention_query("\"@dan", 5),
            Some(MentionQuery {
                start_byte: 1,
                end_byte: 5,
                query: "dan",
            })
        );
        assert_eq!(
            detect_mention_query("[@", 2),
            Some(MentionQuery {
                start_byte: 1,
                end_byte: 2,
                query: "",
            })
        );
        // Trailing space terminates the active mention query.
        assert_eq!(detect_mention_query("hello @bob ", 11), None);
    }

    #[test]
    fn detect_mention_query_rejects_mid_word_and_emails() {
        assert_eq!(detect_mention_query("a@b.com", 7), None);
        assert_eq!(detect_mention_query("a@b.com", 2), None);
        assert_eq!(detect_mention_query("contact foo@bar.com", 19), None);
        assert_eq!(detect_mention_query("foo.bar@baz", 11), None);
        assert_eq!(detect_mention_query("@@alice", 7), None);
        assert_eq!(detect_mention_query("@foo@bar", 8), None);
    }

    #[test]
    fn detect_mention_query_is_utf8_safe() {
        let text = "héllo 🎉 @alé 🌍";
        // "héllo 🎉 " = 1 + 2 + 3 + 1 + 4 + 1 = 12 bytes
        let at_byte = text.find('@').unwrap();
        assert_eq!(at_byte, 12);
        let after_query = text.find(" 🌍").unwrap();
        assert_eq!(
            detect_mention_query(text, after_query),
            Some(MentionQuery {
                start_byte: at_byte,
                end_byte: after_query,
                query: "alé",
            })
        );

        // Non-char-boundary cursor inside 'é' (2 bytes) or '🎉' (4 bytes) must not panic.
        let mid_e = after_query - 1;
        assert!(!text.is_char_boundary(mid_e));
        assert_eq!(
            detect_mention_query(text, mid_e),
            Some(MentionQuery {
                start_byte: at_byte,
                end_byte: after_query - 2,
                query: "al",
            })
        );

        // Cursor out of bounds clamps cleanly.
        assert_eq!(
            detect_mention_query("🎉 @bob", 999),
            detect_mention_query("🎉 @bob", "🎉 @bob".len())
        );
    }

    #[test]
    fn local_candidates_bare_at_excludes_self_unresolved_and_deduplicates_devices() {
        let own_did = "did:plc:self00000000000000000000";
        let alice = "did:plc:alice1111111111111111111";
        let bob = "did:plc:bob222222222222222222222";
        let unresolved = "did:plc:unresolved33333333333333";
        let raw_did_cached = "did:plc:rawdid444444444444444444";
        let invalid_handle = "did:plc:invalid55555555555555555";

        let members = vec![
            make_member(own_did, Some("dev-self")),
            make_member(bob, Some("dev-bob-1")),
            make_member(alice, Some("dev-alice-1")),
            make_member(alice, Some("dev-alice-2")), // second device for Alice
            make_member(unresolved, None),
            make_member(raw_did_cached, None),
            make_member(invalid_handle, None),
        ];

        let mut handle_cache = HashMap::new();
        handle_cache.insert(own_did.to_string(), "me.bsky.social".to_string());
        handle_cache.insert(alice.to_string(), "alice.bsky.social".to_string());
        handle_cache.insert(bob.to_string(), "@bob.example.com".to_string());
        handle_cache.insert(raw_did_cached.to_string(), raw_did_cached.to_string());
        handle_cache.insert(invalid_handle.to_string(), "handle.invalid".to_string());

        let display_names = HashMap::new();
        let candidates = local_mention_candidates(
            &members,
            &format!("{own_did}#dev-self"),
            &handle_cache,
            &display_names,
            "",
        );

        let handles: Vec<&str> = candidates.iter().map(|c| c.handle.as_str()).collect();
        assert_eq!(handles, vec!["alice.bsky.social", "bob.example.com"]);
    }

    #[test]
    fn local_candidates_rank_prefix_before_substring_across_handle_and_display_name() {
        let own_did = "did:plc:self000";
        let d_handle_prefix = "did:plc:1";
        let d_name_prefix = "did:plc:2";
        let d_handle_sub = "did:plc:3";
        let d_name_sub = "did:plc:4";
        let d_nomatch = "did:plc:5";

        let members = vec![
            make_member(d_nomatch, None),
            make_member(d_name_sub, None),
            make_member(d_handle_sub, None),
            make_member(d_name_prefix, None),
            make_member(d_handle_prefix, None),
        ];

        let mut handle_cache = HashMap::new();
        handle_cache.insert(d_handle_prefix.into(), "Alice.bsky.social".into());
        handle_cache.insert(d_name_prefix.into(), "zoe.bsky.social".into());
        handle_cache.insert(d_handle_sub.into(), "malice.bsky.social".into());
        handle_cache.insert(d_name_sub.into(), "carl.bsky.social".into());
        handle_cache.insert(d_nomatch.into(), "dave.bsky.social".into());

        let mut display_names = HashMap::new();
        display_names.insert(d_name_prefix.into(), "Ali Wonder".into());
        display_names.insert(d_name_sub.into(), "Realist Carl".into());

        let candidates =
            local_mention_candidates(&members, own_did, &handle_cache, &display_names, "ALI");
        let handles: Vec<&str> = candidates.iter().map(|c| c.handle.as_str()).collect();
        assert_eq!(
            handles,
            vec![
                "Alice.bsky.social",  // tier 0: handle prefix
                "zoe.bsky.social",    // tier 1: display-name prefix
                "malice.bsky.social", // tier 2: handle substring
                "carl.bsky.social",   // tier 3: display-name substring
            ]
        );
    }

    #[test]
    fn apply_mention_replacement_preserves_trailing_text_and_utf8_cursor() {
        let mut input = "héllo 🎉 @al, see you 🌍!".to_string();
        let mut cursor = input.find(',').unwrap();
        assert!(apply_mention_replacement(
            &mut input,
            &mut cursor,
            "alice.bsky.social"
        ));
        assert_eq!(input, "héllo 🎉 @alice.bsky.social , see you 🌍!");
        assert_eq!(&input[..cursor], "héllo 🎉 @alice.bsky.social ");
        assert_eq!(&input[cursor..], ", see you 🌍!");
    }
}
