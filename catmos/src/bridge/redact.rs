//! Outbound credential and secret redaction before encrypting `ctl` posts into
//! permanent MLS + Partridge archives.
//!
//! Uses pure byte/character scanners (zero `regex` crate, `#![forbid(unsafe_code)]`).

const REDACTED: &str = "[REDACTED]";
const REDACTED_PEM: &str = "[REDACTED_PEM_KEY]";

/// Mask common credentials, tokens, JWTs, PEM private keys, and secret env assignments
/// while leaving git SHAs (`80d92b03`), task/question IDs (`#722`), and normal text intact.
pub fn redact_secrets(input: &str) -> String {
    let pass1 = redact_pem_blocks(input);
    redact_inline_tokens(&pass1)
}

fn redact_pem_blocks(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;

    while let Some(begin_pos) = rest.find("-----BEGIN ") {
        let after_begin = &rest[begin_pos..];
        let first_line = after_begin
            .split(['\n', '\r'])
            .next()
            .unwrap_or(after_begin);
        let header_line_end = first_line
            .get(11..)
            .and_then(|tail| tail.find("-----").map(|p| 11 + p + 5));
        let Some(header_end) = header_line_end else {
            out.push_str(&rest[..begin_pos + 11]);
            rest = &rest[begin_pos + 11..];
            continue;
        };

        let header = &after_begin[..header_end];
        if !header.to_ascii_uppercase().contains("PRIVATE KEY") {
            out.push_str(&rest[..begin_pos + header_end]);
            rest = &rest[begin_pos + header_end..];
            continue;
        }

        out.push_str(&rest[..begin_pos]);
        out.push_str(REDACTED_PEM);

        // Find the matching `-----END ...-----` footer if present; otherwise consume to end.
        let body = &after_begin[header_end..];
        if let Some(end_marker) = body.find("-----END ") {
            let after_end = &body[end_marker + 9..];
            if let Some(footer_close) = after_end.find("-----") {
                let consumed = header_end + end_marker + 9 + footer_close + 5;
                rest = &after_begin[consumed..];
                continue;
            }
        }
        rest = "";
        break;
    }

    out.push_str(rest);
    out
}

fn redact_inline_tokens(input: &str) -> String {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;

    while i < len {
        // 1. `Bearer <token>` (case-insensitive, word boundary).
        if let Some((prefix_len, total_len)) = match_bearer(input, i) {
            out.push_str(&input[i..i + prefix_len]);
            out.push_str(REDACTED);
            i += total_len;
            continue;
        }

        // 2. Secret env assignments: `*_TOKEN=...`, `*_PASSWORD=...`, `*_SECRET=...`, etc.
        if let Some((prefix_len, total_len, quote)) = match_secret_assignment(input, i) {
            out.push_str(&input[i..i + prefix_len]);
            if let Some(q) = quote {
                out.push(q);
                out.push_str(REDACTED);
                out.push(q);
            } else {
                out.push_str(REDACTED);
            }
            i += total_len;
            continue;
        }

        // 3. Prefixed tokens (`ghp_`, `gho_`, `ghs_`, `ghu_`, `ghr_`, `github_pat_`,
        //    `sk-`, `xoxb-`, `xoxp-`, `xoxa-`, `xoxr-`, `dp.st.`, `dp.pt.`, `dp.ct.`, `AKIA`).
        if let Some(tok_len) = match_prefixed_secret(input, i) {
            out.push_str(REDACTED);
            i += tok_len;
            continue;
        }

        // 4. Standalone JWT (`eyJ<header>.<payload>.<sig>`).
        if let Some(jwt_len) = match_jwt(input, i) {
            out.push_str(REDACTED);
            i += jwt_len;
            continue;
        }

        // Advance one UTF-8 scalar cleanly.
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

fn is_token_start(bytes: &[u8], i: usize) -> bool {
    if i == 0 {
        return true;
    }
    let prev = bytes[i - 1];
    !(prev.is_ascii_alphanumeric() || prev == b'_')
}

fn is_sk_start(bytes: &[u8], i: usize) -> bool {
    if i == 0 {
        return true;
    }
    let prev = bytes[i - 1];
    !(prev.is_ascii_alphanumeric() || prev == b'_' || prev == b'-')
}

fn match_bearer(input: &str, i: usize) -> Option<(usize, usize)> {
    let bytes = input.as_bytes();
    if !is_token_start(bytes, i) {
        return None;
    }
    let rest = &input[i..];
    let after = rest.as_bytes();
    if after.len() < 7 || !after[..6].eq_ignore_ascii_case(b"bearer") {
        return None;
    }
    if !matches!(after[6], b' ' | b'\t') {
        return None;
    }
    let mut ws_end = 6;
    while ws_end < after.len() && matches!(after[ws_end], b' ' | b'\t') {
        ws_end += 1;
    }
    if ws_end >= after.len() {
        return None;
    }
    let mut tok_end = ws_end;
    while tok_end < after.len() && is_bearer_token_byte(after[tok_end]) {
        tok_end += 1;
    }
    let tok = &rest[ws_end..tok_end];
    if tok.len() < 8 || tok == REDACTED {
        return None;
    }
    Some((ws_end, tok_end))
}

fn is_bearer_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b'+' | b'/' | b'=')
}

fn match_secret_assignment(input: &str, i: usize) -> Option<(usize, usize, Option<char>)> {
    let bytes = input.as_bytes();
    if !is_token_start(bytes, i) {
        return None;
    }
    if !(bytes[i].is_ascii_alphabetic() || bytes[i] == b'_') {
        return None;
    }
    let mut key_end = i + 1;
    while key_end < bytes.len()
        && (bytes[key_end].is_ascii_alphanumeric() || bytes[key_end] == b'_')
    {
        key_end += 1;
    }
    if key_end >= bytes.len() || bytes[key_end] != b'=' {
        return None;
    }

    let key = &input[i..key_end];
    if !is_secret_env_key(key) {
        return None;
    }

    let eq_end = key_end + 1;
    if eq_end >= bytes.len() {
        return None;
    }

    // Quoted value: `KEY="secret"` or `KEY='secret'`.
    if matches!(bytes[eq_end], b'"' | b'\'') {
        let q = bytes[eq_end];
        let mut cur = eq_end + 1;
        while cur < bytes.len() {
            if bytes[cur] == b'\\' && cur + 1 < bytes.len() {
                let escaped_len = input[cur + 1..]
                    .chars()
                    .next()
                    .map(char::len_utf8)
                    .unwrap_or(1);
                cur += 1 + escaped_len;
                continue;
            }
            if bytes[cur] == q {
                let inner = &input[eq_end + 1..cur];
                if inner.is_empty() || inner == REDACTED {
                    return None;
                }
                return Some((eq_end - i, cur + 1 - i, Some(q as char)));
            }
            cur += 1;
        }
        return None;
    }

    // Unquoted value up to whitespace or structural delimiter.
    let mut val_end = eq_end;
    while val_end < bytes.len() && !is_value_delimiter(bytes[val_end]) {
        val_end += 1;
    }
    let val = &input[eq_end..val_end];
    if val.is_empty() || val == REDACTED {
        return None;
    }
    Some((eq_end - i, val_end - i, None))
}

fn is_value_delimiter(b: u8) -> bool {
    b.is_ascii_whitespace() || matches!(b, b';' | b',' | b')' | b']' | b'}' | b'"' | b'\'')
}

fn is_secret_env_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    // Exact or suffix matches for standard secret env variable names.
    for suffix in [
        "TOKEN",
        "PASSWORD",
        "PASSWD",
        "SECRET",
        "API_KEY",
        "APIKEY",
        "PRIVATE_KEY",
        "ACCESS_KEY",
        "AUTH_KEY",
        "SECRET_KEY",
        "CREDENTIAL",
        "CREDENTIALS",
    ] {
        if upper == suffix || upper.ends_with(&format!("_{suffix}")) {
            return true;
        }
    }
    false
}

fn match_prefixed_secret(input: &str, i: usize) -> Option<usize> {
    let bytes = input.as_bytes();
    let rest = &input[i..];

    // GitHub classic & fine-grained PATs.
    if is_token_start(bytes, i) {
        for prefix in ["github_pat_", "ghp_", "gho_", "ghs_", "ghu_", "ghr_"] {
            if rest.starts_with(prefix) {
                let end = scan_while(rest, prefix.len(), |b| {
                    b.is_ascii_alphanumeric() || b == b'_'
                });
                if end - prefix.len() >= 16 {
                    return Some(end);
                }
            }
        }

        // Slack tokens.
        for prefix in ["xoxb-", "xoxp-", "xoxa-", "xoxr-"] {
            if rest.starts_with(prefix) {
                let end = scan_while(rest, prefix.len(), |b| {
                    b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
                });
                if end - prefix.len() >= 16 {
                    return Some(end);
                }
            }
        }

        // Doppler tokens (`dp.st.`, `dp.pt.`, `dp.ct.`).
        for prefix in ["dp.st.", "dp.pt.", "dp.ct."] {
            if rest.starts_with(prefix) {
                let end = scan_while(rest, prefix.len(), |b| {
                    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')
                });
                if end - prefix.len() >= 16 {
                    return Some(end);
                }
            }
        }

        // AWS access key IDs (`AKIA` + 16 uppercase alphanumeric chars).
        if rest.starts_with("AKIA") && rest.len() >= 20 {
            let candidate = &rest.as_bytes()[4..20];
            let boundary_after = rest.len() == 20 || !rest.as_bytes()[20].is_ascii_alphanumeric();
            if boundary_after
                && candidate
                    .iter()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
            {
                return Some(20);
            }
        }
    }

    // OpenAI / Anthropic / Stripe style `sk-...` API keys.
    if is_sk_start(bytes, i) && rest.starts_with("sk-") {
        let end = scan_while(rest, 3, |b| {
            b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
        });
        if end - 3 >= 16 {
            return Some(end);
        }
    }

    None
}

fn match_jwt(input: &str, i: usize) -> Option<usize> {
    let bytes = input.as_bytes();
    if !is_token_start(bytes, i) {
        return None;
    }
    let rest = &input[i..];
    if !rest.starts_with("eyJ") {
        return None;
    }
    let end = scan_while(rest, 0, |b| {
        b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')
    });
    let candidate = &rest[..end];
    let mut parts = candidate.split('.');
    let seg1 = parts.next()?;
    let seg2 = parts.next()?;
    let seg3 = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    if seg1.len() >= 6 && seg2.len() >= 4 && seg3.len() >= 3 {
        Some(end)
    } else {
        None
    }
}

fn scan_while(s: &str, start: usize, pred: impl Fn(u8) -> bool) -> usize {
    let bytes = s.as_bytes();
    let mut idx = start;
    while idx < bytes.len() && pred(bytes[idx]) {
        idx += 1;
    }
    idx
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_github_api_bearer_jwt_pem_and_env_secrets() {
        let ghp = format!("ghp_{}", "SyntheticFixture".repeat(3));
        let pat = "github_pat_11ABCDEFG_0123456789abcdef0123456789";
        let sk = "sk-ant-api03-secret1234567890abcdef";
        let jwt = ["eyJfixture", "syntheticPayload", "notASignature"].join(".");
        let pem =
            "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0B\n-----END PRIVATE KEY-----";

        let input = format!(
            "push {ghp} and {pat} with {sk}, auth Bearer {jwt}, DATABASE_PASSWORD=supersecret, \
             API_TOKEN=\"tok_xyz_999\", {pem}"
        );
        let out = redact_secrets(&input);

        assert!(!out.contains(ghp.as_str()), "ghp leaked: {out}");
        assert!(!out.contains(pat), "github_pat leaked: {out}");
        assert!(!out.contains(sk), "sk- leaked: {out}");
        assert!(!out.contains(jwt.as_str()), "jwt leaked: {out}");
        assert!(!out.contains("supersecret"), "password leaked: {out}");
        assert!(!out.contains("tok_xyz_999"), "quoted token leaked: {out}");
        assert!(!out.contains("MIIEvQIBADAN"), "pem body leaked: {out}");
        assert!(out.contains("Bearer [REDACTED]"));
        assert!(out.contains("DATABASE_PASSWORD=[REDACTED]"));
        assert!(out.contains("API_TOKEN=\"[REDACTED]\""));
        assert!(out.contains("[REDACTED_PEM_KEY]"));
    }

    #[test]
    fn redacts_standalone_jwt_and_doppler_tokens() {
        let jwt = ["eyJfixture", "syntheticPayload", "notASignature"].join(".");
        let out = redact_secrets(&format!(
            "token is {jwt} and dp.st.prd.1234567890abcdefghij"
        ));
        assert!(!out.contains(jwt.as_str()));
        assert!(!out.contains("dp.st.prd"));
        assert_eq!(out, "token is [REDACTED] and [REDACTED]");
    }

    #[test]
    fn preserves_shas_task_ids_unicode_and_normal_board_neuralese() {
        let msg = "PR #722 merged @corvid → ✓ 80d92b03 (full 0f66235b1234567890abcdef1234567890abcdef) task-1234567890abcdef1234 TOKEN_COUNT=42";
        assert_eq!(redact_secrets(msg), msg);
    }
}
