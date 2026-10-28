//! Secret redaction for evidence, logs, reports, and tool output (PRD §6.5,
//! §12, §15). Scanner output is untrusted and may contain credentials echoed
//! by a target; nothing sensitive should reach the UI, logs, or exports
//! unredacted.

use std::collections::HashSet;

use regex::Regex;
use serde_json::Value;

/// Placeholder substituted for every redacted secret.
pub const REDACTED: &str = "[REDACTED]";

fn patterns() -> Vec<Regex> {
    vec![
        // Authorization / bearer / basic / api-key headers and values.
        Regex::new(r"(?i)(authorization\s*:\s*)(bearer|basic|token)?\s*[A-Za-z0-9._\-+/=]{8,}")
            .unwrap(),
        Regex::new(r"(?i)(x-api-key|api[_-]?key|access[_-]?token|refresh[_-]?token|password|passwd|secret|client[_-]?secret)\s*[:=]\s*\S+")
            .unwrap(),
        // Cookie headers (whole value).
        Regex::new(r"(?i)(cookie|set-cookie\s*:\s*[^;\r\n]+)").unwrap(),
        Regex::new(r"(?i)(set-cookie\s*:\s*)[^\r\n]+").unwrap(),
        // JSON string values for secret-bearing keys.
        Regex::new(r#"(?i)"(password|passwd|secret|token|access[_-]?token|refresh[_-]?token|api[_-]?key|authorization|cookie|session)"\s*:\s*"[^"]*""#)
            .unwrap(),
        // AWS-style access keys (AKIA...).
        Regex::new(r"\b(AKIA|ASIA)[A-Z0-9]{16}\b").unwrap(),
        // JWTs (three base64url segments).
        Regex::new(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b").unwrap(),
        // GitHub tokens.
        Regex::new(r"\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b").unwrap(),
        Regex::new(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b").unwrap(),
        // Slack tokens.
        Regex::new(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b").unwrap(),
        // Generic high-entropy assignments like KEY=valuelongenough.
        Regex::new(r"(?i)\b(password|secret|token|api[_-]?key)\s*=\s*\S{8,}").unwrap(),
    ]
}

/// Redact known secret shapes from free text. Returns (redacted, hits).
pub fn redact_text(input: &str) -> (String, usize) {
    let mut text = input.to_string();
    let mut hits = 0usize;
    for re in patterns() {
        let count = re.find_iter(&text).count();
        if count > 0 {
            hits += count;
            text = re
                .replace_all(&text, |caps: &regex::Captures<'_>| {
                    // Keep the key/label prefix, replace the value.
                    if caps.len() > 1 {
                        let prefix = caps.get(1).map(|m| m.as_str()).unwrap_or("");
                        // For JSON patterns group 1 is the quoted key.
                        if prefix.starts_with('"') {
                            format!("{prefix}: {REDACTED:?}")
                        } else {
                            format!("{prefix}{REDACTED}")
                        }
                    } else {
                        REDACTED.to_string()
                    }
                })
                .to_string();
        }
    }
    (text, hits)
}

const SECRET_KEYS: &[&str] = &[
    "password",
    "passwd",
    "secret",
    "client_secret",
    "token",
    "access_token",
    "refresh_token",
    "id_token",
    "api_key",
    "apikey",
    "x-api-key",
    "authorization",
    "cookie",
    "set-cookie",
    "session",
    "sessionid",
    "session_id",
    "auth",
    "credential",
    "credentials",
    "private_key",
    "aws_secret_access_key",
];

fn is_secret_key(key: &str) -> bool {
    let k = key.to_ascii_lowercase();
    SECRET_KEYS.contains(&k.as_str())
        || k.ends_with("_token")
        || k.ends_with("password")
        || k.contains("secret")
}

/// Redact secret-bearing keys from a JSON value in place. Returns the number
/// of values redacted. `extra_secrets` are literal strings (e.g. credentials
/// the user configured) replaced wherever they appear.
pub fn redact_json(value: &mut Value, extra_secrets: &[String]) -> usize {
    let mut hits = 0usize;
    // Literal secret scrubbing on strings happens during traversal.
    fn walk(v: &mut Value, hits: &mut usize, extras: &[String]) {
        match v {
            Value::Object(map) => {
                for (k, val) in map.iter_mut() {
                    if is_secret_key(k) {
                        if let Value::String(s) = val {
                            if !s.is_empty() && s.as_str() != REDACTED {
                                *hits += 1;
                            }
                            *s = REDACTED.to_string();
                        } else {
                            *val = Value::String(REDACTED.to_string());
                            *hits += 1;
                        }
                    } else {
                        walk(val, hits, extras);
                    }
                }
            }
            Value::Array(items) => {
                for item in items.iter_mut() {
                    walk(item, hits, extras);
                }
            }
            Value::String(s) => {
                for secret in extras {
                    if !secret.is_empty() && s.contains(secret.as_str()) {
                        *s = s.replace(secret.as_str(), REDACTED);
                        *hits += 1;
                    }
                }
                let (redacted, n) = redact_text(s);
                if n > 0 {
                    *hits += n;
                    *s = redacted;
                }
            }
            _ => {}
        }
    }
    walk(value, &mut hits, extra_secrets);
    hits
}

/// Redact secrets from an HTTP header block (`Name: value` lines).
pub fn redact_headers(headers: &str, extra_secrets: &[String]) -> (String, usize) {
    let mut hits = 0usize;
    let mut out_lines = Vec::new();
    for line in headers.lines() {
        if let Some((name, value)) = line.split_once(':') {
            let lname = name.trim().to_ascii_lowercase();
            if is_secret_key(&lname)
                || lname == "authorization"
                || lname == "cookie"
                || lname == "set-cookie"
            {
                out_lines.push(format!("{}: {}", name.trim(), REDACTED));
                hits += 1;
                continue;
            }
            let mut v = value.trim().to_string();
            for secret in extra_secrets {
                if !secret.is_empty() && v.contains(secret.as_str()) {
                    v = v.replace(secret.as_str(), REDACTED);
                    hits += 1;
                }
            }
            let (redacted, n) = redact_text(&v);
            hits += n;
            out_lines.push(format!("{}: {}", name.trim(), redacted));
        } else {
            out_lines.push(line.to_string());
        }
    }
    (out_lines.join("\n"), hits)
}

/// Truncate long text safely for logs/summaries (char-boundary aware).
pub fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let mut out = String::with_capacity(max);
    for (i, ch) in s.chars().enumerate() {
        if i >= max {
            break;
        }
        out.push(ch);
    }
    out.push('…');
    out
}

/// Convenience: redact + truncate for summaries.
pub fn summarize(input: &str, max: usize, extra_secrets: &[String]) -> (String, usize) {
    let mut text = input.to_string();
    let mut hits = 0usize;
    for secret in extra_secrets {
        if !secret.is_empty() && text.contains(secret.as_str()) {
            text = text.replace(secret.as_str(), REDACTED);
            hits += 1;
        }
    }
    let (redacted, n) = redact_text(&text);
    hits += n;
    (truncate_chars(&redacted, max), hits)
}

/// Collect a de-duplicated set of literal secrets from credential values.
pub fn secret_set(values: &[String]) -> Vec<String> {
    let mut seen: HashSet<String> = HashSet::new();
    let mut out = Vec::new();
    for v in values {
        let v = v.trim();
        if v.len() >= 4 && seen.insert(v.to_string()) {
            out.push(v.to_string());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn redacts_bearer_and_basic_auth() {
        let (out, hits) = redact_text("Authorization: Bearer abcdef1234567890token");
        assert!(hits >= 1);
        assert!(out.contains(REDACTED));
        assert!(!out.contains("abcdef1234567890token"));
    }

    #[test]
    fn redacts_json_secret_values() {
        let mut v = json!({
            "user": "ana",
            "password": "hunter2hunter2",
            "nested": { "access_token": "tok_123456789" },
            "note": "clean"
        });
        let hits = redact_json(&mut v, &[]);
        assert_eq!(hits, 2);
        assert_eq!(v["password"], REDACTED);
        assert_eq!(v["nested"]["access_token"], REDACTED);
        assert_eq!(v["note"], "clean");
    }

    #[test]
    fn redacts_known_token_shapes() {
        let samples = [
            "key AKIAIOSFODNN7EXAMPLE end",
            "ghp_1234567890abcdefghijklmnopqrstuvwx",
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3AA3v9z",
        ];
        for s in samples {
            let (out, hits) = redact_text(s);
            assert!(hits >= 1, "expected redaction in: {s}");
            assert!(out.contains(REDACTED));
        }
    }

    #[test]
    fn redacts_cookie_headers() {
        let (out, hits) = redact_headers("Set-Cookie: sessionid=abc123; HttpOnly\nX-Ok: yes", &[]);
        assert!(hits >= 1);
        assert!(out.contains(REDACTED));
        assert!(!out.contains("abc123"));
        assert!(out.contains("X-Ok: yes"));
    }

    #[test]
    fn scrubs_literal_configured_secrets() {
        let (out, hits) = summarize(
            "token is s3cr3t-value-123 ok",
            500,
            &["s3cr3t-value-123".into()],
        );
        assert!(hits >= 1);
        assert!(!out.contains("s3cr3t-value-123"));
    }

    #[test]
    fn truncation_is_char_safe() {
        let s = "é".repeat(10);
        let out = truncate_chars(&s, 4);
        assert_eq!(out.chars().count(), 5); // 4 + ellipsis
        assert!(out.ends_with('…'));
    }
}
