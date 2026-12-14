//! Scope normalization and evaluation.
//!
//! This module is the heart of Theodolite's safety model (PRD §4.2, §6.2, §8):
//! every active scan's targets are evaluated here, in the Rust core, before
//! any network operation. The rules that matter:
//!
//! * Deny rules always take precedence over allow rules.
//! * Evaluation fails closed: an unknown kind, an unparseable target, or an
//!   empty rule set never yields `Allow`.
//! * Hostnames are normalized (IDNA/Punycode, lower-cased, trailing dot
//!   removed, userinfo/port/path/query/fragment stripped) so that variants
//!   like `EXAMPLE.com.` or `user@example.com:8080/path` cannot bypass or
//!   accidentally match a rule.
//! * Wildcard domain rules (`*.example.com`) match any subdomain at any
//!   depth but never the apex. A bare `*` or `*.com` is rejected at
//!   normalization time because it is effectively unbounded.
//! * CIDR ranges are rejected if they cover more than a /8 (IPv4) or /32
//!   (IPv6) — broad ranges produce a clear warning instead of a silent
//!   foot-gun (PRD §8.11).

use std::net::IpAddr;

use crate::error::{AppError, AppResult};

/// What a scope rule protects. Serialized to the frontend verbatim.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopeKind {
    Domain,
    Hostname,
    IpAddress,
    Cidr,
    Url,
    Repository,
}

impl ScopeKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            ScopeKind::Domain => "domain",
            ScopeKind::Hostname => "hostname",
            ScopeKind::IpAddress => "ip_address",
            ScopeKind::Cidr => "cidr",
            ScopeKind::Url => "url",
            ScopeKind::Repository => "repository",
        }
    }

    pub fn parse(s: &str) -> AppResult<Self> {
        match s {
            "domain" => Ok(ScopeKind::Domain),
            "hostname" => Ok(ScopeKind::Hostname),
            "ip_address" => Ok(ScopeKind::IpAddress),
            "cidr" => Ok(ScopeKind::Cidr),
            "url" => Ok(ScopeKind::Url),
            "repository" => Ok(ScopeKind::Repository),
            other => Err(AppError::Scope(format!("unknown scope kind: {other}"))),
        }
    }
}

/// Whether a rule allows or denies. Deny always wins.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleEffect {
    Allow,
    Deny,
}

impl RuleEffect {
    pub fn as_str(&self) -> &'static str {
        match self {
            RuleEffect::Allow => "allow",
            RuleEffect::Deny => "deny",
        }
    }

    pub fn parse(s: &str) -> AppResult<Self> {
        match s.to_ascii_lowercase().as_str() {
            "allow" => Ok(RuleEffect::Allow),
            "deny" => Ok(RuleEffect::Deny),
            other => Err(AppError::Scope(format!("unknown rule effect: {other}"))),
        }
    }
}

/// A single normalized scope rule, as stored and evaluated.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ScopeRule {
    pub id: String,
    pub project_id: String,
    pub kind: ScopeKind,
    /// Canonical stored value (normalized form).
    pub value: String,
    pub effect: RuleEffect,
    pub label: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

/// Outcome of evaluating a target against a rule set.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopeVerdict {
    /// At least one allow rule matched and no deny rule matched.
    Allow,
    /// A deny rule matched (deny takes precedence over allow).
    Deny,
    /// No rule matched. Active testing is not permitted.
    NoMatch,
    /// The target could not be normalized, or the rule set was ambiguous.
    /// Active testing is never permitted on ambiguity (fail closed).
    InvalidTarget,
}

impl ScopeVerdict {
    pub fn is_allowed(&self) -> bool {
        matches!(self, ScopeVerdict::Allow)
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            ScopeVerdict::Allow => "allow",
            ScopeVerdict::Deny => "deny",
            ScopeVerdict::NoMatch => "no_match",
            ScopeVerdict::InvalidTarget => "invalid_target",
        }
    }
}

/// Full evaluation result with the rules that decided it.
#[derive(Debug, Clone, serde::Serialize)]
pub struct ScopeEvaluation {
    pub target: String,
    pub verdict: ScopeVerdict,
    pub matched_allow_rule_id: Option<String>,
    pub matched_deny_rule_id: Option<String>,
    pub reason: String,
}

impl ScopeEvaluation {
    pub fn is_allowed(&self) -> bool {
        self.verdict.is_allowed()
    }
}

/// Largest CIDR blocks accepted. Broader ranges require a narrower rule.
const MAX_IPV4_PREFIX_FLOOR: u32 = 8;
const MAX_IPV6_PREFIX_FLOOR: u32 = 32;

/// Normalize a stored rule value according to its kind.
/// Returns the canonical form to persist, or an error with a user-facing
/// explanation. Validation is strict: anything ambiguous is rejected.
pub fn normalize_rule_value(kind: ScopeKind, raw: &str) -> AppResult<String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err(AppError::Scope("scope value must not be empty".into()));
    }
    match kind {
        ScopeKind::Domain | ScopeKind::Hostname => normalize_hostname_value(raw),
        ScopeKind::IpAddress => {
            let ip: IpAddr = raw
                .parse()
                .map_err(|_| AppError::Scope(format!("invalid IP address: {raw}")))?;
            Ok(ip.to_string())
        }
        ScopeKind::Cidr => normalize_cidr_value(raw),
        ScopeKind::Url => normalize_url_value(raw),
        ScopeKind::Repository => {
            // Local path or remote git URL. Kept verbatim (trimmed only) so
            // operators see exactly what they typed; only emptiness and
            // control characters are rejected.
            if raw.chars().any(|c| c.is_control()) {
                return Err(AppError::Scope(
                    "repository value contains control characters".into(),
                ));
            }
            Ok(raw.to_string())
        }
    }
}

fn normalize_hostname_value(raw: &str) -> AppResult<String> {
    let lower = raw.to_ascii_lowercase();
    // Allow/deny lists may contain a single leading "*." wildcard prefix.
    let (wildcard, body) = if let Some(rest) = lower.strip_prefix("*.") {
        (true, rest)
    } else if lower == "*" || lower == "*." {
        return Err(AppError::Scope(
            "a bare \"*\" rule would match every host and is rejected; \
             scope a specific domain instead (e.g. *.example.com)"
                .into(),
        ));
    } else {
        (false, lower.as_str())
    };

    let host = normalize_host(body)?;
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2 {
        return Err(AppError::Scope(format!(
            "domain/hostname must contain at least one dot (e.g. example.com): {raw}"
        )));
    }
    // Reject effectively-unbounded wildcard suffixes such as "*.com".
    if wildcard && labels.len() < 2 {
        return Err(AppError::Scope(format!(
            "wildcard rules must cover at least two labels (e.g. *.example.com): {raw}"
        )));
    }
    match labels.last() {
        Some(tld) if tld.len() < 2 => {
            return Err(AppError::Scope(format!(
                "invalid top-level domain in scope value: {raw}"
            )));
        }
        _ => {}
    }
    if wildcard && labels.len() == 2 {
        // "*.com" style: the remaining body is a single public suffix label.
        if labels[0].len() < 3 {
            return Err(AppError::Scope(format!(
                "wildcard rules must cover at least two labels (e.g. *.example.com): {raw}"
            )));
        }
    }
    Ok(if wildcard {
        format!("*.{host}")
    } else {
        host.to_string()
    })
}

fn normalize_cidr_value(raw: &str) -> AppResult<String> {
    let (addr_part, prefix_part) = raw
        .split_once('/')
        .ok_or_else(|| AppError::Scope(format!("CIDR must be in address/prefix form: {raw}")))?;
    let prefix: u32 = prefix_part
        .trim()
        .parse()
        .map_err(|_| AppError::Scope(format!("invalid CIDR prefix: {raw}")))?;
    let ip: IpAddr = addr_part
        .trim()
        .parse()
        .map_err(|_| AppError::Scope(format!("invalid CIDR address: {raw}")))?;
    let (bits, floor) = match ip {
        IpAddr::V4(_) => (32u32, MAX_IPV4_PREFIX_FLOOR),
        IpAddr::V6(_) => (128u32, MAX_IPV6_PREFIX_FLOOR),
    };
    if prefix > bits {
        return Err(AppError::Scope(format!(
            "CIDR prefix /{prefix} exceeds the {bits}-bit address space: {raw}"
        )));
    }
    if prefix < floor {
        return Err(AppError::Scope(format!(
            "CIDR /{prefix} is too broad (minimum allowed is /{floor}); \
             use a narrower range or several rules: {raw}"
        )));
    }
    // Mask off host bits so 10.0.0.5/24 is stored canonically as 10.0.0.0/24.
    let masked = match ip {
        IpAddr::V4(v4) => {
            let mask = if prefix == 0 {
                0u32
            } else {
                u32::MAX << (32 - prefix)
            };
            IpAddr::V4(std::net::Ipv4Addr::from(u32::from(v4) & mask))
        }
        IpAddr::V6(v6) => {
            let mask = if prefix == 0 {
                0u128
            } else {
                u128::MAX << (128 - prefix)
            };
            IpAddr::V6(std::net::Ipv6Addr::from(u128::from(v6) & mask))
        }
    };
    Ok(format!("{masked}/{prefix}"))
}

fn normalize_url_value(raw: &str) -> AppResult<String> {
    let url =
        url::Url::parse(raw).map_err(|e| AppError::Scope(format!("invalid URL: {raw} ({e})")))?;
    if url.scheme() != "http" && url.scheme() != "https" {
        return Err(AppError::Scope(format!(
            "only http/https URLs are accepted as scope values: {raw}"
        )));
    }
    let host = url
        .host_str()
        .ok_or_else(|| AppError::Scope(format!("URL has no host: {raw}")))?;
    normalize_host(host)?;
    // Canonical form: scheme://host[:port][/path] - no userinfo/query/fragment.
    let mut out = format!("{}://{}", url.scheme(), normalize_host(host)?);
    if let Some(port) = url.port() {
        out.push_str(&format!(":{port}"));
    }
    let path = url.path();
    if path != "/" && !path.is_empty() {
        out.push_str(path);
    }
    Ok(out)
}

/// Normalize a bare host (no scheme/port/path expected, but tolerant of
/// userinfo and trailing dot so UI input like "Example.COM." works).
/// Returns an ASCII (Punycode) lower-cased hostname or a canonical IP string.
pub fn normalize_host(input: &str) -> AppResult<String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(AppError::Scope("host must not be empty".into()));
    }
    // Bracketed IPv6 literal: [::1] or [::1]:8080
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            let inside = &rest[..end];
            let ip: IpAddr = inside
                .parse()
                .map_err(|_| AppError::Scope(format!("invalid bracketed IP host: {input}")))?;
            return Ok(ip.to_string());
        }
        return Err(AppError::Scope(format!(
            "unterminated '[' in host: {input}"
        )));
    }
    // Strip any userinfo, path, query, fragment, and port.
    let mut s = trimmed;
    if let Some(idx) = s.rfind('@') {
        s = &s[idx + 1..];
    }
    for sep in ['/', '?', '#'] {
        if let Some(idx) = s.find(sep) {
            s = &s[..idx];
        }
    }
    if let Some(idx) = s.rfind(':') {
        // Could be host:port. Only strip if the suffix is all digits;
        // otherwise it may be a bare IPv6 address, which we keep whole.
        let after = &s[idx + 1..];
        if !after.is_empty() && after.chars().all(|c| c.is_ascii_digit()) {
            s = &s[..idx];
        }
    }
    let s = s.trim_end_matches('.').to_ascii_lowercase();
    if s.is_empty() {
        return Err(AppError::Scope(format!("host must not be empty: {input}")));
    }
    // IP literal?
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Ok(ip.to_string());
    }
    if s.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(AppError::Scope(format!(
            "host contains whitespace or control characters: {input}"
        )));
    }
    if s.contains('_') {
        return Err(AppError::Scope(format!(
            "hostname contains invalid character '_': {input}"
        )));
    }
    // IDNA/UTS-46 normalization to ASCII labels.
    let ascii = idna::domain_to_ascii(&s)
        .map_err(|e| AppError::Scope(format!("host is not a valid domain name: {input} ({e})")))?;
    let ascii = ascii.trim_end_matches('.').to_ascii_lowercase();
    // Each label: 1-63 chars, alphanumerics and interior hyphens.
    for label in ascii.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(AppError::Scope(format!(
                "invalid DNS label '{label}' in host: {input}"
            )));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(AppError::Scope(format!(
                "DNS label must not start or end with a hyphen: {input}"
            )));
        }
        if !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return Err(AppError::Scope(format!(
                "DNS label contains invalid characters: {input}"
            )));
        }
    }
    Ok(ascii)
}

/// Evaluate a target against a set of rules. Fail-closed: any normalization
/// problem yields `InvalidTarget`, and `Allow` requires an explicit allow
/// match with no deny match.
pub fn evaluate(rules: &[ScopeRule], target: &str) -> ScopeEvaluation {
    let trimmed = target.trim();
    if trimmed.is_empty() {
        return ScopeEvaluation {
            target: target.to_string(),
            verdict: ScopeVerdict::InvalidTarget,
            matched_allow_rule_id: None,
            matched_deny_rule_id: None,
            reason: "target is empty".into(),
        };
    }

    // Try to interpret the target. URLs carry a path that constrains URL
    // rules; bare hosts do not.
    let (host, url_path): (String, Option<String>) = match classify_target(trimmed) {
        Ok(v) => v,
        Err(reason) => {
            return ScopeEvaluation {
                target: target.to_string(),
                verdict: ScopeVerdict::InvalidTarget,
                matched_allow_rule_id: None,
                matched_deny_rule_id: None,
                reason,
            }
        }
    };

    let mut allow_id: Option<String> = None;
    let mut deny_id: Option<String> = None;

    for rule in rules {
        if rule_matches(rule, &host, url_path.as_deref()) {
            match rule.effect {
                RuleEffect::Allow => {
                    if allow_id.is_none() {
                        allow_id = Some(rule.id.clone());
                    }
                }
                RuleEffect::Deny => {
                    if deny_id.is_none() {
                        deny_id = Some(rule.id.clone());
                    }
                }
            }
        }
    }

    if deny_id.is_some() {
        return ScopeEvaluation {
            target: target.to_string(),
            verdict: ScopeVerdict::Deny,
            matched_allow_rule_id: allow_id,
            matched_deny_rule_id: deny_id,
            reason: "matched a deny rule (deny takes precedence over allow)".into(),
        };
    }
    if let Some(id) = allow_id {
        return ScopeEvaluation {
            target: target.to_string(),
            verdict: ScopeVerdict::Allow,
            matched_allow_rule_id: Some(id),
            matched_deny_rule_id: None,
            reason: "matched an allow rule and no deny rule".into(),
        };
    }
    ScopeEvaluation {
        target: target.to_string(),
        verdict: ScopeVerdict::NoMatch,
        matched_allow_rule_id: None,
        matched_deny_rule_id: None,
        reason: "no allow rule matched; active testing is not permitted".into(),
    }
}

/// Classify a raw target string into (normalized host, optional URL path).
/// Accepts bare hosts, host:port, user@host, full URLs, bare IPs, and CIDRs
/// (for CIDR targets the host part is the network address).
fn classify_target(raw: &str) -> Result<(String, Option<String>), String> {
    // CIDR target, e.g. 10.0.0.0/24
    if raw.contains('/') && !raw.contains("://") {
        if let Ok(cidr) = normalize_cidr_value(raw) {
            let host_part = cidr.split('/').next().unwrap_or(&cidr).to_string();
            return Ok((host_part, None));
        }
        // Not a valid CIDR; fall through and let host normalization judge it.
    }
    if let Ok(url) = url::Url::parse(raw) {
        if url.scheme() == "http" || url.scheme() == "https" {
            if let Some(host) = url.host_str() {
                let host_norm = normalize_host(host).map_err(|e| e.to_string())?;
                let path = url.path();
                let path_norm = if path.is_empty() {
                    "/".to_string()
                } else {
                    path.to_string()
                };
                return Ok((host_norm, Some(path_norm)));
            }
        }
    }
    let host = normalize_host(raw).map_err(|e| e.to_string())?;
    Ok((host, None))
}

/// Does a single rule match the (already normalized) target host?
fn rule_matches(rule: &ScopeRule, host: &str, url_path: Option<&str>) -> bool {
    match rule.kind {
        ScopeKind::Domain | ScopeKind::Hostname => {
            let value = rule.value.as_str();
            if let Some(suffix) = value.strip_prefix("*.") {
                // Wildcard: any subdomain (any depth), never the apex.
                host.len() > suffix.len()
                    && host.ends_with(suffix)
                    && host.as_bytes().get(host.len() - suffix.len() - 1) == Some(&b'.')
            } else {
                // Exact host, or a subdomain of a domain rule? Domain rules
                // cover the apex and all subdomains; hostname rules are
                // exact-only.
                if rule.kind == ScopeKind::Domain {
                    host == value
                        || (host.len() > value.len()
                            && host.ends_with(value)
                            && host.as_bytes().get(host.len() - value.len() - 1) == Some(&b'.'))
                } else {
                    host == value
                }
            }
        }
        ScopeKind::IpAddress => {
            let (Ok(rule_ip), Ok(host_ip)) = (rule.value.parse::<IpAddr>(), host.parse::<IpAddr>())
            else {
                return false;
            };
            rule_ip == host_ip
        }
        ScopeKind::Cidr => {
            let Some((net, prefix_s)) = rule.value.split_once('/') else {
                return false;
            };
            let Ok(prefix) = prefix_s.parse::<u32>() else {
                return false;
            };
            let Ok(net_ip) = net.parse::<IpAddr>() else {
                return false;
            };
            match (net_ip, host.parse::<IpAddr>()) {
                (IpAddr::V4(net4), Ok(IpAddr::V4(host4))) => cidr_contains_v4(net4, prefix, host4),
                (IpAddr::V6(net6), Ok(IpAddr::V6(host6))) => cidr_contains_v6(net6, prefix, host6),
                _ => false,
            }
        }
        ScopeKind::Url => {
            // stored: scheme://host[:port][/path]
            let Ok(rule_url) = url::Url::parse(&rule.value) else {
                return false;
            };
            let Some(rule_host) = rule_url.host_str() else {
                return false;
            };
            let Ok(rule_host_norm) = normalize_host(rule_host) else {
                return false;
            };
            if rule_host_norm != host {
                return false;
            }
            // A URL rule with a path only matches targets under that path.
            // A bare-host target has no path evidence, so it cannot match a
            // path-constrained URL rule (fail closed).
            let rule_path = rule_url.path();
            if rule_path.is_empty() || rule_path == "/" {
                return true;
            }
            match url_path {
                Some(p) => p == rule_path || p.starts_with(&format!("{rule_path}/")),
                None => false,
            }
        }
        ScopeKind::Repository => {
            // Repository rules match the submitted value verbatim (trimmed,
            // case preserved). Discovery code must compare the same string.
            rule.value == host.trim()
        }
    }
}

fn cidr_contains_v4(net: std::net::Ipv4Addr, prefix: u32, host: std::net::Ipv4Addr) -> bool {
    if prefix == 0 {
        return true;
    }
    let mask = u32::MAX << (32 - prefix);
    (u32::from(net) & mask) == (u32::from(host) & mask)
}

fn cidr_contains_v6(net: std::net::Ipv6Addr, prefix: u32, host: std::net::Ipv6Addr) -> bool {
    if prefix == 0 {
        return true;
    }
    let mask = u128::MAX << (128 - prefix);
    (u128::from(net) & mask) == (u128::from(host) & mask)
}

/// Human-readable warnings for a rule (broad wildcard, broad CIDR, ...).
/// These are non-blocking: the rule is still stored, but the UI surfaces them
/// before the user runs anything (PRD §8.11).
pub fn rule_warnings(rule: &ScopeRule) -> Vec<String> {
    let mut warnings = Vec::new();
    match rule.kind {
        ScopeKind::Domain | ScopeKind::Hostname => {
            if rule.value.starts_with("*.") {
                warnings.push(format!(
                    "Wildcard rule '{}' matches every subdomain of {}. \
                     Confirm you are authorized for the entire subdomain space.",
                    rule.value,
                    &rule.value[2..]
                ));
            }
        }
        ScopeKind::Cidr => {
            if let Some((_, prefix_s)) = rule.value.split_once('/') {
                if let Ok(prefix) = prefix_s.parse::<u32>() {
                    let is_v6 = rule.value.contains(':');
                    let (floor, bits) = if is_v6 {
                        (MAX_IPV6_PREFIX_FLOOR, 128)
                    } else {
                        (MAX_IPV4_PREFIX_FLOOR, 32)
                    };
                    if prefix <= floor + 4 {
                        let hosts = 2u128.pow(bits - prefix);
                        warnings.push(format!(
                            "CIDR {} covers {} addresses. Confirm this range is \
                             fully within your authorized scope.",
                            rule.value, hosts
                        ));
                    }
                }
            }
        }
        _ => {}
    }
    warnings
}

/// Precompiled scope matcher: parses rule matchers once per scan and
/// memoizes host verdicts. Semantics identical to `evaluate` (deny wins);
/// engines still re-check redirects via the same compiled form.
pub struct CompiledScope {
    rules: Vec<ScopeRule>,
    cache: std::sync::Mutex<std::collections::HashMap<String, bool>>,
}

impl CompiledScope {
    pub fn new(rules: Vec<ScopeRule>) -> Self {
        Self {
            rules,
            cache: std::sync::Mutex::new(std::collections::HashMap::new()),
        }
    }
    pub fn allows(&self, target: &str) -> bool {
        if let Some(v) = self
            .cache
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(target)
        {
            return *v;
        }
        let verdict = evaluate(&self.rules, target).verdict;
        let allowed = matches!(verdict, ScopeVerdict::Allow);
        self.cache
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(target.to_string(), allowed);
        allowed
    }
    pub fn rules(&self) -> &[ScopeRule] {
        &self.rules
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(kind: ScopeKind, value: &str, effect: RuleEffect) -> ScopeRule {
        ScopeRule {
            id: format!("r-{kind:?}-{value}"),
            project_id: "p1".into(),
            kind,
            value: normalize_rule_value(kind, value).unwrap(),
            effect,
            label: None,
            created_at: "2026-01-01T00:00:00Z".into(),
            updated_at: "2026-01-01T00:00:00Z".into(),
        }
    }

    #[test]
    fn domain_rule_matches_apex_and_subdomains() {
        let rules = vec![rule(ScopeKind::Domain, "example.com", RuleEffect::Allow)];
        assert_eq!(evaluate(&rules, "example.com").verdict, ScopeVerdict::Allow);
        assert_eq!(
            evaluate(&rules, "api.example.com").verdict,
            ScopeVerdict::Allow
        );
        assert_eq!(
            evaluate(&rules, "deep.api.example.com").verdict,
            ScopeVerdict::Allow
        );
        assert_eq!(
            evaluate(&rules, "notexample.com").verdict,
            ScopeVerdict::NoMatch
        );
        assert_eq!(
            evaluate(&rules, "example.com.evil.com").verdict,
            ScopeVerdict::NoMatch
        );
    }

    #[test]
    fn wildcard_matches_subdomains_but_not_apex() {
        let rules = vec![rule(ScopeKind::Domain, "*.example.com", RuleEffect::Allow)];
        assert_eq!(
            evaluate(&rules, "api.example.com").verdict,
            ScopeVerdict::Allow
        );
        assert_eq!(
            evaluate(&rules, "a.b.example.com").verdict,
            ScopeVerdict::Allow
        );
        assert_eq!(
            evaluate(&rules, "example.com").verdict,
            ScopeVerdict::NoMatch
        );
    }

    #[test]
    fn hostname_rule_is_exact_only() {
        let rules = vec![rule(
            ScopeKind::Hostname,
            "api.example.com",
            RuleEffect::Allow,
        )];
        assert_eq!(
            evaluate(&rules, "api.example.com").verdict,
            ScopeVerdict::Allow
        );
        assert_eq!(
            evaluate(&rules, "www.api.example.com").verdict,
            ScopeVerdict::NoMatch
        );
        assert_eq!(
            evaluate(&rules, "example.com").verdict,
            ScopeVerdict::NoMatch
        );
    }

    #[test]
    fn deny_takes_precedence_over_allow() {
        let rules = vec![
            rule(ScopeKind::Domain, "example.com", RuleEffect::Allow),
            rule(
                ScopeKind::Hostname,
                "internal.example.com",
                RuleEffect::Deny,
            ),
        ];
        let ev = evaluate(&rules, "internal.example.com");
        assert_eq!(ev.verdict, ScopeVerdict::Deny);
        assert!(ev.matched_deny_rule_id.is_some());
        assert!(ev.matched_allow_rule_id.is_some());
        assert_eq!(
            evaluate(&rules, "api.example.com").verdict,
            ScopeVerdict::Allow
        );
    }

    #[test]
    fn normalization_defeats_case_trailing_dot_and_userinfo_tricks() {
        let rules = vec![rule(ScopeKind::Domain, "example.com", RuleEffect::Allow)];
        assert_eq!(
            evaluate(&rules, "EXAMPLE.COM.").verdict,
            ScopeVerdict::Allow
        );
        assert_eq!(
            evaluate(&rules, "user@api.example.com").verdict,
            ScopeVerdict::Allow
        );
        assert_eq!(
            evaluate(&rules, "api.example.com:8443").verdict,
            ScopeVerdict::Allow
        );
        assert_eq!(
            evaluate(&rules, "https://API.Example.Com/path?q=1").verdict,
            ScopeVerdict::Allow
        );
        // Not tricks exactly, but out of scope and must stay out:
        assert_eq!(
            evaluate(&rules, "example.com@evil.com").verdict,
            ScopeVerdict::NoMatch
        );
    }

    #[test]
    fn empty_rules_fail_closed() {
        assert_eq!(evaluate(&[], "example.com").verdict, ScopeVerdict::NoMatch);
        assert_eq!(evaluate(&[], "10.0.0.1").verdict, ScopeVerdict::NoMatch);
    }

    #[test]
    fn invalid_targets_fail_closed() {
        let rules = vec![rule(ScopeKind::Domain, "example.com", RuleEffect::Allow)];
        assert_eq!(evaluate(&rules, "").verdict, ScopeVerdict::InvalidTarget);
        assert_eq!(
            evaluate(&rules, "bad_host!.com").verdict,
            ScopeVerdict::InvalidTarget
        );
        assert_eq!(evaluate(&rules, "   ").verdict, ScopeVerdict::InvalidTarget);
    }

    #[test]
    fn cidr_matching_and_bounds() {
        let rules = vec![rule(ScopeKind::Cidr, "10.0.0.0/24", RuleEffect::Allow)];
        assert_eq!(evaluate(&rules, "10.0.0.5").verdict, ScopeVerdict::Allow);
        assert_eq!(evaluate(&rules, "10.0.1.5").verdict, ScopeVerdict::NoMatch);
        assert_eq!(evaluate(&rules, "10.0.0.0/24").verdict, ScopeVerdict::Allow);
        // host bits are masked at normalization time
        assert_eq!(
            normalize_rule_value(ScopeKind::Cidr, "10.0.0.5/24").unwrap(),
            "10.0.0.0/24"
        );
        // too-broad ranges are rejected
        assert!(normalize_rule_value(ScopeKind::Cidr, "10.0.0.0/7").is_err());
        assert!(normalize_rule_value(ScopeKind::Cidr, "0.0.0.0/0").is_err());
        assert!(normalize_rule_value(ScopeKind::Cidr, "2001:db8::/31").is_err());
    }

    #[test]
    fn ip_rule_exact_match() {
        let rules = vec![rule(
            ScopeKind::IpAddress,
            "192.168.1.10",
            RuleEffect::Allow,
        )];
        assert_eq!(
            evaluate(&rules, "192.168.1.10").verdict,
            ScopeVerdict::Allow
        );
        assert_eq!(
            evaluate(&rules, "192.168.1.11").verdict,
            ScopeVerdict::NoMatch
        );
        assert_eq!(
            evaluate(&rules, "example.com").verdict,
            ScopeVerdict::NoMatch
        );
    }

    #[test]
    fn url_rule_path_containment() {
        let rules = vec![rule(
            ScopeKind::Url,
            "https://app.example.com/api",
            RuleEffect::Allow,
        )];
        assert_eq!(
            evaluate(&rules, "https://app.example.com/api").verdict,
            ScopeVerdict::Allow
        );
        assert_eq!(
            evaluate(&rules, "https://app.example.com/api/v1/users").verdict,
            ScopeVerdict::Allow
        );
        assert_eq!(
            evaluate(&rules, "https://app.example.com/apiary").verdict,
            ScopeVerdict::NoMatch
        );
        assert_eq!(
            evaluate(&rules, "https://app.example.com/other").verdict,
            ScopeVerdict::NoMatch
        );
        // bare host carries no path evidence -> cannot match path rule
        assert_eq!(
            evaluate(&rules, "app.example.com").verdict,
            ScopeVerdict::NoMatch
        );
    }

    #[test]
    fn unbounded_wildcards_are_rejected() {
        assert!(normalize_rule_value(ScopeKind::Domain, "*").is_err());
        assert!(normalize_rule_value(ScopeKind::Domain, "*.com").is_err());
        assert!(normalize_rule_value(ScopeKind::Domain, "*.co").is_err());
        assert!(normalize_rule_value(ScopeKind::Domain, "example").is_err());
        assert!(normalize_rule_value(ScopeKind::Domain, "").is_err());
    }

    #[test]
    fn normalize_host_handles_idna_and_ips() {
        assert_eq!(normalize_host("Example.COM.").unwrap(), "example.com");
        assert_eq!(normalize_host("münchen.de").unwrap(), "xn--mnchen-3ya.de");
        assert_eq!(normalize_host("10.0.0.1").unwrap(), "10.0.0.1");
        assert_eq!(normalize_host("[2001:db8::1]:443").unwrap(), "2001:db8::1");
        assert!(normalize_host("bad_host.local").is_err());
    }

    #[test]
    fn broad_rules_produce_warnings() {
        let wc = rule(ScopeKind::Domain, "*.example.com", RuleEffect::Allow);
        assert_eq!(rule_warnings(&wc).len(), 1);
        let cidr = rule(ScopeKind::Cidr, "10.0.0.0/8", RuleEffect::Allow);
        assert_eq!(rule_warnings(&cidr).len(), 1);
        let plain = rule(ScopeKind::Domain, "example.com", RuleEffect::Allow);
        assert!(rule_warnings(&plain).is_empty());
    }
}
