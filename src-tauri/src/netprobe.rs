//! Network probing primitives: scoped HTTP client, DNS resolution, and TLS
//! certificate inspection.
//!
//! Safety choke points (PRD §8):
//! * Every HTTP request is preceded by a scope evaluation of its URL.
//! * Redirects are followed manually, one hop at a time, re-evaluating
//!   scope for each `Location` before following it. Out-of-scope redirects
//!   are stopped and reported, never fetched.
//! * DNS answers are data: resolving an in-scope hostname to an
//!   out-of-scope IP does not authorize testing that IP (the IP is recorded
//!   as an observation only; active checks gate on the hostname verdict).
//! * Response bodies are size/time bounded and treated as untrusted text.

use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::OnceLock;
use std::time::Duration;

use hickory_resolver::config::ResolverConfig;
use hickory_resolver::proto::rr::{RData, RecordType};
use hickory_resolver::TokioResolver;
use serde_json::{json, Value};
use tokio_rustls::rustls::client::danger::ServerCertVerifier;
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use tokio_rustls::rustls::{
    ClientConfig, DigitallySignedStruct, Error as TlsError, SignatureScheme,
};

use crate::error::{AppError, AppResult};
use crate::redact;
use crate::scope::{evaluate, ScopeRule};

/// Hard caps for probed response bodies.
pub const MAX_BODY_BYTES: usize = 512 * 1024;
pub const MAX_REDIRECTS: usize = 5;

/// A scoped HTTP probe outcome.
#[derive(Debug, Clone)]
pub struct HttpObservation {
    pub requested_url: String,
    pub final_url: String,
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body_excerpt: String,
    pub redirect_chain: Vec<String>,
    pub stopped_redirect: Option<String>,
    pub content_type: Option<String>,
    pub elapsed_ms: i64,
    pub remote_addr: Option<String>,
}

/// Default reqwest client for tool downloads (no scope gate needed there —
/// URLs are pinned in code). Timeouts are generous; streaming is caller's job.
pub fn http_client() -> AppResult<reqwest::Client> {
    reqwest::Client::builder()
        .user_agent("Theodolite/0.1 (+local security workstation)")
        .timeout(Duration::from_secs(30))
        .connect_timeout(Duration::from_secs(10))
        .build()
        .map_err(|e| AppError::Internal(format!("http client: {e}")))
}

fn scoped_client(rules: &[ScopeRule], timeout: Duration) -> AppResult<reqwest::Client> {
    let _ = rules; // decisions happen per-request in probe_http
    reqwest::Client::builder()
        .user_agent("Theodolite/0.1 (+local security workstation)")
        .timeout(timeout)
        .connect_timeout(Duration::from_secs(8))
        .redirect(reqwest::redirect::Policy::none())
        .pool_max_idle_per_host(2)
        .build()
        .map_err(|e| AppError::Internal(format!("http client: {e}")))
}

/// GET `raw_url` only if `rules` allow it. Redirects are re-evaluated.
/// Returns the observation; `stopped_redirect` records an out-of-scope hop
/// that was refused.
pub async fn probe_http(
    rules: &[ScopeRule],
    raw_url: &str,
    timeout: Duration,
    max_body: usize,
    extra_headers: &[(String, String)],
) -> AppResult<HttpObservation> {
    let verdict = evaluate(rules, raw_url);
    if !verdict.verdict.is_allowed() {
        return Err(AppError::Forbidden(format!(
            "scope verdict {:?} for {raw_url}: {}",
            verdict.verdict, verdict.reason
        )));
    }
    let client = scoped_client(rules, timeout)?;
    let started = std::time::Instant::now();
    let mut current = raw_url.to_string();
    let mut chain: Vec<String> = vec![current.clone()];
    let mut stopped: Option<String> = None;

    for _hop in 0..=MAX_REDIRECTS {
        let mut req = client.get(&current);
        for (k, v) in extra_headers {
            req = req.header(k.as_str(), v.as_str());
        }
        let resp = req
            .send()
            .await
            .map_err(|e| AppError::Internal(format!("GET {current} failed: {e}")))?;
        let status = resp.status().as_u16();
        let headers: Vec<(String, String)> = resp
            .headers()
            .iter()
            .map(|(k, v)| {
                (
                    k.as_str().to_string(),
                    v.to_str().unwrap_or_default().to_string(),
                )
            })
            .collect();
        let remote_addr = resp.remote_addr().map(|a| a.ip().to_string());
        let content_type = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());

        if (300..400).contains(&status) {
            let location = resp
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_string());
            match location {
                Some(loc) => {
                    // Resolve relative Location against current URL.
                    let next = match url::Url::parse(&current).and_then(|base| base.join(&loc)) {
                        Ok(u) => u.to_string(),
                        Err(_) => {
                            return Ok(HttpObservation {
                                requested_url: raw_url.to_string(),
                                final_url: current,
                                status,
                                headers,
                                body_excerpt: String::new(),
                                redirect_chain: chain,
                                stopped_redirect: Some(format!(
                                    "unparseable redirect Location: {loc}"
                                )),
                                content_type,
                                elapsed_ms: started.elapsed().as_millis() as i64,
                                remote_addr,
                            });
                        }
                    };
                    let next_verdict = evaluate(rules, &next);
                    if !next_verdict.verdict.is_allowed() {
                        stopped = Some(format!(
                            "redirect to {next} refused: scope verdict {:?} ({})",
                            next_verdict.verdict, next_verdict.reason
                        ));
                        chain.push(next);
                        // Return what we have (the redirect response itself).
                        return Ok(HttpObservation {
                            requested_url: raw_url.to_string(),
                            final_url: current,
                            status,
                            headers,
                            body_excerpt: String::new(),
                            redirect_chain: chain,
                            stopped_redirect: stopped,
                            content_type,
                            elapsed_ms: started.elapsed().as_millis() as i64,
                            remote_addr,
                        });
                    }
                    if chain.contains(&next) {
                        return Ok(HttpObservation {
                            requested_url: raw_url.to_string(),
                            final_url: current,
                            status,
                            headers,
                            body_excerpt: String::new(),
                            redirect_chain: chain,
                            stopped_redirect: Some(format!("redirect loop refused: {next}")),
                            content_type,
                            elapsed_ms: started.elapsed().as_millis() as i64,
                            remote_addr,
                        });
                    }
                    chain.push(next.clone());
                    current = next;
                    continue;
                }
                None => {
                    // 3xx without Location: treat as final.
                    return Ok(HttpObservation {
                        requested_url: raw_url.to_string(),
                        final_url: current,
                        status,
                        headers,
                        body_excerpt: String::new(),
                        redirect_chain: chain,
                        stopped_redirect: stopped,
                        content_type,
                        elapsed_ms: started.elapsed().as_millis() as i64,
                        remote_addr,
                    });
                }
            }
        }

        // Final response: read bounded body.
        let body = read_bounded(resp, max_body).await;
        return Ok(HttpObservation {
            requested_url: raw_url.to_string(),
            final_url: current,
            status,
            headers,
            body_excerpt: body,
            redirect_chain: chain,
            stopped_redirect: stopped,
            content_type,
            elapsed_ms: started.elapsed().as_millis() as i64,
            remote_addr,
        });
    }

    Err(AppError::Internal(format!(
        "too many redirects for {raw_url} (>{MAX_REDIRECTS})"
    )))
}

async fn read_bounded(resp: reqwest::Response, max: usize) -> String {
    use futures_util::StreamExt;
    let mut stream = resp.bytes_stream();
    let mut buf: Vec<u8> = Vec::new();
    while let Some(chunk) = stream.next().await {
        match chunk {
            Ok(bytes) => {
                if buf.len() + bytes.len() > max {
                    let take = max.saturating_sub(buf.len());
                    buf.extend_from_slice(&bytes[..take]);
                    break;
                }
                buf.extend_from_slice(&bytes);
            }
            Err(_) => break,
        }
    }
    String::from_utf8_lossy(&buf).to_string()
}

// ------------------------------------------------------------------ DNS

#[derive(Debug, Clone)]
pub struct DnsResult {
    pub hostname: String,
    pub a: Vec<String>,
    pub aaaa: Vec<String>,
    pub cname: Option<String>,
    pub mx: Vec<String>,
    pub txt: Vec<String>,
    pub ns: Vec<String>,
    pub soa: Option<String>,
}

pub fn shared_resolver() -> AppResult<TokioResolver> {
    resolver()
}

fn resolver() -> AppResult<TokioResolver> {
    // Prefer the operating-system resolver configuration; fall back to
    // Cloudflare public resolvers when unavailable.
    if let Ok(mut builder) = TokioResolver::builder_tokio() {
        builder.options_mut().timeout = Duration::from_secs(8);
        builder.options_mut().attempts = 2;
        if let Ok(r) = builder.build() {
            return Ok(r);
        }
    }
    use hickory_resolver::net::runtime::TokioRuntimeProvider;
    let mut config = ResolverConfig::default();
    for ip in ["1.1.1.1", "1.0.0.1"] {
        let parsed: IpAddr = ip.parse().unwrap();
        config
            .name_servers
            .push(hickory_resolver::config::NameServerConfig::new(
                parsed,
                true,
                vec![hickory_resolver::config::ConnectionConfig::udp()],
            ));
    }
    let mut opts = hickory_resolver::config::ResolverOpts::default();
    opts.timeout = Duration::from_secs(8);
    opts.attempts = 2;
    TokioResolver::builder_with_config(config, TokioRuntimeProvider::default())
        .with_options(opts)
        .build()
        .map_err(|e| AppError::Internal(format!("dns resolver: {e}")))
}

/// Resolve A/AAAA/CNAME/MX/TXT/NS/SOA for a hostname. Errors per-record-type
/// are tolerated (partial results preserved); a total failure yields an
/// error only when every lookup fails *and* the caller treats it as fatal —
/// here we return whatever collected.
pub async fn resolve_host(hostname: &str) -> AppResult<DnsResult> {
    let resolver = resolver()?;
    resolve_host_with(&resolver, hostname).await
}

/// Resolve using a caller-owned resolver (reuse across hosts in bulk runs —
/// creating one resolver per host was a major source of scan slowness).
pub async fn resolve_host_with(
    resolver: &hickory_resolver::TokioResolver,
    hostname: &str,
) -> AppResult<DnsResult> {
    let resolver = resolver.clone();
    let hostname = hostname.to_string();
    // All record types in parallel (was 7 sequential awaits/host).
    let (a_r, aaaa_r, cname_r, mx_r, txt_r, ns_r, soa_r) = tokio::join!(
        resolver.lookup(hostname.clone(), RecordType::A),
        resolver.lookup(hostname.clone(), RecordType::AAAA),
        resolver.lookup(hostname.clone(), RecordType::CNAME),
        resolver.lookup(hostname.clone(), RecordType::MX),
        resolver.lookup(hostname.clone(), RecordType::TXT),
        resolver.lookup(hostname.clone(), RecordType::NS),
        resolver.lookup(hostname.clone(), RecordType::SOA),
    );
    let mut out = DnsResult {
        hostname,
        a: Vec::new(),
        aaaa: Vec::new(),
        cname: None,
        mx: Vec::new(),
        txt: Vec::new(),
        ns: Vec::new(),
        soa: None,
    };
    if let Ok(lookup) = a_r {
        for rec in lookup.answers() {
            if let RData::A(a) = &rec.data {
                out.a.push(a.0.to_string());
            }
        }
    }
    if let Ok(lookup) = aaaa_r {
        for rec in lookup.answers() {
            if let RData::AAAA(a) = &rec.data {
                out.aaaa.push(a.0.to_string());
            }
        }
    }
    if let Ok(lookup) = cname_r {
        for rec in lookup.answers() {
            if let RData::CNAME(c) = &rec.data {
                out.cname = Some(c.0.to_string().trim_end_matches('.').to_string());
            }
        }
    }
    if let Ok(lookup) = mx_r {
        for rec in lookup.answers() {
            if let RData::MX(mx) = &rec.data {
                out.mx.push(format!(
                    "{} {}",
                    mx.preference,
                    mx.exchange.to_string().trim_end_matches('.')
                ));
            }
        }
    }
    if let Ok(lookup) = txt_r {
        for rec in lookup.answers() {
            if let RData::TXT(t) = &rec.data {
                for s in t.txt_data.iter() {
                    out.txt.push(String::from_utf8_lossy(s).to_string());
                }
            }
        }
    }
    if let Ok(lookup) = ns_r {
        for rec in lookup.answers() {
            if let RData::NS(n) = &rec.data {
                out.ns
                    .push(n.0.to_string().trim_end_matches('.').to_string());
            }
        }
    }
    if let Ok(lookup) = soa_r {
        for rec in lookup.answers() {
            if let RData::SOA(soa) = &rec.data {
                out.soa = Some(format!(
                    "{} {} {} {} {}",
                    soa.mname.to_string().trim_end_matches('.'),
                    soa.rname.to_string().trim_end_matches('.'),
                    soa.serial,
                    soa.refresh,
                    soa.minimum
                ));
            }
        }
    }
    out.a.sort();
    out.aaaa.sort();
    out.mx.sort();
    out.ns.sort();
    Ok(out)
}

/// Reverse DNS (PTR) via hickory system resolver. Best-effort.
pub async fn reverse_lookup(ip: IpAddr) -> Option<String> {
    // PTR via the same Hickory resolver (system config).
    let resolver = TokioResolver::builder_tokio().ok()?.build().ok()?;
    let ptr_name = match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            format!("{}.{}.{}.{}.in-addr.arpa", o[3], o[2], o[1], o[0])
        }
        IpAddr::V6(v6) => {
            let hex: String = v6
                .octets()
                .iter()
                .rev()
                .map(|b| format!("{:x}{:x}", b & 0xf, b >> 4))
                .collect();
            let dotted: Vec<String> = hex.chars().map(|c| c.to_string()).collect();
            format!("{}.ip6.arpa", dotted.join("."))
        }
    };
    let lookup = resolver.lookup(&ptr_name, RecordType::PTR).await.ok()?;
    for rec in lookup.answers() {
        if let RData::PTR(ptr) = &rec.data {
            return Some(ptr.0.to_string().trim_end_matches('.').to_string());
        }
    }
    None
}

// ------------------------------------------------------------------ TLS

/// Certificate facts + TLS handshake notes for one host:port.
#[derive(Debug, Clone)]
pub struct TlsInfo {
    pub host: String,
    pub port: u16,
    pub present: bool,
    pub negotiated_protocol: Option<String>,
    pub cipher_suite: Option<String>,
    pub subject_alt_names: Vec<String>,
    pub issuer: Option<String>,
    pub subject: Option<String>,
    pub not_before: Option<String>,
    pub not_after: Option<String>,
    pub serial_number: Option<String>,
    pub signature_algorithm: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug)]
struct AcceptAllVerifier;

impl ServerCertVerifier for AcceptAllVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<tokio_rustls::rustls::client::danger::ServerCertVerified, TlsError> {
        Ok(tokio_rustls::rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<tokio_rustls::rustls::client::danger::HandshakeSignatureValid, TlsError> {
        Ok(tokio_rustls::rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<tokio_rustls::rustls::client::danger::HandshakeSignatureValid, TlsError> {
        Ok(tokio_rustls::rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::RSA_PKCS1_SHA1,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ECDSA_NISTP521_SHA512,
            SignatureScheme::ED25519,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
        ]
    }
}

static CRYPTO_PROVIDER: OnceLock<()> = OnceLock::new();

fn ensure_crypto_provider() {
    let _ = CRYPTO_PROVIDER.get_or_init(|| {
        let _ = tokio_rustls::rustls::crypto::aws_lc_rs::default_provider().install_default();
    });
}

fn fill_cert_facts(info: &mut TlsInfo, der: &[u8]) {
    tls_parse::fill(info, der);
}

/// Parse certificate facts (SANs, issuer/subject, validity, serial, sigalg)
/// from DER bytes without external x509 crates: minimal ASN.1 DER walk.
pub mod tls_parse {
    use super::TlsInfo;

    pub fn fill(info: &mut TlsInfo, der: &[u8]) {
        if let Some(facts) = parse(der) {
            info.subject_alt_names = facts.sans;
            info.issuer = facts.issuer;
            info.subject = facts.subject;
            info.not_before = facts.not_before;
            info.not_after = facts.not_after;
            info.serial_number = facts.serial;
            info.signature_algorithm = facts.sigalg;
        }
    }

    pub struct Facts {
        pub sans: Vec<String>,
        pub issuer: Option<String>,
        pub subject: Option<String>,
        pub not_before: Option<String>,
        pub not_after: Option<String>,
        pub serial: Option<String>,
        pub sigalg: Option<String>,
    }

    // --- minimal DER helpers -------------------------------------------------
    fn read_len(data: &[u8], pos: &mut usize) -> Option<usize> {
        let first = *data.get(*pos)?;
        *pos += 1;
        if first < 0x80 {
            Some(first as usize)
        } else {
            let n = (first & 0x7f) as usize;
            if n == 0 || n > 4 {
                return None;
            }
            let mut val: usize = 0;
            for _ in 0..n {
                val = (val << 8) | (*data.get(*pos)? as usize);
                *pos += 1;
            }
            Some(val)
        }
    }

    /// Read one TLV starting at pos; returns (tag, content_start, content_end, next_pos).
    fn read_tlv(data: &[u8], pos: &mut usize) -> Option<(u8, usize, usize, usize)> {
        let tag = *data.get(*pos)?;
        *pos += 1;
        let len = read_len(data, pos)?;
        let start = *pos;
        let end = start.checked_add(len)?;
        if end > data.len() {
            return None;
        }
        *pos = end;
        Some((tag, start, end, end))
    }

    fn oid_string(bytes: &[u8]) -> String {
        if bytes.is_empty() {
            return String::new();
        }
        let first = bytes[0] as u32;
        let mut parts = vec![(first / 40).to_string(), (first % 40).to_string()];
        let mut val: u64 = 0;
        for &b in &bytes[1..] {
            val = (val << 7) | (b & 0x7f) as u64;
            if b & 0x80 == 0 {
                parts.push(val.to_string());
                val = 0;
            }
        }
        parts.join(".")
    }

    fn parse_name(der: &[u8], start: usize, end: usize) -> Option<String> {
        // Name ::= SEQUENCE OF SET OF SEQUENCE { OID, value }
        let mut pos = start;
        let mut cn: Option<String> = None;
        let mut out_parts: Vec<String> = Vec::new();
        while pos < end {
            let (tag, s, e, _n) = read_tlv(der, &mut pos)?;
            if tag != 0x31 && tag != 0x30 {
                continue;
            }
            let mut inner = s;
            while inner < e {
                let (t2, s2, _e2, _n2) = read_tlv(der, &mut inner)?;
                if t2 != 0x30 {
                    continue;
                }
                let mut p = s2;
                let (oid_tag, os, oe, _no) = read_tlv(der, &mut p)?;
                if oid_tag != 0x06 {
                    continue;
                }
                let oid = oid_string(&der[os..oe]);
                let (vtag, vs, ve, _nv) = read_tlv(der, &mut p)?;
                let _ = vtag;
                let value = String::from_utf8_lossy(&der[vs..ve]).trim().to_string();
                if oid == "2.5.4.3" {
                    cn = Some(value.clone());
                }
                if !value.is_empty() {
                    out_parts.push(value);
                }
            }
        }
        cn.or_else(|| {
            if out_parts.is_empty() {
                None
            } else {
                Some(out_parts.join(", "))
            }
        })
    }

    fn parse_time(tag: u8, bytes: &[u8]) -> Option<String> {
        let s = std::str::from_utf8(bytes).ok()?.trim();
        // UTCTime (0x17): YYMMDDHHMMSSZ ; GeneralizedTime (0x18): YYYYMMDDHHMMSSZ
        let digits: String = s.chars().take_while(|c| c.is_ascii_digit()).collect();
        if tag == 0x17 && digits.len() >= 10 {
            let yy: i64 = digits[0..2].parse().ok()?;
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            Some(format!(
                "{}-{}-{}T{}:{}:{}Z",
                year,
                &digits[2..4],
                &digits[4..6],
                &digits[6..8],
                &digits[8..10],
                if digits.len() >= 12 {
                    &digits[10..12]
                } else {
                    "00"
                }
            ))
        } else if tag == 0x18 && digits.len() >= 14 {
            Some(format!(
                "{}-{}-{}T{}:{}:{}Z",
                &digits[0..4],
                &digits[4..6],
                &digits[6..8],
                &digits[8..10],
                &digits[10..12],
                &digits[12..14]
            ))
        } else {
            None
        }
    }

    pub fn parse(der: &[u8]) -> Option<Facts> {
        // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
        let mut pos = 0usize;
        let (tag, cs, ce, _) = read_tlv(der, &mut pos)?;
        if tag != 0x30 {
            return None;
        }
        let mut p = cs;
        let (tbs_tag, tbs_s, tbs_e, _nt) = read_tlv(der, &mut p)?;
        if tbs_tag != 0x30 {
            return None;
        }
        let mut facts = Facts {
            sans: Vec::new(),
            issuer: None,
            subject: None,
            not_before: None,
            not_after: None,
            serial: None,
            sigalg: None,
        };

        let mut q = tbs_s;
        // Optional [0] version.
        if let Some((t, _s, _e, _n)) = peek_tlv(der, &mut q.clone()) {
            if t == 0xa0 {
                let _ = read_tlv(der, &mut q);
            }
        }
        // serialNumber INTEGER
        if let Some((t, s, e, _n)) = read_tlv(der, &mut q) {
            if t == 0x02 {
                let hex: String = der[s..e].iter().map(|b| format!("{b:02x}")).collect();
                facts.serial = Some(hex);
            }
        }
        // signature AlgorithmIdentifier
        if let Some((t, s, e, _n)) = read_tlv(der, &mut q) {
            if t == 0x30 {
                if let Some((ot, os, oe, _)) = read_tlv(der, &mut { s }) {
                    let _ = (ot, os, oe);
                }
                // re-read first element properly
                let mut r = s;
                if let Some((ot, os, oe, _)) = read_tlv(der, &mut r) {
                    if ot == 0x06 {
                        let oid = oid_string(&der[os..oe]);
                        facts.sigalg = Some(sigalg_name(&oid));
                    }
                }
                let _ = e;
            }
        }
        // issuer Name
        if let Some((t, s, e, _n)) = read_tlv(der, &mut q) {
            if t == 0x30 {
                facts.issuer = parse_name(der, s, e);
            }
        }
        // validity SEQUENCE { notBefore, notAfter }
        if let Some((t, s, e, _n)) = read_tlv(der, &mut q) {
            if t == 0x30 {
                let mut r = s;
                if let Some((tt, ts, te, _)) = read_tlv(der, &mut r) {
                    facts.not_before = parse_time(tt, &der[ts..te]);
                }
                if let Some((tt, ts, te, _)) = read_tlv(der, &mut r) {
                    facts.not_after = parse_time(tt, &der[ts..te]);
                }
                let _ = e;
            }
        }
        // subject Name
        if let Some((t, s, e, _n)) = read_tlv(der, &mut q) {
            if t == 0x30 {
                facts.subject = parse_name(der, s, e);
            }
        }
        // subjectPublicKeyInfo
        let _ = read_tlv(der, &mut q);
        // Optional [1] issuerUniqueID, [2] subjectUniqueID, [3] extensions
        while q < tbs_e {
            let save = q;
            let Some((t, s, e, _n)) = read_tlv(der, &mut q) else {
                break;
            };
            if t == 0xa3 {
                // extensions: SEQUENCE OF SEQUENCE { OID, critical?, OCTET STRING }
                facts.sans = parse_extensions(der, s, e);
                break;
            }
            let _ = save;
        }
        let _ = ce;
        Some(facts)
    }

    fn peek_tlv(data: &[u8], pos: &mut usize) -> Option<(u8, usize, usize, usize)> {
        let saved = *pos;
        let r = read_tlv(data, pos);
        *pos = saved;
        r
    }

    fn parse_extensions(der: &[u8], start: usize, _end: usize) -> Vec<String> {
        let mut sans = Vec::new();
        let mut p = start;
        // [3] content is a SEQUENCE (explicit tagging).
        let Some((t, s, e, _n)) = read_tlv(der, &mut p) else {
            return sans;
        };
        if t != 0x30 {
            return sans;
        }
        let mut q = s;
        while q < e {
            let Some((et, es, ee, _en)) = read_tlv(der, &mut q) else {
                break;
            };
            if et != 0x30 {
                continue;
            }
            let mut r = es;
            let Some((ot, os, oe, _on)) = read_tlv(der, &mut r) else {
                continue;
            };
            if ot != 0x06 {
                continue;
            }
            let oid = oid_string(&der[os..oe]);
            // skip optional critical BOOLEAN
            let mut value_pos = r;
            if let Some((vt, vs, ve, _vn)) = peek_tlv(der, &mut value_pos.clone()) {
                if vt == 0x01 {
                    let _ = read_tlv(der, &mut value_pos);
                    let _ = (vs, ve);
                }
            }
            let Some((vt, vs, ve, _vn)) = read_tlv(der, &mut value_pos) else {
                continue;
            };
            if vt != 0x04 {
                continue;
            }
            if oid == "2.5.29.17" {
                // SubjectAltName ::= SEQUENCE OF GeneralName
                sans = parse_general_names(&der[vs..ve]);
            }
            let _ = ee;
        }
        sans
    }

    fn parse_general_names(content: &[u8]) -> Vec<String> {
        let mut names = Vec::new();
        let mut p = 0usize;
        let Some((t, s, e, _n)) = read_tlv(content, &mut p) else {
            return names;
        };
        if t != 0x30 {
            return names;
        }
        let mut q = s;
        while q < e {
            let Some((tag, ts, te, _n)) = read_tlv(content, &mut q) else {
                break;
            };
            match tag {
                0x82 => names.push(String::from_utf8_lossy(&content[ts..te]).to_string()), // dNSName IA5
                0x87 => {
                    // iPAddress OCTET STRING bytes
                    let bytes = &content[ts..te];
                    if bytes.len() == 4 {
                        names.push(format!(
                            "{}.{}.{}.{}",
                            bytes[0], bytes[1], bytes[2], bytes[3]
                        ));
                    } else if bytes.len() == 16 {
                        let mut parts = Vec::new();
                        for i in (0..16).step_by(2) {
                            parts.push(format!(
                                "{:x}",
                                ((bytes[i] as u16) << 8) | bytes[i + 1] as u16
                            ));
                        }
                        names.push(parts.join(":"));
                    }
                }
                _ => {}
            }
        }
        names
    }

    fn sigalg_name(oid: &str) -> String {
        match oid {
            "1.2.840.113549.1.1.11" => "sha256WithRSAEncryption".into(),
            "1.2.840.113549.1.1.12" => "sha384WithRSAEncryption".into(),
            "1.2.840.113549.1.1.13" => "sha512WithRSAEncryption".into(),
            "1.2.840.113549.1.1.5" => "sha1WithRSAEncryption".into(),
            "1.2.840.10045.4.3.2" => "ecdsa-with-SHA256".into(),
            "1.2.840.10045.4.3.3" => "ecdsa-with-SHA384".into(),
            "1.2.840.10045.4.3.4" => "ecdsa-with-SHA512".into(),
            "1.3.101.112" => "Ed25519".into(),
            "1.2.840.113549.1.1.4" => "md5WithRSAEncryption".into(),
            other => other.to_string(),
        }
    }
}

/// Raw certificate bytes for `host:port` using a permissive verifier
/// (observation only). Returns the end-entity DER when the handshake
/// completes. This is the reliable path for fact extraction across
/// rustls versions; `inspect_tls` uses it when available.
pub struct PeerDer {
    pub der: Vec<u8>,
    pub protocol: Option<String>,
    pub cipher_suite: Option<String>,
}

pub async fn fetch_peer_der_full(
    host: &str,
    port: u16,
    timeout: Duration,
) -> Result<PeerDer, String> {
    ensure_crypto_provider();
    let server_name =
        ServerName::try_from(host.to_string()).map_err(|e| format!("invalid server name: {e}"))?;
    let provider = std::sync::Arc::new(tokio_rustls::rustls::crypto::aws_lc_rs::default_provider());
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("tls config: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(std::sync::Arc::new(AcceptAllVerifier))
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(config));
    let addr = format!("{host}:{port}");
    let stream = tokio::time::timeout(timeout, tokio::net::TcpStream::connect(&addr))
        .await
        .map_err(|_| "tcp connect timed out".to_string())?
        .map_err(|e| format!("tcp connect failed: {e}"))?;
    // Handshake MUST be timeout-bounded (was unbounded: hung handshakes
    // leaked semaphore slots forever).
    let tls_stream = tokio::time::timeout(timeout, connector.connect(server_name, stream))
        .await
        .map_err(|_| "TLS handshake timed out".to_string())?
        .map_err(|e| format!("TLS handshake failed: {e}"))?;
    let (_io, conn) = tls_stream.get_ref();
    let der = conn
        .peer_certificates()
        .and_then(|certs| certs.first())
        .map(|c| c.as_ref().to_vec())
        .ok_or_else(|| "no peer certificate presented".to_string())?;
    let protocol = conn
        .protocol_version()
        .map(|v| format!("{v:?}"))
        .or_else(|| Some("TLS".into()));
    let cipher_suite = conn
        .negotiated_cipher_suite()
        .map(|cs| format!("{:?}", cs.suite()));
    Ok(PeerDer {
        der,
        protocol,
        cipher_suite,
    })
}

pub async fn fetch_peer_der(host: &str, port: u16, timeout: Duration) -> Option<Vec<u8>> {
    fetch_peer_der_full(host, port, timeout)
        .await
        .ok()
        .map(|p| p.der)
}

/// Convenience: full TLS inspection = handshake facts + parsed certificate.
pub async fn inspect_tls_full(host: &str, port: u16, timeout: Duration) -> TlsInfo {
    let mut info = TlsInfo {
        host: host.to_string(),
        port,
        present: false,
        negotiated_protocol: None,
        cipher_suite: None,
        subject_alt_names: Vec::new(),
        issuer: None,
        subject: None,
        not_before: None,
        not_after: None,
        serial_number: None,
        signature_algorithm: None,
        error: None,
    };
    match fetch_peer_der_full(host, port, timeout).await {
        Ok(peer) => {
            info.present = true;
            fill_cert_facts(&mut info, &peer.der);
            info.negotiated_protocol = peer.protocol;
            info.cipher_suite = peer.cipher_suite;
            info
        }
        Err(e) => {
            // Classify from the first attempt's error — no second connect.
            info.error = Some(e);
            info
        }
    }
}

pub fn dns_to_json(d: &DnsResult) -> Value {
    json!({
        "hostname": d.hostname,
        "a": d.a,
        "aaaa": d.aaaa,
        "cname": d.cname,
        "mx": d.mx,
        "txt": d.txt,
        "ns": d.ns,
        "soa": d.soa,
    })
}

pub fn tls_to_json(t: &TlsInfo) -> Value {
    json!({
        "host": t.host,
        "port": t.port,
        "present": t.present,
        "protocol": t.negotiated_protocol,
        "cipherSuite": t.cipher_suite,
        "subjectAltNames": t.subject_alt_names,
        "issuer": t.issuer,
        "subject": t.subject,
        "notBefore": t.not_before,
        "notAfter": t.not_after,
        "serialNumber": t.serial_number,
        "signatureAlgorithm": t.signature_algorithm,
        "error": t.error,
    })
}

/// De-duplicated IP set from a DNS result + its hostnames.
pub fn dns_ips(d: &DnsResult) -> HashSet<String> {
    let mut set = HashSet::new();
    for ip in d.a.iter().chain(d.aaaa.iter()) {
        set.insert(ip.clone());
    }
    set
}

pub fn headers_to_json(headers: &[(String, String)]) -> Value {
    let mut obj = serde_json::Map::new();
    for (k, v) in headers {
        obj.insert(k.to_ascii_lowercase(), Value::String(v.clone()));
    }
    Value::Object(obj)
}

pub fn redact_body_sample(body: &str, extra: &[String]) -> String {
    let (redacted, _) = redact::summarize(body, 2000, extra);
    redacted
}

/// Most common TCP ports (nmap top-100/1000 style ordering, trimmed).
/// Used by the built-in port prober when nmap is unavailable.
pub fn top_ports(n: usize) -> Vec<u16> {
    const ALL: &[u16] = &[
        80, 443, 22, 21, 25, 3389, 3306, 8080, 8443, 53, 110, 143, 993, 995, 587, 465, 1723, 111,
        135, 139, 445, 993, 995, 5060, 5061, 6000, 6379, 27017, 5432, 9200, 11211, 389, 636, 88,
        464, 593, 873, 990, 1433, 1521, 3306, 3389, 5900, 7070, 8000, 8008, 8009, 8081, 8088, 8181,
        8888, 9090, 10000, 1080, 1194, 54328, 49152, 49153, 49154, 49155, 49156, 49157,
    ];
    // Dedupe preserving order.
    let mut seen = std::collections::HashSet::new();
    let mut out: Vec<u16> = ALL.iter().copied().filter(|p| seen.insert(*p)).collect();
    out.truncate(n.clamp(1, ALL.len()));
    out
}
