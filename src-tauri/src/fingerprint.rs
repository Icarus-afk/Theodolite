//! Technology fingerprinting (built-in, Wappalyzer-style).
//!
//! Analyzes an HTTP exchange (headers + bounded body excerpt) for:
//! * Server / X-Powered-By banners (name + version extraction),
//! * `<meta name="generator">`, framework script/style paths, known
//!   CMS/framework markers in HTML, cookie names, common header fingerprints.
//!
//! Output is normalized `Technology` records stored on the asset's metadata
//! and fed directly into CVE correlation. Every detection carries evidence
//! strings so users can audit *why* it matched. No third-party database is
//! required; signatures live in this focused rule set (extend deliberately).

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

/// One detected technology.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Technology {
    /// Canonical lower-case key, e.g. "nginx", "wordpress", "jquery".
    pub slug: String,
    /// Display name.
    pub name: String,
    /// Detected version, when the evidence carries one.
    pub version: Option<String>,
    /// Category: web-server | cms | framework | javascript-library |
    /// programming-language | analytics | ...
    pub category: String,
    /// CPE 2.3 base for NVD correlation when a version is known, e.g.
    /// cpe:2.3:a:nginx:nginx:1.24.0:*:*:*:*:*:*:*
    pub cpe: Option<String>,
    /// Package ecosystem hint for OSV: npm/pypi/maven/golang/cargo/nuget/packagist.
    pub ecosystem: Option<String>,
    /// Package name within the ecosystem, when known.
    pub package: Option<String>,
    /// 0-100 confidence.
    pub confidence: u8,
    /// Human-readable evidence strings.
    pub evidence: Vec<String>,
    /// Assets carrying this technology (enriched by collect_technologies).
    #[serde(default)]
    pub asset_count: usize,
    /// CVE findings linked to assets carrying this technology.
    #[serde(default)]
    pub finding_count: usize,
}

#[allow(clippy::too_many_arguments)]
fn tech(
    slug: &str,
    name: &str,
    version: Option<String>,
    category: &str,
    cpe_vendor: Option<&str>,
    cpe_product: Option<&str>,
    ecosystem: Option<&str>,
    package: Option<&str>,
    confidence: u8,
    evidence: Vec<String>,
) -> Technology {
    let cpe = match (cpe_vendor, cpe_product, &version) {
        (Some(v), Some(p), Some(ver)) if !ver.is_empty() && ver != "*" => {
            Some(format!("cpe:2.3:a:{v}:{p}:{ver}:*:*:*:*:*:*:*"))
        }
        _ => None,
    };
    Technology {
        slug: slug.to_string(),
        name: name.to_string(),
        version,
        category: category.to_string(),
        cpe,
        ecosystem: ecosystem.map(|s| s.to_string()),
        package: package.map(|s| s.to_string()),
        confidence,
        evidence,
        asset_count: 0,
        finding_count: 0,
    }
}

/// Extract a dotted version (e.g. 2.4.41, 8.2.1, 1.24.0) following `anchor`.
fn version_after(text: &str, anchor: &str) -> Option<String> {
    let idx = text
        .to_ascii_lowercase()
        .find(&anchor.to_ascii_lowercase())?;
    let rest = &text[idx + anchor.len()..];
    let rest = rest.trim_start_matches([' ', '/', ':', '=', 'v', 'V']);
    let mut version = String::new();
    for ch in rest.chars() {
        if ch.is_ascii_digit() || ch == '.' {
            version.push(ch);
        } else if version.is_empty() {
            continue;
        } else {
            break;
        }
    }
    let trimmed = version.trim_matches('.');
    if trimmed.is_empty() || !trimmed.chars().any(|c| c.is_ascii_digit()) {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn contains_ci(haystack: &str, needle: &str) -> bool {
    haystack
        .to_ascii_lowercase()
        .contains(&needle.to_ascii_lowercase())
}

/// Fingerprint an HTTP exchange. `headers` keys must be lower-cased.
pub fn fingerprint(headers: &HashMap<String, String>, body: &str) -> Vec<Technology> {
    let mut out: Vec<Technology> = Vec::new();
    fn push_tech(out: &mut Vec<Technology>, t: Technology) {
        if let Some(existing) = out.iter_mut().find(|e| e.slug == t.slug) {
            if existing.version.is_none() && t.version.is_some() {
                existing.version = t.version.clone();
                existing.cpe = t.cpe.clone();
                existing.confidence = existing.confidence.max(t.confidence);
            }
            for ev in t.evidence {
                if !existing.evidence.contains(&ev) {
                    existing.evidence.push(ev);
                }
            }
        } else {
            out.push(t);
        }
    }

    let server = headers.get("server").cloned().unwrap_or_default();
    let powered = headers.get("x-powered-by").cloned().unwrap_or_default();
    let set_cookie = headers.get("set-cookie").cloned().unwrap_or_default();
    let cookie = headers.get("cookie").cloned().unwrap_or_default();
    let all_cookies = format!("{set_cookie} {cookie}");
    let body_lower = body.to_ascii_lowercase();

    // --- Web servers (Server header) ---
    let server_rules: &[(&str, &str, &str, &str, &str, &str)] = &[
        // anchor, slug, name, vendor, product, category
        ("nginx", "nginx", "Nginx", "nginx", "nginx", "web-server"),
        (
            "apache",
            "apache-http-server",
            "Apache HTTP Server",
            "apache",
            "http_server",
            "web-server",
        ),
        (
            "microsoft-iis",
            "microsoft-iis",
            "Microsoft IIS",
            "microsoft",
            "internet_information_services",
            "web-server",
        ),
        (
            "iis/",
            "microsoft-iis",
            "Microsoft IIS",
            "microsoft",
            "internet_information_services",
            "web-server",
        ),
        (
            "caddy",
            "caddy",
            "Caddy",
            "caddyserver",
            "caddy",
            "web-server",
        ),
        (
            "cloudflare",
            "cloudflare",
            "Cloudflare",
            "cloudflare",
            "cloudflare",
            "cdn-proxy",
        ),
        (
            "openresty",
            "openresty",
            "OpenResty",
            "openresty",
            "openresty",
            "web-server",
        ),
        (
            "lighttpd",
            "lighttpd",
            "lighttpd",
            "lighttpd",
            "lighttpd",
            "web-server",
        ),
        (
            "gunicorn",
            "gunicorn",
            "Gunicorn",
            "gunicorn",
            "gunicorn",
            "web-server",
        ),
        (
            "uvicorn",
            "uvicorn",
            "Uvicorn",
            "encode",
            "uvicorn",
            "web-server",
        ),
        (
            "tomcat",
            "apache-tomcat",
            "Apache Tomcat",
            "apache",
            "tomcat",
            "web-server",
        ),
        ("jetty", "jetty", "Jetty", "eclipse", "jetty", "web-server"),
        (
            "kestrel",
            "kestrel",
            "Kestrel (ASP.NET Core)",
            "microsoft",
            "asp.net_core",
            "web-server",
        ),
    ];
    for (anchor, slug, name, vendor, product, category) in server_rules {
        if contains_ci(&server, anchor) {
            let version = version_after(&server, anchor);
            push_tech(
                &mut out,
                tech(
                    slug,
                    name,
                    version,
                    category,
                    Some(vendor),
                    Some(product),
                    None,
                    if *slug == "gunicorn" {
                        Some("gunicorn")
                    } else {
                        None
                    },
                    90,
                    vec![format!("Server: {server}")],
                ),
            );
            if *slug == "gunicorn" {
                // ecosystem filled below via fixup
            }
        }
    }
    // Gunicorn ecosystem fixup (pypi).
    for t in out.iter_mut() {
        if t.slug == "gunicorn" && t.ecosystem.is_none() {
            t.ecosystem = Some("PyPI".into());
        }
    }

    // --- X-Powered-By / framework banners ---
    if contains_ci(&powered, "php") {
        push_tech(
            &mut out,
            tech(
                "php",
                "PHP",
                version_after(&powered, "PHP"),
                "programming-language",
                Some("php"),
                Some("php"),
                Some("Packagist"),
                Some("php/php"),
                90,
                vec![format!("X-Powered-By: {powered}")],
            ),
        );
    }
    if contains_ci(&powered, "asp.net") {
        push_tech(
            &mut out,
            tech(
                "aspnet",
                "ASP.NET",
                version_after(&powered, "ASP.NET"),
                "web-framework",
                Some("microsoft"),
                Some("asp.net"),
                None,
                None,
                90,
                vec![format!("X-Powered-By: {powered}")],
            ),
        );
    }
    if contains_ci(&powered, "express") {
        push_tech(
            &mut out,
            tech(
                "express",
                "Express",
                version_after(&powered, "Express"),
                "web-framework",
                Some("expressjs"),
                Some("express"),
                Some("npm"),
                Some("express"),
                90,
                vec![format!("X-Powered-By: {powered}")],
            ),
        );
    }
    if contains_ci(&powered, "next.js") {
        push_tech(
            &mut out,
            tech(
                "nextjs",
                "Next.js",
                None,
                "web-framework",
                Some("vercel"),
                Some("next.js"),
                Some("npm"),
                Some("next"),
                90,
                vec![format!("X-Powered-By: {powered}")],
            ),
        );
    }
    if contains_ci(&powered, "nuxt") {
        push_tech(
            &mut out,
            tech(
                "nuxt",
                "Nuxt",
                None,
                "web-framework",
                Some("nuxt"),
                Some("nuxt"),
                Some("npm"),
                Some("nuxt"),
                85,
                vec![format!("X-Powered-By: {powered}")],
            ),
        );
    }
    if contains_ci(&powered, "sveltekit") {
        push_tech(
            &mut out,
            tech(
                "sveltekit",
                "SvelteKit",
                None,
                "web-framework",
                Some("svelte"),
                Some("sveltekit"),
                Some("npm"),
                Some("@sveltejs/kit"),
                85,
                vec![format!("X-Powered-By: {powered}")],
            ),
        );
    }

    // --- Generator meta + HTML signatures ---
    if let Some(gen) = meta_generator(body) {
        let gl = gen.to_ascii_lowercase();
        let version = extract_version_from_text(&gen);
        if gl.contains("wordpress") {
            push_tech(
                &mut out,
                tech(
                    "wordpress",
                    "WordPress",
                    version,
                    "cms",
                    Some("wordpress"),
                    Some("wordpress"),
                    None,
                    None,
                    95,
                    vec![format!("generator meta: {gen}")],
                ),
            );
        } else if gl.contains("drupal") {
            push_tech(
                &mut out,
                tech(
                    "drupal",
                    "Drupal",
                    version,
                    "cms",
                    Some("drupal"),
                    Some("drupal"),
                    None,
                    None,
                    95,
                    vec![format!("generator meta: {gen}")],
                ),
            );
        } else if gl.contains("joomla") {
            push_tech(
                &mut out,
                tech(
                    "joomla",
                    "Joomla!",
                    version,
                    "cms",
                    Some("joomla"),
                    Some("joomla\\!"),
                    None,
                    None,
                    90,
                    vec![format!("generator meta: {gen}")],
                ),
            );
        } else if gl.contains("ghost") {
            push_tech(
                &mut out,
                tech(
                    "ghost",
                    "Ghost",
                    version,
                    "cms",
                    Some("ghost"),
                    Some("ghost"),
                    Some("npm"),
                    Some("ghost"),
                    90,
                    vec![format!("generator meta: {gen}")],
                ),
            );
        } else if gl.contains("hugo") {
            push_tech(
                &mut out,
                tech(
                    "hugo",
                    "Hugo",
                    version,
                    "static-site-generator",
                    Some("gohugo"),
                    Some("hugo"),
                    Some("Go"),
                    Some("github.com/gohugoio/hugo"),
                    90,
                    vec![format!("generator meta: {gen}")],
                ),
            );
        } else if gl.contains("jekyll") {
            push_tech(
                &mut out,
                tech(
                    "jekyll",
                    "Jekyll",
                    None,
                    "static-site-generator",
                    None,
                    None,
                    Some("RubyGems"),
                    Some("jekyll"),
                    85,
                    vec![format!("generator meta: {gen}")],
                ),
            );
        } else {
            push_tech(
                &mut out,
                tech(
                    "generator-meta",
                    &format!("Generator: {gen}"),
                    None,
                    "meta",
                    None,
                    None,
                    None,
                    None,
                    60,
                    vec![format!("generator meta: {gen}")],
                ),
            );
        }
    }

    // WordPress / Drupal / Joomla body markers.
    if body_lower.contains("wp-content") || body_lower.contains("wp-includes") {
        push_tech(
            &mut out,
            tech(
                "wordpress",
                "WordPress",
                wp_version(body),
                "cms",
                Some("wordpress"),
                Some("wordpress"),
                None,
                None,
                85,
                vec!["wp-content/wp-includes paths in HTML".into()],
            ),
        );
    }
    if body_lower.contains("drupal")
        && (body_lower.contains("sites/default") || body_lower.contains("drupal.js"))
    {
        push_tech(
            &mut out,
            tech(
                "drupal",
                "Drupal",
                None,
                "cms",
                Some("drupal"),
                Some("drupal"),
                None,
                None,
                80,
                vec!["Drupal paths in HTML".into()],
            ),
        );
    }

    // JS libraries by script path / globals.
    #[allow(clippy::type_complexity)]
    let js_rules: &[(&str, &str, &str, &str, &str, &str, Option<&str>)] = &[
        // needle, slug, name, vendor, product, category, npm package
        (
            "jquery",
            "jquery",
            "jQuery",
            "jquery",
            "jquery",
            "javascript-library",
            Some("jquery"),
        ),
        (
            "react",
            "react",
            "React",
            "facebook",
            "react",
            "javascript-library",
            Some("react"),
        ),
        (
            "vue",
            "vuejs",
            "Vue.js",
            "vuejs",
            "vue.js",
            "javascript-library",
            Some("vue"),
        ),
        (
            "angular",
            "angular",
            "Angular",
            "google",
            "angular",
            "javascript-library",
            Some("@angular/core"),
        ),
        (
            "bootstrap",
            "bootstrap",
            "Bootstrap",
            "getbootstrap",
            "bootstrap",
            "css-framework",
            Some("bootstrap"),
        ),
        (
            "tailwind",
            "tailwind-css",
            "Tailwind CSS",
            "tailwindcss",
            "tailwind_css",
            "css-framework",
            Some("tailwindcss"),
        ),
        (
            "lodash",
            "lodash",
            "Lodash",
            "lodash",
            "lodash",
            "javascript-library",
            Some("lodash"),
        ),
        (
            "moment",
            "moment",
            "Moment.js",
            "moment",
            "moment",
            "javascript-library",
            Some("moment"),
        ),
        (
            "three.js",
            "threejs",
            "Three.js",
            "three.js",
            "three.js",
            "javascript-library",
            Some("three"),
        ),
        (
            "d3.js",
            "d3js",
            "D3.js",
            "d3",
            "d3",
            "javascript-library",
            Some("d3"),
        ),
        (
            "chart.js",
            "chartjs",
            "Chart.js",
            "chartjs",
            "chart.js",
            "javascript-library",
            Some("chart.js"),
        ),
    ];
    for (needle, slug, name, vendor, product, category, pkg) in js_rules {
        if body_lower.contains(needle) {
            // Version often appears as needle-x.y.z or needle/x.y.z in paths.
            let version = script_version(body, needle);
            push_tech(
                &mut out,
                tech(
                    slug,
                    name,
                    version,
                    category,
                    Some(vendor),
                    Some(product),
                    Some("npm"),
                    *pkg,
                    70,
                    vec![format!("script/asset path contains '{needle}'")],
                ),
            );
        }
    }
    // React/Next build artifacts.
    if body_lower.contains("__next_data__") || body_lower.contains("/_next/static/") {
        push_tech(
            &mut out,
            tech(
                "nextjs",
                "Next.js",
                None,
                "web-framework",
                Some("vercel"),
                Some("next.js"),
                Some("npm"),
                Some("next"),
                92,
                vec!["/_next/static/ assets or __NEXT_DATA__".into()],
            ),
        );
    }
    if body_lower.contains("react")
        && (body_lower.contains("data-reactroot") || body_lower.contains("react-dom"))
    {
        push_tech(
            &mut out,
            tech(
                "react",
                "React",
                None,
                "javascript-library",
                Some("facebook"),
                Some("react"),
                Some("npm"),
                Some("react"),
                80,
                vec!["React DOM markers".into()],
            ),
        );
    }
    if body_lower.contains("__nuxt") || body_lower.contains("/_nuxt/") {
        push_tech(
            &mut out,
            tech(
                "nuxt",
                "Nuxt",
                None,
                "web-framework",
                Some("nuxt"),
                Some("nuxt"),
                Some("npm"),
                Some("nuxt"),
                88,
                vec!["Nuxt build markers".into()],
            ),
        );
    }
    if body_lower.contains("ng-version")
        || body_lower.contains("angular") && body_lower.contains("ng-")
    {
        push_tech(
            &mut out,
            tech(
                "angular",
                "Angular",
                None,
                "javascript-library",
                Some("google"),
                Some("angular"),
                Some("npm"),
                Some("@angular/core"),
                75,
                vec!["Angular markers (ng-*)".into()],
            ),
        );
    }

    // --- Cookies ---
    let cookie_rules: &[(&str, &str, &str, &str)] = &[
        // name substring, slug, name, category
        ("phpsessid", "php", "PHP", "programming-language"),
        ("asp.net_sessionid", "aspnet", "ASP.NET", "web-framework"),
        (
            "jsessionid",
            "java-servlet",
            "Java Servlet (Tomcat/Jetty)",
            "web-framework",
        ),
        ("laravel_session", "laravel", "Laravel", "web-framework"),
        ("django", "django", "Django", "web-framework"),
        ("connect.sid", "express", "Express", "web-framework"),
        ("wp_", "wordpress", "WordPress", "cms"),
        ("_ga=", "google-analytics", "Google Analytics", "analytics"),
    ];
    for (needle, slug, name, category) in cookie_rules {
        if contains_ci(&all_cookies, needle) {
            push_tech(
                &mut out,
                tech(
                    slug,
                    name,
                    None,
                    category,
                    None,
                    None,
                    None,
                    None,
                    70,
                    vec![format!("cookie name contains '{needle}'")],
                ),
            );
        }
    }
    if contains_ci(&all_cookies, "laravel_session") {
        // Fill ecosystem for Laravel via fixup below.
    }
    for t in out.iter_mut() {
        if t.slug == "laravel" {
            t.ecosystem = Some("Packagist".into());
            t.package = Some("laravel/framework".into());
            t.cpe = Some("cpe:2.3:a:laravel:laravel:*:*:*:*:*:*:*:*".into());
            t.name = "Laravel".into();
        }
        if t.slug == "django" {
            t.ecosystem = Some("PyPI".into());
            t.package = Some("Django".into());
        }
        if t.slug == "java-servlet" {
            t.ecosystem = Some("Maven".into());
        }
    }

    // --- Header fingerprints ---
    let etag = headers.get("etag").cloned().unwrap_or_default();
    if contains_ci(&etag, "wordpress") {
        push_tech(
            &mut out,
            tech(
                "wordpress",
                "WordPress",
                None,
                "cms",
                Some("wordpress"),
                Some("wordpress"),
                None,
                None,
                75,
                vec![format!("ETag: {etag}")],
            ),
        );
    }
    if headers.contains_key("x-drupal-cache") || headers.contains_key("x-drupal-dynamic-cache") {
        push_tech(
            &mut out,
            tech(
                "drupal",
                "Drupal",
                None,
                "cms",
                Some("drupal"),
                Some("drupal"),
                None,
                None,
                90,
                vec!["X-Drupal-* headers".into()],
            ),
        );
    }
    if headers.contains_key("cf-ray") {
        push_tech(
            &mut out,
            tech(
                "cloudflare",
                "Cloudflare",
                None,
                "cdn-proxy",
                Some("cloudflare"),
                Some("cloudflare"),
                None,
                None,
                85,
                vec!["CF-Ray header".into()],
            ),
        );
    }
    if headers.contains_key("x-vercel-id") {
        push_tech(
            &mut out,
            tech(
                "vercel",
                "Vercel",
                None,
                "hosting",
                Some("vercel"),
                Some("vercel"),
                None,
                None,
                85,
                vec!["X-Vercel-Id header".into()],
            ),
        );
    }
    if headers.contains_key("x-nf-request-id") {
        push_tech(
            &mut out,
            tech(
                "netlify",
                "Netlify",
                None,
                "hosting",
                Some("netlify"),
                Some("netlify"),
                None,
                None,
                85,
                vec!["X-Nf-Request-Id header".into()],
            ),
        );
    }
    let via = headers.get("via").cloned().unwrap_or_default();
    if contains_ci(&via, "varnish") {
        push_tech(
            &mut out,
            tech(
                "varnish",
                "Varnish Cache",
                version_after(&via, "varnish"),
                "cdn-proxy",
                Some("varnish-cache"),
                Some("varnish"),
                None,
                None,
                85,
                vec![format!("Via: {via}")],
            ),
        );
    }
    // Fix varnish product typo guard: ensure cpe product sane.
    for t in out.iter_mut() {
        if t.slug == "varnish" {
            t.cpe = t
                .version
                .as_ref()
                .map(|v| format!("cpe:2.3:a:varnish-cache:varnish:{v}:*:*:*:*:*:*:*"));
        }
    }

    out.sort_by(|a, b| {
        b.confidence
            .cmp(&a.confidence)
            .then_with(|| a.name.cmp(&b.name))
    });
    out
}

fn meta_generator(body: &str) -> Option<String> {
    let lower = body.to_ascii_lowercase();
    let idx = lower.find("name=\"generator\"")?;
    let rest = &body[idx..];
    let content_idx = rest.to_ascii_lowercase().find("content=")?;
    let after = rest[content_idx + "content=".len()..].trim_start();
    let quote = after.chars().next()?;
    if quote != '"' && quote != '\'' {
        return None;
    }
    let inner = &after[1..];
    let end = inner.find(quote)?;
    Some(inner[..end].trim().to_string())
}

fn extract_version_from_text(text: &str) -> Option<String> {
    // First dotted numeric run.
    let mut cur = String::new();
    let mut best: Option<String> = None;
    for ch in text.chars() {
        if ch.is_ascii_digit() || ch == '.' {
            cur.push(ch);
        } else {
            if cur.contains('.') && cur.chars().filter(|c| *c == '.').count() >= 1 {
                let t = cur.trim_matches('.');
                if !t.is_empty() {
                    best = Some(t.to_string());
                    break;
                }
            }
            cur.clear();
        }
    }
    best.or_else(|| {
        let t = cur.trim_matches('.');
        if t.is_empty() {
            None
        } else {
            Some(t.to_string())
        }
    })
}

fn wp_version(body: &str) -> Option<String> {
    // ?ver=6.4.2 near wp-includes, or meta generator handled earlier.
    let lower = body.to_ascii_lowercase();
    if let Some(idx) = lower.find("wp-includes") {
        let slice = &body[idx..(idx + 200).min(body.len())];
        return version_after(slice, "ver=");
    }
    None
}

fn script_version(body: &str, needle: &str) -> Option<String> {
    let lower = body.to_ascii_lowercase();
    let idx = lower.find(needle)?;
    let start = idx.saturating_sub(40);
    let end = (idx + needle.len() + 40).min(body.len());
    let window_text = &body[start..end];
    // Look for x.y.z patterns adjacent to the needle.
    extract_version_from_text(window_text)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn detects_nginx_php_wordpress() {
        let h = headers(&[
            ("server", "nginx/1.24.0"),
            ("x-powered-by", "PHP/8.2.12"),
            ("set-cookie", "wp_settings-1=abc; Path=/"),
        ]);
        let body = r#"<html><head><meta name="generator" content="WordPress 6.4.2" /></head>
        <body><script src="/wp-includes/js/jquery/jquery.min.js?ver=3.7.1"></script></body></html>"#;
        let techs = fingerprint(&h, body);
        let slugs: Vec<&str> = techs.iter().map(|t| t.slug.as_str()).collect();
        assert!(slugs.contains(&"nginx"), "{slugs:?}");
        assert!(slugs.contains(&"php"));
        assert!(slugs.contains(&"wordpress"));
        assert!(slugs.contains(&"jquery"));
        let wp = techs.iter().find(|t| t.slug == "wordpress").unwrap();
        assert_eq!(wp.version.as_deref(), Some("6.4.2"));
        assert!(wp.cpe.as_deref().unwrap().contains("6.4.2"));
        let nginx = techs.iter().find(|t| t.slug == "nginx").unwrap();
        assert_eq!(nginx.version.as_deref(), Some("1.24.0"));
    }

    #[test]
    fn detects_nextjs_and_cloudflare() {
        let h = headers(&[("cf-ray", "abc123"), ("server", "cloudflare")]);
        let body =
            r#"<html><body><script src="/_next/static/chunks/main.js"></script></body></html>"#;
        let techs = fingerprint(&h, body);
        let slugs: Vec<&str> = techs.iter().map(|t| t.slug.as_str()).collect();
        assert!(slugs.contains(&"nextjs"));
        assert!(slugs.contains(&"cloudflare"));
    }

    #[test]
    fn empty_exchange_yields_nothing() {
        assert!(fingerprint(&HashMap::new(), "").is_empty());
    }
}
