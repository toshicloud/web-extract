//! Pure-Rust HTML-to-safe-Markdown extraction, JSON pretty-printing, and invisible-Unicode sanitization.
//!
//! # Example
//!
//! ```rust
//! use toshi_web_extract::{ExtractMode, ExtractOptions, extract_html};
//!
//! let html = r#"<html><head><title>Guide</title></head><body><main><h1>Hello</h1><p>Read the <a href="/docs">docs</a>.</p></main></body></html>"#;
//! let page = extract_html(
//!     html,
//!     Some("https://example.com/"),
//!     ExtractOptions {
//!         mode: ExtractMode::Markdown,
//!         ..ExtractOptions::default()
//!     },
//! );
//! assert_eq!(page.title.as_deref(), Some("Guide"));
//! assert!(page.text.contains("# Hello"));
//! assert!(page.text.contains("[docs](https://example.com/docs)"));
//! ```

#![forbid(unsafe_code)]

#[cfg(feature = "decode")]
pub mod decode;
mod dom;
mod markdown;
mod readability;
mod sanitize;

use url::Url;

pub use sanitize::{Sanitized, is_invisible_format_char, sanitize_header_value, sanitize_untrusted_text};

/// Default HTML input cap before tokenization (2 MiB) to defend against parser DoS.
pub const MAX_HTML_INPUT_BYTES: usize = 2 * 1024 * 1024;

/// Maximum JSON payload size pretty-printed for model readability (512 KiB).
pub const MAX_JSON_PRETTY_BYTES: usize = 512 * 1024;

/// Output extraction format.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ExtractMode {
    /// Convert HTML to clean GFM Markdown, pretty-print compact JSON, and pass Markdown/plain text through.
    #[default]
    Markdown,
    /// Convert HTML to plain text without Markdown formatting syntax.
    Text,
    /// Pass content through without HTML conversion or JSON reformatting (still sanitized).
    Raw,
}

/// Options controlling HTML extraction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtractOptions {
    /// Target output mode.
    pub mode: ExtractMode,
    /// Maximum input bytes parsed from HTML before taking a clean UTF-8 prefix.
    pub max_input_bytes: usize,
}

impl Default for ExtractOptions {
    fn default() -> Self {
        Self {
            mode: ExtractMode::Markdown,
            max_input_bytes: MAX_HTML_INPUT_BYTES,
        }
    }
}

/// A discovered `<link>` alternate URL extracted from `<head>` (never auto-fetched).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoveredLink {
    /// Relation token (`llms-txt` or `alternate`).
    pub rel: String,
    /// Resolved target URL.
    pub url: String,
    /// Optional normalized media type (e.g. `text/markdown`).
    pub media_type: Option<String>,
}

/// Extracted and sanitized page representation.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExtractedPage {
    /// Final extracted and sanitized text ready for model consumption.
    pub text: String,
    /// Page `<title>` if present in `<head>`.
    pub title: Option<String>,
    /// Discovered `<link rel="llms-txt">` or `<link rel="alternate" type="text/markdown">` URLs.
    pub alternates: Vec<DiscoveredLink>,
    /// Whether the input HTML exceeded `max_input_bytes` or `MAX_NODES` and was bounded before completion.
    pub truncated: bool,
    /// Whether HTML -> Markdown/Text conversion ran on the input.
    pub converted_from_html: bool,
    /// Original byte length of the decoded input text.
    pub original_bytes: usize,
    /// Count of invisible-Unicode / disallowed control characters stripped by sanitization.
    pub stripped_chars: usize,
}

/// Extract clean Markdown or plain text from untrusted `html`, stripping scripts, styles, comments,
/// hidden DOM elements, and invisible Unicode characters.
pub fn extract_html(html: &str, url: Option<&str>, opts: ExtractOptions) -> ExtractedPage {
    let original_bytes = html.len();
    let base_url = url.and_then(|u| Url::parse(u).ok());

    if opts.mode == ExtractMode::Raw {
        let bounded = dom::utf8_prefix(html, opts.max_input_bytes);
        let sanitized = sanitize_untrusted_text(bounded);
        return ExtractedPage {
            text: sanitized.text,
            truncated: bounded.len() < html.len(),
            converted_from_html: false,
            original_bytes,
            stripped_chars: sanitized.stripped,
            ..Default::default()
        };
    }

    let dom = dom::parse_html(html, base_url.as_ref(), opts.max_input_bytes);
    let plan = readability::plan_extraction(&dom);
    let rendered = markdown::render(&dom, &plan, base_url.as_ref(), opts.mode);
    let sanitized = sanitize_untrusted_text(&rendered.text);
    let collapsed = sanitize::collapse_blank_lines(&sanitized.text);

    ExtractedPage {
        text: collapsed,
        title: dom.title,
        alternates: dom.alternates,
        truncated: dom.truncated || rendered.truncated,
        converted_from_html: true,
        original_bytes,
        stripped_chars: sanitized.stripped,
    }
}

/// Format decoded text according to its MIME `content_type` and `mode`, always applying
/// invisible-Unicode sanitization.
pub fn format_content(
    text: &str,
    content_type: &str,
    url: Option<&str>,
    mode: ExtractMode,
) -> ExtractedPage {
    let original_bytes = text.len();
    if mode == ExtractMode::Raw {
        let sanitized = sanitize_untrusted_text(text);
        return ExtractedPage {
            text: sanitized.text,
            original_bytes,
            stripped_chars: sanitized.stripped,
            ..Default::default()
        };
    }

    let mime = content_type
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();

    if matches!(mime.as_str(), "text/markdown" | "text/x-markdown") {
        let sanitized = sanitize_untrusted_text(text);
        return ExtractedPage {
            text: sanitized.text,
            original_bytes,
            stripped_chars: sanitized.stripped,
            ..Default::default()
        };
    }

    if mime == "application/json" || mime.ends_with("+json") {
        if text.len() <= MAX_JSON_PRETTY_BYTES
            && let Ok(parsed) = serde_json::from_str::<serde_json::Value>(text)
            && let Ok(pretty) = serde_json::to_string_pretty(&parsed)
        {
            let sanitized = sanitize_untrusted_text(&pretty);
            return ExtractedPage {
                text: sanitized.text,
                original_bytes,
                stripped_chars: sanitized.stripped,
                ..Default::default()
            };
        }
        let sanitized = sanitize_untrusted_text(text);
        return ExtractedPage {
            text: sanitized.text,
            original_bytes,
            stripped_chars: sanitized.stripped,
            ..Default::default()
        };
    }

    if is_html_content(&mime, text) {
        return extract_html(
            text,
            url,
            ExtractOptions {
                mode,
                ..ExtractOptions::default()
            },
        );
    }

    let sanitized = sanitize_untrusted_text(text);
    ExtractedPage {
        text: sanitized.text,
        original_bytes,
        stripped_chars: sanitized.stripped,
        ..Default::default()
    }
}

fn is_html_content(mime: &str, text: &str) -> bool {
    if matches!(mime, "text/html" | "application/xhtml+xml") {
        return true;
    }
    if !mime.is_empty() {
        return false;
    }
    let trimmed = text.trim_start();
    let prefix = dom::utf8_prefix(trimmed, 32).to_ascii_lowercase();
    prefix.starts_with("<!doctype html") || prefix.starts_with("<html")
}

#[cfg(test)]
mod tests;
