//! Binary MIME guard, inline image classification, and WHATWG charset decoding (`encoding_rs`).

use encoding_rs::Encoding;

/// Result of decoding a non-binary HTTP response body into UTF-8 text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decoded {
    /// Decoded UTF-8 text.
    pub text: String,
    /// Canonical WHATWG encoding label used.
    pub encoding: &'static str,
}

/// Extract the lowercase `type/subtype` MIME type from a `Content-Type` header value.
pub fn normalize_mime(content_type: &str) -> String {
    content_type
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase()
}

/// Sniff well-known binary formats by magic bytes.
pub fn sniff_binary_mime(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(b"%PDF-") {
        Some("application/pdf")
    } else if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some("image/png")
    } else if bytes.starts_with(b"\xFF\xD8\xFF") {
        Some("image/jpeg")
    } else if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        Some("image/gif")
    } else if bytes.len() >= 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        Some("image/webp")
    } else if bytes.starts_with(b"PK\x03\x04") || bytes.starts_with(b"PK\x05\x06") {
        Some("application/zip")
    } else if bytes.starts_with(b"\x1F\x8B") {
        Some("application/gzip")
    } else if bytes.starts_with(b"\x00asm") {
        Some("application/wasm")
    } else {
        None
    }
}

fn is_declared_binary(mime: &str) -> bool {
    (mime.starts_with("image/") && mime != "image/svg+xml")
        || mime.starts_with("audio/")
        || mime.starts_with("video/")
        || mime.starts_with("font/")
        || matches!(
            mime,
            "application/pdf"
                | "application/octet-stream"
                | "application/zip"
                | "application/gzip"
                | "application/x-gzip"
                | "application/wasm"
        )
}

/// Detect whether the response is binary from its `Content-Type` header or magic bytes.
pub fn detect_binary(content_type: &str, bytes: &[u8]) -> Option<String> {
    let declared = normalize_mime(content_type);
    if let Some(sniffed) = sniff_binary_mime(bytes) {
        if declared.is_empty()
            || declared == "application/octet-stream"
            || !is_declared_binary(&declared)
        {
            return Some(sniffed.to_owned());
        }
        return Some(declared);
    }
    is_declared_binary(&declared).then_some(declared)
}

/// Maximum byte size for inline raster image passthrough (2 MiB).
pub const MAX_INLINE_IMAGE_BYTES: usize = 2 * 1024 * 1024;

/// Classification result for raster image attachments in `web_fetch`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InlineImageCheck {
    /// Declared raster image matches its magic bytes and is within [`MAX_INLINE_IMAGE_BYTES`].
    Attach(&'static str),
    /// Declared raster image exceeds [`MAX_INLINE_IMAGE_BYTES`] or was truncated by the transport cap.
    TooLarge(&'static str),
    /// Declared raster image does not match the expected magic bytes (fail closed).
    MagicMismatch(&'static str),
    /// Response is not an allowlisted raster image (`image/png`, `image/jpeg`, `image/webp`, `image/gif`).
    NotInlineImage,
}

/// Validate whether `content_type` and `bytes` qualify for safe inline multimodal attachment.
///
/// Only `image/png`, `image/jpeg`, `image/webp`, and `image/gif` are eligible; `image/svg+xml` and all
/// other types are excluded (`NotInlineImage`) so active XML/script SVG payloads are never attached as media.
pub fn classify_inline_image(
    content_type: &str,
    bytes: &[u8],
    body_truncated: bool,
) -> InlineImageCheck {
    let declared = normalize_mime(content_type);
    let canon = match declared.as_str() {
        "image/png" => "image/png",
        "image/jpeg" => "image/jpeg",
        "image/webp" => "image/webp",
        "image/gif" => "image/gif",
        _ => return InlineImageCheck::NotInlineImage,
    };
    if sniff_binary_mime(bytes) != Some(canon) {
        return InlineImageCheck::MagicMismatch(canon);
    }
    if body_truncated || bytes.len() > MAX_INLINE_IMAGE_BYTES {
        return InlineImageCheck::TooLarge(canon);
    }
    InlineImageCheck::Attach(canon)
}

/// Decode `bytes` using WHATWG precedence: BOM -> `Content-Type` charset -> HTML `<meta>` prescan -> UTF-8.
pub fn decode_text(bytes: &[u8], content_type: &str) -> Decoded {
    if let Some((enc, bom_len)) = Encoding::for_bom(bytes) {
        let (text, _) = enc.decode_without_bom_handling(&bytes[bom_len..]);
        return Decoded {
            text: text.into_owned(),
            encoding: enc.name(),
        };
    }

    if let Some(enc) = charset_from_content_type(content_type) {
        let (text, _) = enc.decode_without_bom_handling(bytes);
        return Decoded {
            text: text.into_owned(),
            encoding: enc.name(),
        };
    }

    let mime = normalize_mime(content_type);
    if is_html_like(&mime, bytes)
        && let Some(enc) = prescan_html_meta(&bytes[..bytes.len().min(1024)])
    {
        let (text, _) = enc.decode_without_bom_handling(bytes);
        return Decoded {
            text: text.into_owned(),
            encoding: enc.name(),
        };
    }

    let (text, _, _) = encoding_rs::UTF_8.decode(bytes);
    Decoded {
        text: text.into_owned(),
        encoding: encoding_rs::UTF_8.name(),
    }
}

fn is_html_like(mime: &str, bytes: &[u8]) -> bool {
    matches!(mime, "text/html" | "application/xhtml+xml")
        || (mime.is_empty() && bytes.iter().find(|b| !b.is_ascii_whitespace()) == Some(&b'<'))
}

fn charset_from_content_type(content_type: &str) -> Option<&'static Encoding> {
    for param in content_type.split(';').skip(1) {
        let Some((name, value)) = param.split_once('=') else {
            continue;
        };
        if !name.trim().eq_ignore_ascii_case("charset") {
            continue;
        }
        let label = value.trim().trim_matches(|c| c == '"' || c == '\'').trim();
        if let Some(enc) = Encoding::for_label(label.as_bytes()) {
            return Some(enc);
        }
    }
    None
}

/// Prescan the first <= 1024 bytes of an HTML document for `<meta charset=...>` or
/// `<meta http-equiv="Content-Type" content="...charset=...">`.
fn prescan_html_meta(prefix: &[u8]) -> Option<&'static Encoding> {
    let lower: String = prefix
        .iter()
        .map(|&b| char::from(b.to_ascii_lowercase()))
        .collect();
    let mut rest = lower.as_str();
    while let Some(pos) = rest.find('<') {
        let after_lt = &rest[pos + 1..];
        if let Some(after_comment) = after_lt.strip_prefix("!--") {
            rest = after_comment
                .find("-->")
                .map_or("", |end| &after_comment[end + 3..]);
            continue;
        }
        let Some(after_name) = after_lt.strip_prefix("meta") else {
            rest = after_lt;
            continue;
        };
        if !after_name
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_whitespace() || c == '/')
        {
            rest = after_name;
            continue;
        }
        let Some(end) = find_tag_end(after_name) else {
            break;
        };
        let attrs = &after_name[..end];
        if let Some(enc) = charset_in_meta_attrs(attrs) {
            // Per WHATWG HTML prescan, UTF-16 labels without a BOM map to UTF-8.
            if enc == encoding_rs::UTF_16LE || enc == encoding_rs::UTF_16BE {
                return Some(encoding_rs::UTF_8);
            }
            return Some(enc);
        }
        rest = &after_name[end + 1..];
    }
    None
}

fn find_tag_end(text: &str) -> Option<usize> {
    let mut quote: Option<u8> = None;
    for (idx, b) in text.bytes().enumerate() {
        match quote {
            Some(q) if b == q => quote = None,
            Some(_) => {}
            None if b == b'"' || b == b'\'' => quote = Some(b),
            None if b == b'>' => return Some(idx),
            None => {}
        }
    }
    None
}

fn charset_in_meta_attrs(attrs: &str) -> Option<&'static Encoding> {
    let mut http_equiv_ct = false;
    let mut content_val: Option<&str> = None;
    let mut charset_val: Option<&str> = None;

    for (name, val) in parse_html_attrs(attrs) {
        if name == "charset" && charset_val.is_none() {
            charset_val = Some(val);
        } else if name == "http-equiv" && val.trim() == "content-type" {
            http_equiv_ct = true;
        } else if name == "content" && content_val.is_none() {
            content_val = Some(val);
        }
    }

    if let Some(label) = charset_val
        && let Some(enc) = Encoding::for_label(label.trim().as_bytes())
    {
        return Some(enc);
    }
    if http_equiv_ct && let Some(content) = content_val {
        return charset_from_content_type(content);
    }
    None
}

fn parse_html_attrs(mut input: &str) -> Vec<(&str, &str)> {
    let mut out = Vec::new();
    loop {
        input = input.trim_start_matches(|c: char| c.is_ascii_whitespace() || c == '/');
        if input.is_empty() {
            break;
        }
        let name_end = input
            .find(|c: char| c.is_ascii_whitespace() || c == '=' || c == '/')
            .unwrap_or(input.len());
        let name = &input[..name_end];
        input = input[name_end..].trim_start();
        let Some(after_eq) = input.strip_prefix('=') else {
            if !name.is_empty() {
                out.push((name, ""));
            }
            continue;
        };
        input = after_eq.trim_start();
        let (val, next) = if let Some(quoted) = input.strip_prefix('"') {
            match quoted.find('"') {
                Some(end) => (&quoted[..end], &quoted[end + 1..]),
                None => (quoted, ""),
            }
        } else if let Some(quoted) = input.strip_prefix('\'') {
            match quoted.find('\'') {
                Some(end) => (&quoted[..end], &quoted[end + 1..]),
                None => (quoted, ""),
            }
        } else {
            let end = input
                .find(|c: char| c.is_ascii_whitespace())
                .unwrap_or(input.len());
            (&input[..end], &input[end..])
        };
        if !name.is_empty() {
            out.push((name, val));
        }
        input = next;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{
        InlineImageCheck, MAX_INLINE_IMAGE_BYTES, classify_inline_image, decode_text, detect_binary,
    };

    #[test]
    fn encoding_rs_decodes_bom_content_type_html_meta_and_utf8_fallback() {
        // 1. UTF-16LE BOM beats headers.
        let mut utf16le = vec![0xFF, 0xFE];
        for unit in "héllo".encode_utf16() {
            utf16le.extend_from_slice(&unit.to_le_bytes());
        }
        assert_eq!(
            decode_text(&utf16le, "text/plain; charset=iso-8859-1").text,
            "héllo"
        );

        // 2. Content-Type charset=iso-8859-1 / windows-1252.
        let latin1 = b"caf\xe9 \x80";
        assert_eq!(
            decode_text(latin1, "text/plain; charset=windows-1252").text,
            "café €"
        );

        // 3. HTML <meta charset="..."> prescan within first 1024 bytes.
        let html_meta =
            b"<html><head><meta charset=\"iso-8859-1\"></head><body>na\xefve</body></html>";
        assert_eq!(
            decode_text(html_meta, "text/html").text,
            "<html><head><meta charset=\"iso-8859-1\"></head><body>naïve</body></html>"
        );

        // 4. HTML <meta http-equiv="Content-Type" content="...; charset=..."> prescan.
        let html_equiv = b"<html><head><meta content=\"text/html; charset=windows-1252\" http-equiv=\"Content-Type\"></head><body>\x93hi\x94</body></html>";
        assert_eq!(
            decode_text(html_equiv, "text/html").text,
            "<html><head><meta content=\"text/html; charset=windows-1252\" http-equiv=\"Content-Type\"></head><body>“hi”</body></html>"
        );

        // 5. Commented-out <meta> is skipped in favor of real <meta>.
        let commented =
            b"<!-- <meta charset=\"utf-8\"> --><meta charset=\"iso-8859-1\"><p>na\xefve</p>";
        assert_eq!(
            decode_text(commented, "text/html").text,
            "<!-- <meta charset=\"utf-8\"> --><meta charset=\"iso-8859-1\"><p>naïve</p>"
        );

        // 6. UTF-8 fallback.
        assert_eq!(decode_text("plain ✓".as_bytes(), "").text, "plain ✓");
    }

    #[test]
    fn binary_guard_catches_declared_and_magic_binary_but_allows_svg() {
        assert_eq!(
            detect_binary("application/pdf", b"anything").as_deref(),
            Some("application/pdf")
        );
        assert_eq!(
            detect_binary("text/plain", b"%PDF-1.7\n\x00\xff").as_deref(),
            Some("application/pdf")
        );
        assert_eq!(
            detect_binary("application/octet-stream", b"\x89PNG\r\n\x1a\n...").as_deref(),
            Some("image/png")
        );
        assert_eq!(
            detect_binary("image/jpeg", b"\xFF\xD8\xFF\xE0").as_deref(),
            Some("image/jpeg")
        );
        assert_eq!(
            detect_binary("application/wasm", b"\x00asm\x01\x00\x00\x00").as_deref(),
            Some("application/wasm")
        );
        assert_eq!(
            detect_binary("application/octet-stream", b"\x01\x02\x03").as_deref(),
            Some("application/octet-stream")
        );
        assert_eq!(detect_binary("image/svg+xml", b"<svg></svg>"), None);
        assert_eq!(detect_binary("text/markdown", b"# Title"), None);
    }

    #[test]
    fn inline_raster_image_classification_fails_closed() {
        let png = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR";
        assert_eq!(
            classify_inline_image("image/png", png, false),
            InlineImageCheck::Attach("image/png")
        );
        assert_eq!(
            classify_inline_image("image/svg+xml", b"<svg/>", false),
            InlineImageCheck::NotInlineImage
        );
        assert_eq!(
            classify_inline_image("image/png", b"not a png", false),
            InlineImageCheck::MagicMismatch("image/png")
        );
        assert_eq!(
            classify_inline_image("image/png", png, true),
            InlineImageCheck::TooLarge("image/png")
        );

        let mut oversized_png = png.to_vec();
        oversized_png.resize(MAX_INLINE_IMAGE_BYTES + 1, 0);
        assert_eq!(
            classify_inline_image("image/png", &oversized_png, false),
            InlineImageCheck::TooLarge("image/png")
        );
    }
}
