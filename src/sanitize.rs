//! Invisible-Unicode sanitization (delegated to `toshi-text-sanitize`) and blank-line collapsing.

pub use toshi_text_sanitize::{
    Sanitized, is_invisible_format_char, sanitize_header_value, sanitize_untrusted_text,
};

/// Collapse runs of more than two consecutive newlines outside fenced code blocks (` ``` ` / ` ~~~ `).
pub(crate) fn collapse_blank_lines(input: &str) -> String {
    let mut out = Vec::<&str>::new();
    let mut blank_run = 0_usize;
    let mut fence: Option<(u8, usize)> = None;

    for line in input.split('\n') {
        let trimmed_start = line.trim_start_matches(' ');
        let leading_spaces = line.len() - trimmed_start.len();
        if leading_spaces <= 3 {
            if let Some((ch, len)) = fence {
                let count = trimmed_start.bytes().take_while(|&b| b == ch).count();
                if count >= len && trimmed_start[count..].trim().is_empty() {
                    fence = None;
                    blank_run = 0;
                    out.push(line);
                    continue;
                }
            } else if let Some(first) = trimmed_start.bytes().next()
                && (first == b'`' || first == b'~')
            {
                let count = trimmed_start.bytes().take_while(|&b| b == first).count();
                let info = &trimmed_start[count..];
                if count >= 3 && (first == b'~' || !info.contains('`')) {
                    fence = Some((first, count));
                    blank_run = 0;
                    out.push(line);
                    continue;
                }
            }
        }

        if fence.is_some() {
            out.push(line);
            continue;
        }

        if line.trim().is_empty() {
            blank_run += 1;
            if blank_run <= 1 && !out.is_empty() {
                out.push("");
            }
        } else {
            blank_run = 0;
            out.push(line.trim_end_matches([' ', '\t', '\r']));
        }
    }

    while out.last().is_some_and(|l| l.is_empty()) {
        out.pop();
    }
    out.join("\n")
}

#[cfg(test)]
mod tests {
    use super::{sanitize_header_value, sanitize_untrusted_text};

    #[test]
    fn strips_bmp_variation_selectors_unconditionally() {
        let s = sanitize_untrusted_text("a\u{FE0F}b");
        assert_eq!(s.text, "ab");
        assert_eq!(s.stripped, 1);

        let s = sanitize_untrusted_text("★\u{FE0F}");
        assert_eq!(s.text, "★");
        assert_eq!(s.stripped, 1);

        let s = sanitize_untrusted_text("x\u{FE00}y");
        assert_eq!(s.text, "xy");
        assert_eq!(s.stripped, 1);
    }

    #[test]
    fn strips_supplementary_variation_selectors_unconditionally() {
        let s = sanitize_untrusted_text("x\u{E0100}y\u{E01EF}z");
        assert_eq!(s.text, "xyz");
        assert_eq!(s.stripped, 2);
    }

    #[test]
    fn header_value_strips_variation_selectors_and_collapses_whitespace() {
        assert_eq!(sanitize_header_value("\u{FE0F}  a \t\r\n  b  "), "a b");
        assert_eq!(sanitize_header_value("x\u{E0100}"), "x");
        assert_eq!(
            sanitize_header_value("a\u{FE0F}\r\n\tb \u{E0100}  c"),
            "a b c"
        );
    }

    #[test]
    fn strips_tags_and_invisible_formatters_but_keeps_text_tab_and_newline() {
        let s = sanitize_untrusted_text("keep\ttext\nhere\u{E0041}\u{200B}\u{00AD}");
        assert_eq!(s.text, "keep\ttext\nhere");
        assert_eq!(s.stripped, 3);

        let s = sanitize_untrusted_text("a\r\nb");
        assert_eq!(s.text, "a\nb");
        assert_eq!(s.stripped, 0);
    }
}
