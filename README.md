# toshicloud/web-extract (`toshi-web-extract`)

Pure-Rust, `#![forbid(unsafe_code)]` HTML5-to-Markdown extractor, Readability
main-content planner, JSON formatter, and invisible-Unicode sanitizer.

`toshi-web-extract` converts untrusted web responses into clean, bounded text
ready for LLM and agent consumption using minimal pure-Rust dependencies
(`html5gum`, `serde_json`, `toshi-text-sanitize`, `url`, plus optional
`encoding_rs` behind the `decode` feature).

## Features

- **Bounded HTML5 tokenization & DOM arena**: Iterative `html5gum` tokenizer
  capped by `MAX_HTML_INPUT_BYTES` (2 MiB default), node count, and DOM depth
  limits (`ExtractOptions::max_input_bytes`) to resist parser DoS.
- **Hostile & hidden content stripping**: Drops `<script>`, `<style>`,
  `<noscript>`, `<template>`, `<svg>`, `<iframe>`, `<object>`, `<embed>`,
  comments, `hidden` / `aria-hidden` elements, and inline CSS hiding
  (`display: none`, `visibility: hidden`, `opacity: 0`, `font-size: 0`), while
  restricting link targets to safe schemes.
- **Readability-style extraction & boilerplate filtering**: Selects the primary
  content root (with a documentation-index fallback) and excludes navigation,
  footer, aside, and banner boilerplate.
- **GFM Markdown & plain-text rendering**: Supports `ExtractMode::Markdown`,
  `ExtractMode::Text`, and `ExtractMode::Raw`, preserving fenced code blocks,
  headings, lists, resolved links, and bounded GFM tables.
- **Content-type routing (`format_content`)**: Dispatches HTML, compact JSON
  (bounded pretty-printing up to `MAX_JSON_PRETTY_BYTES`, 512 KiB), Markdown,
  and plain text cleanly.
- **Alternate link discovery**: Extracts `<link rel="llms-txt">` and
  `<link rel="alternate" type="text/markdown">` entries into `DiscoveredLink`
  without ever auto-fetching them.
- **Invisible-Unicode & control-character sanitization**: Delegates to
  `toshi-text-sanitize` to strip Unicode Tag block codepoints, bidi
  overrides/isolates, zero-width formatters, variation selectors, and
  disallowed C0/C1 control characters (`sanitize_untrusted_text`,
  `sanitize_header_value`), reporting `Sanitized::stripped` counts.
- **Optional charset decoding & binary guard (`decode` feature)**: Enables
  `toshi_web_extract::decode` (`encoding_rs`) for BOM sniffing, HTTP
  `Content-Type` charset parsing, HTML `<meta charset>` / `http-equiv`
  prescanning, binary MIME / magic-byte detection, and inline raster image
  classification.

## Usage

```rust
use toshi_web_extract::{ExtractMode, ExtractOptions, extract_html};

let html = r#"<html><head><title>Guide</title></head><body><main><h1>Hello</h1><p>Read the <a href="/docs">docs</a>.</p></main></body></html>"#;
let page = extract_html(
    html,
    Some("https://example.com/"),
    ExtractOptions {
        mode: ExtractMode::Markdown,
        ..ExtractOptions::default()
    },
);

assert_eq!(page.title.as_deref(), Some("Guide"));
assert!(page.text.contains("# Hello"));
assert!(page.text.contains("[docs](https://example.com/docs)"));
```

## License

Dual-licensed under either of:

- Apache License, Version 2.0 (`LICENSE-APACHE`)
- MIT License (`LICENSE-MIT`)

at your option (`Apache-2.0 OR MIT`).
