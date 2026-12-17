//! Bounded iterative HTML tokenizer and security-stripped DOM arena.

use html5gum::{DefaultEmitter, StartTag, Token, Tokenizer};
use url::Url;

use crate::DiscoveredLink;
use crate::sanitize::sanitize_header_value;

const MAX_NODES: usize = 100_000;
const MAX_DOM_DEPTH: usize = 512;
const MAX_OPEN_STACK: usize = 8_192;
const MAX_LINKS: usize = 8;
const MAX_TITLE_BYTES: usize = 512;

#[derive(Clone, Debug)]
pub(crate) struct ElementData {
    pub tag: String,
    pub href: Option<String>,
    pub class: Option<String>,
    pub id: Option<String>,
    pub role: Option<String>,
}

#[derive(Clone, Debug)]
pub(crate) enum NodeKind {
    Document,
    Element(ElementData),
    Text(String),
}

#[derive(Clone, Debug)]
pub(crate) struct Node {
    pub kind: NodeKind,
    pub parent: Option<usize>,
    pub children: Vec<usize>,
}

#[derive(Clone, Debug)]
pub(crate) struct Dom {
    pub nodes: Vec<Node>,
    pub title: Option<String>,
    pub alternates: Vec<DiscoveredLink>,
    pub truncated: bool,
}

impl Dom {
    pub fn element(&self, id: usize) -> Option<&ElementData> {
        match &self.nodes.get(id)?.kind {
            NodeKind::Element(el) => Some(el),
            _ => None,
        }
    }

    pub fn text(&self, id: usize) -> Option<&str> {
        match &self.nodes.get(id)?.kind {
            NodeKind::Text(t) => Some(t.as_str()),
            _ => None,
        }
    }

    pub fn find_body(&self) -> usize {
        let mut stack = vec![0_usize];
        while let Some(id) = stack.pop() {
            if let Some(el) = self.element(id)
                && el.tag == "body"
            {
                return id;
            }
            for &child in self.nodes[id].children.iter().rev() {
                stack.push(child);
            }
        }
        0
    }
}

struct OpenFrame {
    tag: String,
    node_id: usize,
}

/// Tokenize bounded `html` into a flat, iterative DOM arena with hostile/hidden subtrees stripped.
pub(crate) fn parse_html(html: &str, base_url: Option<&Url>, max_input_bytes: usize) -> Dom {
    let bounded = utf8_prefix(html, max_input_bytes);
    let mut truncated = bounded.len() < html.len();

    let mut nodes = vec![Node {
        kind: NodeKind::Document,
        parent: None,
        children: Vec::new(),
    }];
    let mut open: Vec<OpenFrame> = vec![OpenFrame {
        tag: "#document".to_owned(),
        node_id: 0,
    }];
    let mut skip_stack: Vec<String> = Vec::new();
    let mut in_body = false;
    let mut in_title = false;
    let mut title_buf = String::new();
    let mut title: Option<String> = None;
    let mut alternates: Vec<DiscoveredLink> = Vec::new();

    let mut emitter = DefaultEmitter::default();
    emitter.naively_switch_states(true);
    let tokenizer = Tokenizer::new_with_emitter(bounded, emitter);

    for Ok(token) in tokenizer {
        match token {
            Token::StartTag(tag) => {
                let name = String::from_utf8_lossy(&tag.name).to_ascii_lowercase();
                if in_title && name != "title" {
                    in_title = false;
                }
                if skip_stack.len() == 1 && skip_stack[0] == "head" && name == "body" {
                    skip_stack.clear();
                }

                if !skip_stack.is_empty() {
                    let in_head_only = skip_stack.len() == 1 && skip_stack[0] == "head";
                    let in_foreign = skip_stack.iter().any(|t| t == "svg");
                    if in_head_only && name == "title" && title.is_none() {
                        in_title = true;
                        title_buf.clear();
                    } else if in_head_only && name == "link" {
                        maybe_record_link(&tag, base_url, &mut alternates);
                    }
                    if !is_void_tag(&name)
                        && (!(tag.self_closing && (in_foreign || name == "svg")) || is_rawtext_tag(&name))
                        && skip_stack.len() < MAX_OPEN_STACK
                    {
                        skip_stack.push(name);
                    }
                    continue;
                }

                if !in_body && name == "link" {
                    maybe_record_link(&tag, base_url, &mut alternates);
                }
                if !in_body && name == "title" && title.is_none() {
                    in_title = true;
                    title_buf.clear();
                    if skip_stack.len() < MAX_OPEN_STACK {
                        skip_stack.push(name);
                    }
                    continue;
                }
                if name == "body" {
                    in_body = true;
                }

                if is_rawtext_tag(&name) {
                    skip_stack.push(name);
                    continue;
                }
                if is_dropped_void_tag(&name) {
                    continue;
                }
                if is_dropped_container_tag(&name) || is_hidden_element(&tag) {
                    if !is_void_tag(&name) && !(tag.self_closing && name == "svg") {
                        skip_stack.push(name);
                    }
                    continue;
                }
                if is_dropped_keeping_void(&name) {
                    continue;
                }

                if nodes.len() >= MAX_NODES {
                    truncated = true;
                    break;
                }

                apply_implicit_closes(&mut open, &name);
                let parent_id = open.last().map_or(0, |f| f.node_id);
                if open.len() >= MAX_DOM_DEPTH {
                    if !is_void_tag(&name) && open.len() < MAX_OPEN_STACK {
                        open.push(OpenFrame {
                            tag: name,
                            node_id: parent_id,
                        });
                    }
                    continue;
                }

                let data = build_element_data(&tag, name.clone());
                let id = push_node(
                    &mut nodes,
                    parent_id,
                    NodeKind::Element(data),
                );
                if !is_void_tag(&name) {
                    open.push(OpenFrame { tag: name, node_id: id });
                }
            }
            Token::EndTag(tag) => {
                let name = String::from_utf8_lossy(&tag.name).to_ascii_lowercase();
                if in_title && name == "title" {
                    in_title = false;
                    let clean = sanitize_header_value(&title_buf);
                    if !clean.is_empty() && title.is_none() {
                        title = Some(utf8_prefix(&clean, MAX_TITLE_BYTES).to_owned());
                    }
                    title_buf.clear();
                }
                if !skip_stack.is_empty() {
                    if !matches!(name.as_str(), "html" | "body")
                        && let Some(pos) = skip_stack.iter().rposition(|t| t == &name)
                    {
                        skip_stack.truncate(pos);
                    }
                    continue;
                }
                if let Some(pos) = open.iter().skip(1).rposition(|f| f.tag == name) {
                    open.truncate(pos + 1);
                }
            }
            Token::String(bytes) => {
                let text = String::from_utf8_lossy(&bytes);
                if in_title {
                    if title_buf.len() < MAX_TITLE_BYTES * 2 {
                        title_buf.push_str(&text);
                    }
                    continue;
                }
                if !skip_stack.is_empty() || text.is_empty() {
                    continue;
                }
                if nodes.len() >= MAX_NODES {
                    truncated = true;
                    break;
                }
                let parent_id = open.last().map_or(0, |f| f.node_id);
                if let Some(&last_child) = nodes[parent_id].children.last()
                    && let NodeKind::Text(existing) = &mut nodes[last_child].kind
                {
                    existing.push_str(&text);
                    continue;
                }
                push_node(&mut nodes, parent_id, NodeKind::Text(text.into_owned()));
            }
            Token::Comment(_) | Token::Doctype(_) | Token::ProcessingInstruction(_) | Token::Error(_) => {}
        }
    }

    Dom {
        nodes,
        title,
        alternates,
        truncated,
    }
}

fn push_node(nodes: &mut Vec<Node>, parent: usize, kind: NodeKind) -> usize {
    let id = nodes.len();
    nodes.push(Node {
        kind,
        parent: Some(parent),
        children: Vec::new(),
    });
    nodes[parent].children.push(id);
    id
}

fn build_element_data(tag: &StartTag<()>, name: String) -> ElementData {
    // Only retain href/class/id/role; never store aria-label, title, or data-* attributes.
    let href = (name == "a")
        .then(|| attr_str(tag, b"href"))
        .flatten();
    let class = attr_str(tag, b"class");
    let id = attr_str(tag, b"id");
    let role = attr_str(tag, b"role").map(|v| v.to_ascii_lowercase());
    ElementData {
        tag: name,
        href,
        class,
        id,
        role,
    }
}

fn attr_str(tag: &StartTag<()>, name: &[u8]) -> Option<String> {
    tag.attributes
        .get(name)
        .map(|v| String::from_utf8_lossy(&v.value).into_owned())
}

fn has_attr(tag: &StartTag<()>, name: &[u8]) -> bool {
    tag.attributes.contains_key(name)
}

fn maybe_record_link(tag: &StartTag<()>, base_url: Option<&Url>, out: &mut Vec<DiscoveredLink>) {
    if out.len() >= MAX_LINKS {
        return;
    }
    let Some(rel_raw) = attr_str(tag, b"rel") else {
        return;
    };
    let rel_clean = sanitize_header_value(&rel_raw);
    let is_llms = rel_clean
        .split_whitespace()
        .any(|t| t.eq_ignore_ascii_case("llms-txt"));
    let media_type = attr_str(tag, b"type")
        .map(|t| sanitize_header_value(&t).split(';').next().unwrap_or_default().trim().to_ascii_lowercase())
        .filter(|t| !t.is_empty());
    let is_md_alt = rel_clean
        .split_whitespace()
        .any(|t| t.eq_ignore_ascii_case("alternate"))
        && media_type.as_deref() == Some("text/markdown");

    if !is_llms && !is_md_alt {
        return;
    }

    let Some(href_raw) = attr_str(tag, b"href") else {
        return;
    };
    let href = sanitize_header_value(&href_raw);
    if href.is_empty() {
        return;
    }
    let Some(resolved) = resolve_safe_url(&href, base_url) else {
        return;
    };
    let rel = if is_llms {
        "llms-txt".to_owned()
    } else {
        "alternate".to_owned()
    };
    if !out.iter().any(|seen| seen.rel == rel && seen.url == resolved) {
        out.push(DiscoveredLink {
            rel,
            url: resolved,
            media_type,
        });
    }
}

pub(crate) fn resolve_safe_url(raw: &str, base_url: Option<&Url>) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return None;
    }
    if let Some(base) = base_url {
        let joined = base.join(trimmed).ok()?;
        if matches!(joined.scheme(), "http" | "https" | "mailto") {
            return Some(joined.to_string());
        }
        return None;
    }
    if let Ok(parsed) = Url::parse(trimmed) {
        return matches!(parsed.scheme(), "http" | "https" | "mailto").then(|| parsed.to_string());
    }
    let before_delim = trimmed.split(['/', '?', '#']).next().unwrap_or(trimmed);
    if before_delim.contains(':') {
        return None;
    }
    Some(trimmed.to_owned())
}

fn is_rawtext_tag(name: &str) -> bool {
    matches!(
        name,
        "script" | "style" | "noscript" | "iframe" | "xmp" | "noembed" | "noframe"
    )
}

fn is_dropped_container_tag(name: &str) -> bool {
    matches!(name, "template" | "svg" | "object" | "head")
}

fn is_dropped_void_tag(name: &str) -> bool {
    matches!(name, "meta" | "link" | "embed")
}

fn is_dropped_keeping_void(name: &str) -> bool {
    matches!(name, "img" | "input" | "area" | "base" | "col" | "param" | "source" | "track" | "wbr" | "keygen")
}

fn is_void_tag(name: &str) -> bool {
    matches!(
        name,
        "area"
            | "base"
            | "br"
            | "col"
            | "embed"
            | "hr"
            | "img"
            | "input"
            | "link"
            | "meta"
            | "param"
            | "source"
            | "track"
            | "wbr"
            | "keygen"
    )
}

fn is_hidden_element(tag: &StartTag<()>) -> bool {
    if has_attr(tag, b"hidden") {
        return true;
    }
    if let Some(aria) = attr_str(tag, b"aria-hidden")
        && aria.trim().eq_ignore_ascii_case("true")
    {
        return true;
    }
    if let Some(style) = attr_str(tag, b"style")
        && is_hidden_style(&style)
    {
        return true;
    }
    false
}

/// Detect inline CSS hiding styles (`display:none`, `visibility:hidden`, `opacity:0`, `font-size:0`).
pub(crate) fn is_hidden_style(style: &str) -> bool {
    let clean = strip_css_comments(style);
    for decl in clean.split(';') {
        let Some((prop, val)) = decl.split_once(':') else {
            continue;
        };
        let prop = prop.trim().to_ascii_lowercase();
        let val = strip_important(val).to_ascii_lowercase();
        match prop.as_str() {
            "display" if val == "none" => return true,
            "visibility" if matches!(val.as_str(), "hidden" | "collapse") => return true,
            "content-visibility" if val == "hidden" => return true,
            "opacity" if is_zero_opacity(&val) => return true,
            "font-size" if is_zero_css_length(&val) => return true,
            _ => {}
        }
    }
    false
}

fn strip_important(val: &str) -> &str {
    let trimmed = val.trim();
    if let Some(idx) = trimmed.rfind('!')
        && trimmed[idx + 1..].trim().eq_ignore_ascii_case("important")
    {
        return trimmed[..idx].trim();
    }
    trimmed
}

fn is_zero_opacity(val: &str) -> bool {
    let num = val.strip_suffix('%').unwrap_or(val).trim();
    !num.is_empty() && num.parse::<f64>().is_ok_and(|v| v <= 0.0)
}

fn is_zero_css_length(val: &str) -> bool {
    let num = val.trim_end_matches(|c: char| c.is_ascii_alphabetic() || c == '%').trim();
    !num.is_empty() && num.parse::<f64>().is_ok_and(|v| v <= 0.0)
}

fn strip_css_comments(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find("/*") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let Some(end) = after.find("*/") else {
            return out;
        };
        rest = &after[end + 2..];
    }
    out.push_str(rest);
    out
}

fn apply_implicit_closes(open: &mut Vec<OpenFrame>, opening: &str) {
    if is_block_closing_p(opening)
        && open.last().is_some_and(|f| f.tag == "p")
    {
        open.pop();
    }
    if opening == "li"
        && let Some(pos) = open.iter().rposition(|f| matches!(f.tag.as_str(), "li" | "ul" | "ol"))
        && open[pos].tag == "li"
    {
        open.truncate(pos);
    }
    if matches!(opening, "dt" | "dd")
        && let Some(pos) = open.iter().rposition(|f| matches!(f.tag.as_str(), "dt" | "dd" | "dl"))
        && matches!(open[pos].tag.as_str(), "dt" | "dd")
    {
        open.truncate(pos);
    }
    if opening == "tr"
        && let Some(pos) = open
            .iter()
            .rposition(|f| matches!(f.tag.as_str(), "tr" | "table" | "thead" | "tbody" | "tfoot"))
        && open[pos].tag == "tr"
    {
        open.truncate(pos);
    }
    if matches!(opening, "td" | "th")
        && let Some(pos) = open.iter().rposition(|f| matches!(f.tag.as_str(), "td" | "th" | "tr" | "table"))
        && matches!(open[pos].tag.as_str(), "td" | "th")
    {
        open.truncate(pos);
    }
    if opening == "a"
        && let Some(pos) = open.iter().rposition(|f| f.tag == "a")
    {
        open.truncate(pos);
    }
}

fn is_block_closing_p(tag: &str) -> bool {
    matches!(
        tag,
        "address"
            | "article"
            | "aside"
            | "blockquote"
            | "details"
            | "dialog"
            | "div"
            | "dl"
            | "fieldset"
            | "figcaption"
            | "figure"
            | "footer"
            | "form"
            | "h1"
            | "h2"
            | "h3"
            | "h4"
            | "h5"
            | "h6"
            | "header"
            | "hr"
            | "main"
            | "nav"
            | "ol"
            | "p"
            | "pre"
            | "section"
            | "table"
            | "ul"
    )
}

pub(crate) fn utf8_prefix(text: &str, max_bytes: usize) -> &str {
    if text.len() <= max_bytes {
        return text;
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}
