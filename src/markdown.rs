//! Iterative HTML DOM -> Safe GFM Markdown / Plain Text renderer.

use url::Url;

use crate::ExtractMode;
use crate::dom::{Dom, ElementData, NodeKind, resolve_safe_url, utf8_prefix};
use crate::readability::ContentPlan;

/// Maximum rendered Markdown/Text output size (1 MiB) to guard against expansion bombs (e.g. wide/tall tables).
pub(crate) const MAX_RENDER_BYTES: usize = 1024 * 1024;
const MAX_TABLE_COLS: usize = 128;
const MAX_CELL_BYTES: usize = 16 * 1024;

#[derive(Clone, Debug)]
enum ListKind {
    Unordered,
    Ordered(usize),
}

enum Event<'a> {
    Enter(usize),
    Exit(usize, &'a ElementData),
}

pub(crate) struct RenderOutput {
    pub text: String,
    pub truncated: bool,
}

struct RenderState<'a> {
    dom: &'a Dom,
    boilerplate: &'a [bool],
    base_url: Option<&'a Url>,
    mode: ExtractMode,
    out: String,
    max_output_bytes: usize,
    truncated: bool,
    pre_depth: usize,
    blockquote_depth: usize,
    lists: Vec<ListKind>,
    link_href_stack: Vec<Option<String>>,
    link_start_stack: Vec<usize>,
    code_start_stack: Vec<usize>,
    pre_start_stack: Vec<(usize, Option<String>)>,
}

/// Render the planned DOM subtree into Markdown or plain text.
pub(crate) fn render(
    dom: &Dom,
    plan: &ContentPlan,
    base_url: Option<&Url>,
    mode: ExtractMode,
) -> RenderOutput {
    render_subtree(dom, plan.root, &plan.boilerplate, base_url, mode, MAX_RENDER_BYTES)
}

fn render_subtree(
    dom: &Dom,
    root: usize,
    boilerplate: &[bool],
    base_url: Option<&Url>,
    mode: ExtractMode,
    max_output_bytes: usize,
) -> RenderOutput {
    let mut state = RenderState {
        dom,
        boilerplate,
        base_url,
        mode,
        out: String::new(),
        max_output_bytes,
        truncated: false,
        pre_depth: 0,
        blockquote_depth: 0,
        lists: Vec::new(),
        link_href_stack: Vec::new(),
        link_start_stack: Vec::new(),
        code_start_stack: Vec::new(),
        pre_start_stack: Vec::new(),
    };
    state.walk(root);
    state.finish_open_spans();
    if state.out.len() > max_output_bytes {
        state.out = utf8_prefix(&state.out, max_output_bytes).to_owned();
        state.truncated = true;
    }
    RenderOutput {
        text: state.out,
        truncated: state.truncated,
    }
}

impl<'a> RenderState<'a> {
    fn push_str_bounded(&mut self, s: &str) {
        push_bounded_str(&mut self.out, s, self.max_output_bytes, &mut self.truncated);
    }

    fn finish_open_spans(&mut self) {
        if self.mode != ExtractMode::Markdown {
            return;
        }
        if let Some((start, lang)) = self.pre_start_stack.first().cloned() {
            self.pre_start_stack.clear();
            self.code_start_stack.clear();
            wrap_truncated_code(&mut self.out, start, lang.as_deref(), true, self.max_output_bytes);
        } else if let Some(&start) = self.code_start_stack.first() {
            self.code_start_stack.clear();
            wrap_truncated_code(&mut self.out, start, None, false, self.max_output_bytes);
        }
        while let Some(link_start) = self.link_start_stack.pop() {
            self.link_href_stack.pop();
            if link_start < self.out.len() && self.out.as_bytes()[link_start] == b'[' {
                self.out.remove(link_start);
            }
        }
    }

    fn walk(&mut self, root: usize) {
        let mut stack = vec![Event::Enter(root)];
        while let Some(ev) = stack.pop() {
            if self.truncated || self.out.len() >= self.max_output_bytes {
                self.truncated = true;
                break;
            }
            match ev {
                Event::Enter(id) => {
                    if self.boilerplate[id] {
                        continue;
                    }
                    match &self.dom.nodes[id].kind {
                        NodeKind::Document => {
                            for &child in self.dom.nodes[id].children.iter().rev() {
                                stack.push(Event::Enter(child));
                            }
                        }
                        NodeKind::Text(raw) => self.push_text(raw),
                        NodeKind::Element(el) => {
                            if el.tag == "table" {
                                self.render_table(id);
                                continue;
                            }
                            self.enter_element(id, el);
                            stack.push(Event::Exit(id, el));
                            for &child in self.dom.nodes[id].children.iter().rev() {
                                stack.push(Event::Enter(child));
                            }
                        }
                    }
                }
                Event::Exit(id, el) => self.exit_element(id, el),
            }
        }
    }

    fn enter_element(&mut self, id: usize, el: &ElementData) {
        let md = self.mode == ExtractMode::Markdown;
        match el.tag.as_str() {
            "h1" | "h2" | "h3" | "h4" | "h5" | "h6" => {
                self.ensure_blank_line();
                if md {
                    let level = el.tag[1..].parse::<usize>().unwrap_or(1).clamp(1, 6);
                    for _ in 0..level {
                        self.out.push('#');
                    }
                    self.out.push(' ');
                }
            }
            "p" | "div" | "section" | "article" | "main" | "header" => {
                if self.pre_depth == 0 {
                    self.ensure_blank_line();
                }
            }
            "br" => {
                self.out.push('\n');
                self.write_line_prefix();
            }
            "hr" => {
                self.ensure_blank_line();
                self.out.push_str("---\n\n");
            }
            "blockquote" => {
                self.ensure_blank_line();
                self.blockquote_depth += 1;
                self.write_line_prefix();
            }
            "ul" => {
                if self.lists.is_empty() {
                    self.ensure_blank_line();
                } else {
                    self.ensure_newline();
                }
                self.lists.push(ListKind::Unordered);
            }
            "ol" => {
                if self.lists.is_empty() {
                    self.ensure_blank_line();
                } else {
                    self.ensure_newline();
                }
                self.lists.push(ListKind::Ordered(1));
            }
            "li" => {
                self.ensure_newline();
                self.write_line_prefix();
                let indent = self.lists.len().saturating_sub(1) * 2;
                for _ in 0..indent {
                    self.out.push(' ');
                }
                match self.lists.last_mut() {
                    Some(ListKind::Ordered(n)) => {
                        self.out.push_str(&format!("{n}. "));
                        *n += 1;
                    }
                    _ => self.out.push_str("- "),
                }
            }
            "pre" => {
                self.ensure_blank_line();
                let lang = find_code_lang(self.dom, id, el);
                self.pre_depth += 1;
                self.pre_start_stack.push((self.out.len(), lang));
            }
            "code" if self.pre_depth == 0 && md => {
                self.code_start_stack.push(self.out.len());
            }
            "a" if md && self.pre_depth == 0 => {
                let resolved = el
                    .href
                    .as_deref()
                    .and_then(|raw| resolve_safe_url(raw, self.base_url));
                self.link_href_stack.push(resolved);
                self.link_start_stack.push(self.out.len());
                self.push_str_bounded("[");
            }
            "strong" | "b" if md && self.pre_depth == 0 => self.out.push_str("**"),
            "em" | "i" if md && self.pre_depth == 0 => self.out.push('*'),
            "del" | "s" if md && self.pre_depth == 0 => self.out.push_str("~~"),
            _ => {}
        }
    }

    fn exit_element(&mut self, _id: usize, el: &ElementData) {
        let md = self.mode == ExtractMode::Markdown;
        match el.tag.as_str() {
            "h1" | "h2" | "h3" | "h4" | "h5" | "h6" | "p" => {
                if self.pre_depth == 0 {
                    self.trim_trailing_inline_spaces();
                    self.ensure_blank_line();
                }
            }
            "div" | "section" | "article" | "main" | "header" => {
                if self.pre_depth == 0 {
                    self.ensure_newline();
                }
            }
            "blockquote" => {
                self.blockquote_depth = self.blockquote_depth.saturating_sub(1);
                self.ensure_blank_line();
            }
            "ul" | "ol" => {
                self.lists.pop();
                if self.lists.is_empty() {
                    self.ensure_blank_line();
                }
            }
            "li" => {
                self.trim_trailing_inline_spaces();
                self.ensure_newline();
            }
            "pre" => {
                self.pre_depth = self.pre_depth.saturating_sub(1);
                if let Some((start, lang)) = self.pre_start_stack.pop() {
                    let raw = self.out.split_off(start);
                    let trimmed = raw.trim_matches('\n');
                    if md {
                        let fence = backtick_fence(trimmed, 3);
                        self.out.push_str(&fence);
                        if let Some(lang) = lang {
                            self.out.push_str(&lang);
                        }
                        self.out.push('\n');
                        self.out.push_str(trimmed);
                        self.out.push('\n');
                        self.out.push_str(&fence);
                    } else {
                        self.out.push_str(trimmed);
                    }
                    self.ensure_blank_line();
                }
            }
            "code" if self.pre_depth == 0 && md => {
                if let Some(start) = self.code_start_stack.pop() {
                    let raw = self.out.split_off(start);
                    let code = raw.trim();
                    if !code.is_empty() {
                        let fence = backtick_fence(code, 1);
                        self.out.push_str(&fence);
                        if code.starts_with('`') || code.ends_with('`') {
                            self.out.push(' ');
                            self.out.push_str(code);
                            self.out.push(' ');
                        } else {
                            self.out.push_str(code);
                        }
                        self.out.push_str(&fence);
                    }
                }
            }
            "a" if md && self.pre_depth == 0 => {
                let start = self.link_start_stack.pop().unwrap_or(self.out.len());
                let href = self.link_href_stack.pop().flatten();
                let label = self.out.get(start + 1..).unwrap_or("").trim().to_owned();
                if start <= self.out.len() {
                    self.out.truncate(start);
                }
                match (label.is_empty(), href) {
                    (false, Some(url)) => {
                        let safe = serialize_markdown_url(&url);
                        self.push_str_bounded("[");
                        self.push_str_bounded(&label);
                        self.push_str_bounded("](");
                        self.push_str_bounded(&safe);
                        self.push_str_bounded(")");
                    }
                    (false, None) => self.push_str_bounded(&label),
                    (true, Some(url)) => {
                        let safe = serialize_markdown_url(&url);
                        self.push_str_bounded(&safe);
                    }
                    (true, None) => {}
                }
            }
            "strong" | "b" if md && self.pre_depth == 0 => self.push_str_bounded("**"),
            "em" | "i" if md && self.pre_depth == 0 => self.push_str_bounded("*"),
            "del" | "s" if md && self.pre_depth == 0 => self.push_str_bounded("~~"),
            _ => {}
        }
    }

    fn push_text(&mut self, raw: &str) {
        if self.truncated || self.out.len() >= self.max_output_bytes {
            self.truncated = true;
            return;
        }
        if self.pre_depth > 0 {
            self.push_str_bounded(raw);
            return;
        }
        let escape_md = self.mode == ExtractMode::Markdown && self.code_start_stack.is_empty();
        let mut had_space = false;
        for word in raw.split_whitespace() {
            if had_space || raw.starts_with(char::is_whitespace) {
                self.push_inline_space();
            }
            if escape_md {
                push_escaped_md(&mut self.out, word, self.max_output_bytes, &mut self.truncated);
            } else {
                self.push_str_bounded(word);
            }
            if self.truncated {
                return;
            }
            had_space = true;
        }
        if (had_space && raw.ends_with(char::is_whitespace)) || (!had_space && !raw.is_empty()) {
            self.push_inline_space();
        }
    }

    fn push_inline_space(&mut self) {
        if self.out.is_empty()
            || self.out.ends_with(['\n', ' ', '['])
            || (self.blockquote_depth > 0 && self.out.ends_with("> "))
        {
            return;
        }
        self.out.push(' ');
    }

    fn write_line_prefix(&mut self) {
        if self.mode == ExtractMode::Markdown && self.blockquote_depth > 0 {
            for _ in 0..self.blockquote_depth {
                self.out.push_str("> ");
            }
        }
    }

    fn ensure_newline(&mut self) {
        if !self.out.is_empty() && !self.out.ends_with('\n') {
            self.out.push('\n');
        }
    }

    fn ensure_blank_line(&mut self) {
        if self.out.is_empty() {
            return;
        }
        while self.out.ends_with(' ') {
            self.out.pop();
        }
        if !self.out.ends_with("\n\n") {
            if !self.out.ends_with('\n') {
                self.out.push('\n');
            }
            self.out.push('\n');
        }
    }

    fn trim_trailing_inline_spaces(&mut self) {
        while self.out.ends_with(' ') {
            self.out.pop();
        }
    }

    fn render_table(&mut self, table_id: usize) {
        if self.truncated || self.out.len() >= self.max_output_bytes {
            self.truncated = true;
            return;
        }
        let mut rows: Vec<Vec<String>> = Vec::new();
        let mut buffered_bytes = 0_usize;
        let mut max_cols = 0_usize;
        let mut stop_table = false;
        let mut cell_truncated = false;
        let mut stack = vec![table_id];
        while let Some(id) = stack.pop() {
            if self.boilerplate[id] {
                continue;
            }
            if let Some(el) = self.dom.element(id)
                && el.tag == "tr"
            {
                let mut cells = Vec::new();
                for &child in &self.dom.nodes[id].children {
                    if self.boilerplate[child] {
                        continue;
                    }
                    if let Some(cell_el) = self.dom.element(child)
                        && matches!(cell_el.tag.as_str(), "td" | "th")
                    {
                        if self.mode == ExtractMode::Markdown && cells.len() >= MAX_TABLE_COLS {
                            self.truncated = true;
                            stop_table = true;
                            break;
                        }
                        let remaining = self
                            .max_output_bytes
                            .saturating_sub(self.out.len().saturating_add(buffered_bytes));
                        if remaining == 0 {
                            self.truncated = true;
                            stop_table = true;
                            break;
                        }
                        let cell = collect_cell_text(
                            self.dom,
                            child,
                            self.boilerplate,
                            self.base_url,
                            self.mode,
                            remaining.min(MAX_CELL_BYTES),
                        );
                        if cell.truncated {
                            cell_truncated = true;
                        }
                        buffered_bytes = buffered_bytes.saturating_add(cell.text.len() + 3);
                        cells.push(cell.text);
                    }
                }
                if !cells.is_empty() {
                    max_cols = max_cols.max(cells.len());
                    rows.push(cells);
                    let worst_bytes = buffered_bytes
                        .saturating_add(rows.len().saturating_mul(max_cols.saturating_mul(3) + 3));
                    if self.out.len().saturating_add(worst_bytes) >= self.max_output_bytes {
                        self.truncated = true;
                        stop_table = true;
                    }
                }
                if stop_table {
                    break;
                }
                continue;
            }
            for &child in self.dom.nodes[id].children.iter().rev() {
                stack.push(child);
            }
        }
        if cell_truncated {
            self.truncated = true;
        }
        if rows.is_empty() {
            return;
        }
        self.ensure_blank_line();
        if self.mode == ExtractMode::Text {
            for row in rows {
                if self.out.len() >= self.max_output_bytes {
                    self.truncated = true;
                    break;
                }
                self.push_str_bounded(&row.join("\t"));
                self.push_str_bounded("\n");
            }
            if !self.truncated {
                self.ensure_blank_line();
            }
            return;
        }
        let cols = max_cols.clamp(1, MAX_TABLE_COLS);
        for (idx, mut row) in rows.into_iter().enumerate() {
            if self.out.len() >= self.max_output_bytes {
                self.truncated = true;
                break;
            }
            row.resize(cols, String::new());
            let mut line = String::from("| ");
            for (col_idx, cell) in row.into_iter().enumerate() {
                if col_idx > 0 {
                    line.push_str(" | ");
                }
                line.push_str(&cell.replace('|', "\\|"));
            }
            line.push_str(" |\n");
            self.push_str_bounded(&line);
            if idx == 0 && !self.truncated && self.out.len() < self.max_output_bytes {
                let mut sep = String::from("|");
                for _ in 0..cols {
                    sep.push_str(" --- |");
                }
                sep.push('\n');
                self.push_str_bounded(&sep);
            }
        }
        if !self.truncated {
            self.ensure_blank_line();
        }
    }
}

fn collect_cell_text(
    dom: &Dom,
    cell_id: usize,
    boilerplate: &[bool],
    base_url: Option<&Url>,
    mode: ExtractMode,
    max_output_bytes: usize,
) -> RenderOutput {
    let rendered = render_subtree(dom, cell_id, boilerplate, base_url, mode, max_output_bytes);
    RenderOutput {
        text: rendered.text.split_whitespace().collect::<Vec<_>>().join(" "),
        truncated: rendered.truncated,
    }
}

fn wrap_truncated_code(
    out: &mut String,
    start: usize,
    lang: Option<&str>,
    is_pre: bool,
    max_output_bytes: usize,
) {
    if start >= out.len() || start >= max_output_bytes {
        if out.len() > start {
            out.truncate(start);
        }
        return;
    }
    let raw = out.split_off(start);
    let avail = max_output_bytes - start;
    let trimmed = if is_pre { raw.trim_matches('\n') } else { raw.trim() };
    let fence = backtick_fence(trimmed, if is_pre { 3 } else { 1 });
    if is_pre {
        let lang_len = lang.map_or(0, str::len);
        let overhead = fence.len().saturating_mul(2).saturating_add(lang_len).saturating_add(2);
        if overhead >= avail {
            return;
        }
        let body = utf8_prefix(trimmed, avail - overhead);
        out.push_str(&fence);
        if let Some(l) = lang {
            out.push_str(l);
        }
        out.push('\n');
        out.push_str(body);
        out.push('\n');
        out.push_str(&fence);
    } else {
        let overhead = fence.len().saturating_mul(2).saturating_add(2);
        if overhead >= avail {
            return;
        }
        let body = utf8_prefix(trimmed, avail - overhead);
        if body.is_empty() {
            return;
        }
        let pad = body.starts_with('`') || body.ends_with('`');
        out.push_str(&fence);
        if pad {
            out.push(' ');
        }
        out.push_str(body);
        if pad {
            out.push(' ');
        }
        out.push_str(&fence);
    }
}

fn push_bounded_str(out: &mut String, s: &str, max_bytes: usize, truncated: &mut bool) {
    if out.len() >= max_bytes {
        *truncated = true;
        return;
    }
    let avail = max_bytes - out.len();
    if s.len() <= avail {
        out.push_str(s);
    } else {
        out.push_str(utf8_prefix(s, avail));
        *truncated = true;
    }
}

fn push_escaped_md(out: &mut String, word: &str, max_bytes: usize, truncated: &mut bool) {
    if !word.contains(['\\', '<', '>', '[', ']']) {
        push_bounded_str(out, word, max_bytes, truncated);
        return;
    }
    for ch in word.chars() {
        let esc = match ch {
            '\\' => "\\\\",
            '<' => "\\<",
            '>' => "\\>",
            '[' => "\\[",
            ']' => "\\]",
            _ => {
                let mut buf = [0_u8; 4];
                let s = ch.encode_utf8(&mut buf);
                if out.len() + s.len() > max_bytes {
                    *truncated = true;
                    return;
                }
                out.push_str(s);
                continue;
            }
        };
        if out.len() + esc.len() > max_bytes {
            *truncated = true;
            return;
        }
        out.push_str(esc);
    }
}

fn serialize_markdown_url(url: &str) -> String {
    let mut out = String::with_capacity(url.len());
    for ch in url.chars() {
        match ch {
            ' ' => out.push_str("%20"),
            '\t' => out.push_str("%09"),
            '(' => out.push_str("%28"),
            ')' => out.push_str("%29"),
            '[' => out.push_str("%5B"),
            ']' => out.push_str("%5D"),
            '<' => out.push_str("%3C"),
            '>' => out.push_str("%3E"),
            '\\' => out.push_str("%5C"),
            '"' => out.push_str("%22"),
            '\'' => out.push_str("%27"),
            '`' => out.push_str("%60"),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

fn find_code_lang(dom: &Dom, pre_id: usize, pre_el: &ElementData) -> Option<String> {
    if let Some(lang) = lang_from_class(pre_el.class.as_deref()) {
        return Some(lang);
    }
    for &child in &dom.nodes[pre_id].children {
        if let Some(el) = dom.element(child)
            && el.tag == "code"
            && let Some(lang) = lang_from_class(el.class.as_deref())
        {
            return Some(lang);
        }
    }
    None
}

fn lang_from_class(class: Option<&str>) -> Option<String> {
    let class = class?;
    for tok in class.split_whitespace() {
        let raw = tok
            .strip_prefix("language-")
            .or_else(|| tok.strip_prefix("lang-"))
            .or_else(|| tok.strip_prefix("highlight-source-"));
        if let Some(lang) = raw {
            let clean: String = lang
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '+' | '#' | '.'))
                .take(32)
                .collect();
            if !clean.is_empty() {
                return Some(clean);
            }
        }
    }
    None
}

fn backtick_fence(content: &str, min_len: usize) -> String {
    let mut max_run = 0_usize;
    let mut run = 0_usize;
    for b in content.bytes() {
        if b == b'`' {
            run += 1;
            max_run = max_run.max(run);
        } else {
            run = 0;
        }
    }
    "`".repeat(min_len.max(max_run + 1))
}
