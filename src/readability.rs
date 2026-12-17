//! Iterative boilerplate filtering and Readability-style main-content root selection.

use crate::dom::{Dom, ElementData};

const MIN_MAIN_CHARS: usize = 200;

/// Per-node flags computed iteratively in bottom-up / top-down passes.
#[derive(Clone, Debug)]
pub(crate) struct ContentPlan {
    /// Root node id to render (`0` / `body` when falling back to full stripped body).
    pub root: usize,
    /// Nodes whose entire subtree should be skipped during rendering (nav, footer, aside, banners).
    pub boilerplate: Vec<bool>,
}

/// Compute boilerplate exclusions and select the primary content root (with documentation index fallback).
pub(crate) fn plan_extraction(dom: &Dom) -> ContentPlan {
    let n = dom.nodes.len();
    let body = dom.find_body();
    let mut is_boilerplate = vec![false; n];
    let mut contains_primary_landmark = vec![false; n];

    // Precompute whether any ancestor/descendant is <main>, role="main", or <article>.
    for id in (0..n).rev() {
        let self_primary = dom.element(id).is_some_and(is_primary_landmark);
        let child_primary = dom.nodes[id]
            .children
            .iter()
            .any(|&c| contains_primary_landmark[c]);
        contains_primary_landmark[id] = self_primary || child_primary;
    }

    // Top-down boilerplate marking (never mark html/body/main/article or ancestors of main).
    let mut stack = vec![(body, false)];
    while let Some((id, in_primary)) = stack.pop() {
        let el = dom.element(id);
        let primary_here = in_primary || el.is_some_and(is_primary_landmark);
        if let Some(el) = el
            && is_boilerplate_element(el, in_primary, contains_primary_landmark[id])
        {
            is_boilerplate[id] = true;
            continue;
        }
        for &child in dom.nodes[id].children.iter().rev() {
            stack.push((child, primary_here));
        }
    }

    let total_body_chars = visible_char_count(dom, body, &is_boilerplate);

    // 1. Prefer explicit <main> / role="main".
    if let Some(main_id) = find_landmark(dom, body, &is_boilerplate, is_main_landmark) {
        let main_chars = visible_char_count(dom, main_id, &is_boilerplate);
        if main_chars >= MIN_MAIN_CHARS || total_body_chars < MIN_MAIN_CHARS {
            return ContentPlan {
                root: main_id,
                boilerplate: is_boilerplate,
            };
        }
    }

    // 2. Prefer single substantive <article>.
    if let Some(article_id) = find_single_article(dom, body, &is_boilerplate) {
        let art_chars = visible_char_count(dom, article_id, &is_boilerplate);
        if art_chars >= MIN_MAIN_CHARS || total_body_chars < MIN_MAIN_CHARS {
            return ContentPlan {
                root: article_id,
                boilerplate: is_boilerplate,
            };
        }
    }

    // 3. Score block candidates (Readability-style) and apply documentation index short-content safeguard.
    if total_body_chars >= MIN_MAIN_CHARS
        && let Some(best) = best_readability_candidate(dom, body, &is_boilerplate)
    {
        let best_chars = visible_char_count(dom, best, &is_boilerplate);
        if best_chars >= MIN_MAIN_CHARS {
            return ContentPlan {
                root: best,
                boilerplate: is_boilerplate,
            };
        }
    }

    ContentPlan {
        root: body,
        boilerplate: is_boilerplate,
    }
}

fn is_main_landmark(el: &ElementData) -> bool {
    el.tag == "main" || el.role.as_deref() == Some("main")
}

fn is_primary_landmark(el: &ElementData) -> bool {
    is_main_landmark(el) || el.tag == "article"
}

fn is_boilerplate_element(
    el: &ElementData,
    in_primary: bool,
    contains_primary: bool,
) -> bool {
    if matches!(el.tag.as_str(), "html" | "body" | "main" | "article") || el.role.as_deref() == Some("main") {
        return false;
    }
    if contains_primary {
        return false;
    }
    if matches!(el.tag.as_str(), "nav" | "footer" | "aside" | "dialog") {
        return true;
    }
    if el.tag == "header" && !in_primary {
        return true;
    }
    if let Some(role) = &el.role
        && matches!(
            role.as_str(),
            "navigation" | "banner" | "contentinfo" | "complementary" | "search" | "dialog" | "alertdialog"
        )
    {
        return true;
    }
    let meta = format!(
        "{} {}",
        el.class.as_deref().unwrap_or_default(),
        el.id.as_deref().unwrap_or_default()
    )
    .to_ascii_lowercase();
    if meta.trim().is_empty() {
        return false;
    }
    let positive = [
        "article", "content", "docs", "doc-content", "markdown", "main", "post", "entry", "readme",
    ]
    .iter()
    .any(|tok| meta.contains(tok));
    if positive {
        return false;
    }
    [
        "cookie-banner",
        "cookie-consent",
        "cookiebanner",
        "onetrust",
        "gdpr",
        "consent-banner",
        "sidebar",
        "navbar",
        "nav-menu",
        "breadcrumb",
        "social-share",
        "share-buttons",
        "newsletter",
        "modal",
        "popup",
        "toc-sidebar",
    ]
    .iter()
    .any(|tok| meta.contains(tok))
}

fn find_landmark(
    dom: &Dom,
    start: usize,
    boilerplate: &[bool],
    pred: fn(&ElementData) -> bool,
) -> Option<usize> {
    let mut stack = vec![start];
    while let Some(id) = stack.pop() {
        if boilerplate[id] {
            continue;
        }
        if let Some(el) = dom.element(id)
            && pred(el)
        {
            return Some(id);
        }
        for &child in dom.nodes[id].children.iter().rev() {
            stack.push(child);
        }
    }
    None
}

fn find_single_article(dom: &Dom, start: usize, boilerplate: &[bool]) -> Option<usize> {
    let mut found: Option<usize> = None;
    let mut stack = vec![start];
    while let Some(id) = stack.pop() {
        if boilerplate[id] {
            continue;
        }
        if let Some(el) = dom.element(id)
            && el.tag == "article"
        {
            if found.is_some() {
                return None;
            }
            found = Some(id);
            continue;
        }
        for &child in dom.nodes[id].children.iter().rev() {
            stack.push(child);
        }
    }
    found
}

fn best_readability_candidate(dom: &Dom, body: usize, boilerplate: &[bool]) -> Option<usize> {
    let n = dom.nodes.len();
    let mut scores = vec![0.0_f64; n];
    let mut has_score = vec![false; n];

    // Collect block metrics iteratively.
    let mut order = Vec::new();
    let mut stack = vec![body];
    while let Some(id) = stack.pop() {
        if boilerplate[id] {
            continue;
        }
        order.push(id);
        for &child in dom.nodes[id].children.iter().rev() {
            stack.push(child);
        }
    }

    for &id in &order {
        let Some(el) = dom.element(id) else {
            continue;
        };
        if !matches!(el.tag.as_str(), "p" | "pre" | "td" | "li" | "blockquote") {
            continue;
        }
        let (chars, link_chars, commas) = direct_and_inline_stats(dom, id, boilerplate);
        if chars < 25 && el.tag != "pre" {
            continue;
        }
        let mut pts = 1.0 + (commas as f64) + ((chars / 100).min(3) as f64);
        if el.tag == "pre" {
            pts += 5.0;
        }
        let link_density = if chars > 0 { link_chars as f64 / chars as f64 } else { 0.0 };
        pts *= 1.0 - link_density.min(0.8);

        if let Some(parent) = nearest_container(dom, id, body) {
            if !has_score[parent] {
                scores[parent] = class_weight(dom.element(parent));
                has_score[parent] = true;
            }
            scores[parent] += pts;
            if let Some(grand) = nearest_container(dom, parent, body) {
                if !has_score[grand] {
                    scores[grand] = class_weight(dom.element(grand));
                    has_score[grand] = true;
                }
                scores[grand] += pts * 0.5;
            }
        }
    }

    let mut best: Option<(usize, f64)> = None;
    for (id, &scored) in has_score.iter().enumerate() {
        if !scored || id == body || boilerplate[id] {
            continue;
        }
        let (total_chars, link_chars, _) = subtree_text_stats(dom, id, boilerplate);
        let density = if total_chars > 0 { link_chars as f64 / total_chars as f64 } else { 1.0 };
        let final_score = scores[id] * (1.0 - density.min(0.85));
        if best.is_none_or(|(_, s)| final_score > s) {
            best = Some((id, final_score));
        }
    }
    best.filter(|(_, s)| *s > 0.0).map(|(id, _)| id)
}

fn nearest_container(dom: &Dom, mut id: usize, stop_at: usize) -> Option<usize> {
    while let Some(p) = dom.nodes[id].parent {
        if p == stop_at {
            return Some(stop_at);
        }
        if let Some(el) = dom.element(p)
            && matches!(el.tag.as_str(), "div" | "section" | "article" | "main" | "td")
        {
            return Some(p);
        }
        id = p;
    }
    None
}

fn class_weight(el: Option<&ElementData>) -> f64 {
    let Some(el) = el else { return 0.0 };
    let meta = format!(
        "{} {}",
        el.class.as_deref().unwrap_or_default(),
        el.id.as_deref().unwrap_or_default()
    )
    .to_ascii_lowercase();
    let mut weight = 0.0;
    for tok in ["article", "body", "content", "entry", "main", "markdown", "post", "docs"] {
        if meta.contains(tok) {
            weight += 25.0;
        }
    }
    for tok in ["comment", "meta", "footer", "header", "menu", "nav", "sidebar", "sponsor"] {
        if meta.contains(tok) {
            weight -= 25.0;
        }
    }
    weight
}

fn direct_and_inline_stats(dom: &Dom, start: usize, boilerplate: &[bool]) -> (usize, usize, usize) {
    subtree_text_stats(dom, start, boilerplate)
}

fn subtree_text_stats(dom: &Dom, start: usize, boilerplate: &[bool]) -> (usize, usize, usize) {
    let mut total_chars = 0_usize;
    let mut link_chars = 0_usize;
    let mut commas = 0_usize;
    let mut stack = vec![(start, false)];

    while let Some((id, in_link)) = stack.pop() {
        if boilerplate[id] {
            continue;
        }
        if let Some(t) = dom.text(id) {
            let trimmed_len = t.split_whitespace().map(|w| w.chars().count() + 1).sum::<usize>();
            total_chars = total_chars.saturating_add(trimmed_len);
            if in_link {
                link_chars = link_chars.saturating_add(trimmed_len);
            }
            commas = commas.saturating_add(t.bytes().filter(|&b| b == b',').count());
            continue;
        }
        let next_link = in_link || dom.element(id).is_some_and(|el| el.tag == "a");
        for &child in dom.nodes[id].children.iter().rev() {
            stack.push((child, next_link));
        }
    }

    (total_chars, link_chars, commas)
}

pub(crate) fn visible_char_count(dom: &Dom, start: usize, boilerplate: &[bool]) -> usize {
    subtree_text_stats(dom, start, boilerplate).0
}
