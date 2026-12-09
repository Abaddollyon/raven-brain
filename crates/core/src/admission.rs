//! Deterministic, zero-LLM ingest admission filter for vault pages and facts.
//!
//! Scores incoming memory writes on information density, boilerplate/ephemeral
//! chatter detection, character/token entropy, duplicate overlap, and
//! provenance. Explicit `force: true` saves are always admitted.

use crate::config::AdmissionConfig;
use crate::types::{AdmissionMode, AdmissionVerdict, PageKind, TaintLevel};
use std::collections::HashSet;

const BOILERPLATE_EXACT: &[&str] = &[
    "ok",
    "okay",
    "yes",
    "no",
    "yep",
    "nope",
    "sure",
    "thanks",
    "thank you",
    "thx",
    "ty",
    "lol",
    "lmao",
    "haha",
    "cool",
    "nice",
    "great",
    "awesome",
    "done",
    "got it",
    "sounds good",
    "looks good",
    "lgtm",
    "test",
    "testing",
    "hello",
    "hi",
    "hey",
    "ping",
    "pong",
    "wip",
    "tbd",
    "todo",
    "n/a",
    "none",
    "null",
    "...",
];

const EPHEMERAL_PREFIXES: &[&str] = &[
    "working on it",
    "checking now",
    "looking into",
    "loading",
    "please wait",
    "one moment",
    "just a second",
    "hang on",
    "let me check",
    "running now",
    "in progress",
    "started task",
];

/// Tokenize normalized alphanumeric terms (`len >= 2`) for similarity & density checks.
pub fn normalized_token_set(text: &str) -> HashSet<String> {
    text.split(|c: char| !c.is_alphanumeric() && c != '_')
        .map(|t| t.trim().to_ascii_lowercase())
        .filter(|t| t.len() >= 2)
        .collect()
}

/// Jaccard similarity in `[0.0, 1.0]` over normalized token sets.
pub fn token_jaccard(a: &HashSet<String>, b: &HashSet<String>) -> f64 {
    if a.is_empty() && b.is_empty() {
        return 1.0;
    }
    if a.is_empty() || b.is_empty() {
        return 0.0;
    }
    let inter = a.intersection(b).count() as f64;
    let union = a.union(b).count() as f64;
    if union == 0.0 { 0.0 } else { inter / union }
}

fn is_boilerplate_text(text: &str) -> bool {
    let norm = text
        .trim()
        .trim_matches(|c: char| c.is_ascii_punctuation() || c.is_whitespace())
        .to_ascii_lowercase();
    if norm.is_empty() {
        return true;
    }
    if BOILERPLATE_EXACT.contains(&norm.as_str()) {
        return true;
    }
    EPHEMERAL_PREFIXES
        .iter()
        .any(|p| norm == *p || norm.starts_with(&format!("{p} ")))
}

fn unique_char_ratio(text: &str) -> f64 {
    let chars: Vec<char> = text.chars().filter(|c| !c.is_whitespace()).collect();
    if chars.is_empty() {
        return 0.0;
    }
    let uniq: HashSet<char> = chars.iter().copied().collect();
    (uniq.len() as f64) / (chars.len().min(32) as f64)
}

fn is_repetitive_spam(text: &str) -> bool {
    let non_ws: Vec<char> = text.chars().filter(|c| !c.is_whitespace()).collect();
    if non_ws.len() < 6 {
        return false;
    }
    // High repetition of a single char (`aaaaaaaa`, `........`) or tiny char alphabet.
    let uniq: HashSet<char> = non_ws.iter().copied().collect();
    if uniq.len() <= 2 {
        return true;
    }
    let words: Vec<&str> = text.split_whitespace().collect();
    if words.len() >= 6 {
        let uniq_words: HashSet<String> = words.iter().map(|w| w.to_ascii_lowercase()).collect();
        if (uniq_words.len() as f64) / (words.len() as f64) < 0.25 {
            return true;
        }
    }
    false
}

/// Evaluate a candidate structured fact `(subject, predicate, object, rationale)`.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_fact(
    subject: &str,
    predicate: &str,
    object: &str,
    rationale: &str,
    taint: TaintLevel,
    pinned: bool,
    near_duplicate: bool,
    cfg: &AdmissionConfig,
    override_mode: Option<AdmissionMode>,
    force: bool,
) -> AdmissionVerdict {
    let mode = override_mode.unwrap_or(cfg.mode);
    if force {
        return AdmissionVerdict {
            admitted: true,
            score: 1.0,
            mode,
            reasons: vec!["forced".into()],
        };
    }
    if mode == AdmissionMode::Off {
        return AdmissionVerdict {
            admitted: true,
            score: 1.0,
            mode,
            reasons: Vec::new(),
        };
    }

    let combined = format!("{subject} {predicate} {object} {rationale}");
    let tokens = normalized_token_set(&combined);
    let mut score = 0.65_f64;
    let mut reasons = Vec::new();

    if is_boilerplate_text(object) || is_boilerplate_text(&combined) {
        score -= 0.55;
        reasons.push("boilerplate_or_ephemeral_chatter".into());
    }
    if is_repetitive_spam(object) || is_repetitive_spam(&combined) {
        score -= 0.55;
        reasons.push("low_entropy_repetition".into());
    }
    if tokens.len() < 3 {
        score -= 0.25;
        reasons.push("too_few_meaningful_tokens".into());
    } else if tokens.len() >= 6 {
        score += 0.15;
    }
    if !rationale.trim().is_empty() {
        score += 0.10;
    }
    if unique_char_ratio(&combined) < 0.25 && combined.len() >= 12 {
        score -= 0.20;
        reasons.push("low_char_diversity".into());
    }
    if near_duplicate {
        score -= 0.45;
        reasons.push("near_duplicate_fact".into());
    }
    if pinned {
        score += 0.20;
    }
    if matches!(taint, TaintLevel::Untrusted) && reasons.iter().any(|r| r != "near_duplicate_fact")
    {
        score -= 0.10;
    }

    let score = score.clamp(0.0, 1.0);
    let threshold = cfg.min_score.clamp(0.0, 1.0);
    let admitted = score >= threshold;
    AdmissionVerdict {
        admitted,
        score,
        mode,
        reasons,
    }
}

/// Evaluate a candidate vault page `(title, body, kind)`.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_page(
    title: &str,
    body: &str,
    kind: PageKind,
    taint: TaintLevel,
    pinned: bool,
    near_duplicate: bool,
    cfg: &AdmissionConfig,
    override_mode: Option<AdmissionMode>,
    force: bool,
) -> AdmissionVerdict {
    let mode = override_mode.unwrap_or(cfg.mode);
    if force {
        return AdmissionVerdict {
            admitted: true,
            score: 1.0,
            mode,
            reasons: vec!["forced".into()],
        };
    }
    if mode == AdmissionMode::Off {
        return AdmissionVerdict {
            admitted: true,
            score: 1.0,
            mode,
            reasons: Vec::new(),
        };
    }

    let body_trimmed = body.trim();
    let combined = format!("{title}\n{body_trimmed}");
    let tokens = normalized_token_set(&combined);
    let mut score = 0.60_f64;
    let mut reasons = Vec::new();

    if body_trimmed.is_empty() || is_boilerplate_text(body_trimmed) {
        score -= 0.50;
        reasons.push("boilerplate_or_empty_body".into());
    }
    if is_repetitive_spam(body_trimmed) {
        score -= 0.55;
        reasons.push("low_entropy_repetition".into());
    }
    if body_trimmed.chars().count() < 24 && tokens.len() < 4 {
        score -= 0.25;
        reasons.push("low_information_density".into());
    } else if tokens.len() >= 12 {
        score += 0.20;
    } else if tokens.len() >= 6 {
        score += 0.10;
    }
    if matches!(kind, PageKind::Decision) {
        score += 0.15;
    }
    if pinned {
        score += 0.20;
    }
    if near_duplicate {
        score -= 0.45;
        reasons.push("near_duplicate_page".into());
    }
    if matches!(taint, TaintLevel::Untrusted) && !reasons.is_empty() {
        score -= 0.10;
    }

    let score = score.clamp(0.0, 1.0);
    let threshold = cfg.min_score.clamp(0.0, 1.0);
    let admitted = score >= threshold;
    AdmissionVerdict {
        admitted,
        score,
        mode,
        reasons,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_boilerplate_and_spam_in_enforce_mode_but_honors_force() {
        let cfg = AdmissionConfig {
            mode: AdmissionMode::Enforce,
            min_score: 0.35,
        };
        let noise = evaluate_fact(
            "chat",
            "said",
            "ok",
            "",
            TaintLevel::Untrusted,
            false,
            false,
            &cfg,
            None,
            false,
        );
        assert!(!noise.admitted);
        assert!(noise.score < 0.35);

        let spam = evaluate_page(
            "test",
            "aaaaaaaaaaaaaaaaaaaaaaaaaa",
            PageKind::Note,
            TaintLevel::Untrusted,
            false,
            false,
            &cfg,
            None,
            false,
        );
        assert!(!spam.admitted);

        let forced = evaluate_fact(
            "chat",
            "said",
            "ok",
            "",
            TaintLevel::User,
            false,
            false,
            &cfg,
            None,
            true,
        );
        assert!(forced.admitted);
        assert_eq!(forced.score, 1.0);
    }

    #[test]
    fn admits_high_signal_decisions_and_facts() {
        let cfg = AdmissionConfig {
            mode: AdmissionMode::Enforce,
            min_score: 0.35,
        };
        let good = evaluate_fact(
            "raven-brain",
            "freshness_half_life",
            "14 days exponential decay with pinned exemption",
            "Balances recency with evergreen architectural decisions",
            TaintLevel::User,
            false,
            false,
            &cfg,
            None,
            false,
        );
        assert!(good.admitted);
        assert!(good.score >= 0.80);
    }
}
