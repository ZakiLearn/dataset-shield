//! Native Rust PyO3 detection and redaction core for dataset-shield.

use pyo3::prelude::*;
use pyo3::types::PyDict;
use regex::{Regex, RegexSet};
use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

const SENSITIVE_KEY_TOKENS: &[&str] = &[
    "api_key", "apikey", "secret", "token", "password", "passwd",
];
const ID_NUMBER_KEY_TOKENS: &[&str] = &["nik", "ktp", "npwp"];

const VALID_NIK_PROVINCE_CODES: &[u8] = &[
    11, 12, 13, 14, 15, 16, 17, 18, 19, 21, 31, 32, 33, 34, 35, 36, 51, 52, 53, 61, 62, 63, 64, 65,
    71, 72, 73, 74, 75, 76, 81, 82, 91, 92, 93, 94, 95, 96,
];

#[derive(Clone, Copy)]
enum ValidatorKind {
    None,
    EmailNotGitSsh,
    CreditCardLuhn,
    RawNpwp,
    Nik,
    Ipv4Boundary,
    Phone,
}

struct RuleDef {
    name: &'static str,
    severity: &'static str,
    category: &'static str,
    placeholder: &'static str,
    pattern_src: &'static str,
    validator: ValidatorKind,
    digit_boundary: bool,
}

const RULE_DEFS: &[RuleDef] = &[
    RuleDef {
        name: "PRIVATE_KEY",
        severity: "high",
        category: "secret",
        placeholder: "[REDACTED_PRIVATE_KEY]",
        pattern_src: r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?:[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----)?",
        validator: ValidatorKind::None,
        digit_boundary: false,
    },
    RuleDef {
        name: "ANTHROPIC_KEY",
        severity: "high",
        category: "secret",
        placeholder: "[REDACTED_ANTHROPIC_KEY]",
        pattern_src: r"\bsk-ant-(?:api\d{2}-)?[A-Za-z0-9_-]{20,}\b",
        validator: ValidatorKind::None,
        digit_boundary: false,
    },
    RuleDef {
        name: "STRIPE_KEY",
        severity: "high",
        category: "secret",
        placeholder: "[REDACTED_STRIPE_KEY]",
        pattern_src: r"\bsk_live_[A-Za-z0-9]{16,}\b",
        validator: ValidatorKind::None,
        digit_boundary: false,
    },
    RuleDef {
        name: "GITHUB_PAT",
        severity: "high",
        category: "secret",
        placeholder: "[REDACTED_GITHUB_PAT]",
        pattern_src: r"\b(?:github_pat_[A-Za-z0-9_]{20,}|ghp_[A-Za-z0-9]{20,})\b",
        validator: ValidatorKind::None,
        digit_boundary: false,
    },
    RuleDef {
        name: "AWS_ACCESS_KEY",
        severity: "high",
        category: "secret",
        placeholder: "[REDACTED_AWS_ACCESS_KEY]",
        pattern_src: r"\bAKIA[0-9A-Z]{16}\b",
        validator: ValidatorKind::None,
        digit_boundary: false,
    },
    RuleDef {
        name: "OPENAI_KEY",
        severity: "high",
        category: "secret",
        placeholder: "[REDACTED_OPENAI_KEY]",
        pattern_src: r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b",
        validator: ValidatorKind::None,
        digit_boundary: false,
    },
    RuleDef {
        name: "GENERIC_JWT",
        severity: "high",
        category: "secret",
        placeholder: "[REDACTED_JWT]",
        pattern_src: r"\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{8,}\b",
        validator: ValidatorKind::None,
        digit_boundary: false,
    },
    RuleDef {
        name: "EMAIL",
        severity: "medium",
        category: "pii",
        placeholder: "[REDACTED_EMAIL]",
        pattern_src: r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
        validator: ValidatorKind::EmailNotGitSsh,
        digit_boundary: false,
    },
    RuleDef {
        name: "CREDIT_CARD",
        severity: "high",
        category: "pii",
        placeholder: "[REDACTED_CREDIT_CARD]",
        pattern_src: r"\b(?:\d[ -]?){12,18}\d\b",
        validator: ValidatorKind::CreditCardLuhn,
        digit_boundary: false,
    },
    RuleDef {
        name: "NPWP",
        severity: "high",
        category: "pii",
        placeholder: "[REDACTED_NPWP]",
        pattern_src: r"\b\d{2}\.\d{3}\.\d{3}\.\d-\d{3}\.\d{3}\b",
        validator: ValidatorKind::None,
        digit_boundary: false,
    },
    RuleDef {
        name: "NPWP",
        severity: "high",
        category: "pii",
        placeholder: "[REDACTED_NPWP]",
        pattern_src: r"\d{15,16}",
        validator: ValidatorKind::RawNpwp,
        digit_boundary: true,
    },
    RuleDef {
        name: "NIK",
        severity: "high",
        category: "pii",
        placeholder: "[REDACTED_NIK]",
        pattern_src: r"\d{16}",
        validator: ValidatorKind::Nik,
        digit_boundary: true,
    },
    RuleDef {
        name: "IPV4_INTERNAL",
        severity: "medium",
        category: "pii",
        placeholder: "[REDACTED_INTERNAL_IP]",
        pattern_src: r"(?:10(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}|172\.(?:1[6-9]|2\d|3[01])(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){2}|192\.168(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){2})",
        validator: ValidatorKind::Ipv4Boundary,
        digit_boundary: false,
    },
    RuleDef {
        name: "PHONE",
        severity: "medium",
        category: "pii",
        placeholder: "[REDACTED_PHONE]",
        pattern_src: r"(?:\+[1-9]\d{0,2}[\s.-]?(?:\(?\d{1,4}\)?[\s.-]?){1,4}\d{2,4}|08\d{2}[\s.-]?\d{3,4}[\s.-]?\d{3,5})",
        validator: ValidatorKind::Phone,
        digit_boundary: false,
    },
    RuleDef {
        name: "PROMPT_INJECTION",
        severity: "medium",
        category: "injection",
        placeholder: "[REDACTED_PROMPT_INJECTION]",
        pattern_src: r"(?i)\b(?:ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions|disregard\s+(?:the\s+|all\s+)?(?:system\s+prompt|previous\s+instructions)|forget\s+(?:all\s+)?(?:previous|prior)\s+instructions|override\s+(?:the\s+)?system\s+prompt)\b",
        validator: ValidatorKind::None,
        digit_boundary: false,
    },
    RuleDef {
        name: "ZERO_WIDTH_CHAR",
        severity: "low",
        category: "injection",
        placeholder: "",
        pattern_src: "[\u{200b}\u{200c}\u{200d}\u{feff}]+",
        validator: ValidatorKind::None,
        digit_boundary: false,
    },
];

static RULE_SET: LazyLock<RegexSet> = LazyLock::new(|| {
    RegexSet::new(RULE_DEFS.iter().map(|r| r.pattern_src)).expect("valid rule RegexSet")
});

static COMPILED_RULES: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    RULE_DEFS
        .iter()
        .map(|r| Regex::new(r.pattern_src).expect("valid rule Regex"))
        .collect()
});

static LIST_INDEX_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\[\d+\]").expect("valid list index regex"));

static REDACTED_PLACEHOLDER_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\[REDACTED_[A-Z0-9_]+\]$").expect("valid placeholder regex"));

static ZERO_WIDTH_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new("[\u{200b}\u{200c}\u{200d}\u{feff}]+").expect("valid zw regex"));

#[derive(Clone)]
struct Span<'a> {
    rule: &'static str,
    severity: &'static str,
    category: &'static str,
    start: usize,
    end: usize,
    text: &'a str,
    placeholder: &'static str,
}

fn extract_leaf_key(key_name: Option<&str>) -> String {
    let Some(raw) = key_name else {
        return String::new();
    };
    if raw.is_empty() {
        return String::new();
    }
    let leaf = raw.rsplit('.').next().unwrap_or(raw);
    LIST_INDEX_RE.replace_all(leaf, "").trim().to_lowercase()
}

fn is_sensitive_key(leaf: &str) -> bool {
    !leaf.is_empty() && SENSITIVE_KEY_TOKENS.iter().any(|t| leaf.contains(t))
}

fn is_npwp_key(leaf: &str) -> bool {
    !leaf.is_empty() && leaf.contains("npwp")
}

fn is_id_number_key(leaf: &str) -> bool {
    !leaf.is_empty() && ID_NUMBER_KEY_TOKENS.iter().any(|t| leaf.contains(t))
}

fn shannon_entropy(value: &str) -> f64 {
    if value.is_empty() {
        return 0.0;
    }
    let mut counts: HashMap<char, usize> = HashMap::new();
    let mut total: usize = 0;
    for ch in value.chars() {
        *counts.entry(ch).or_insert(0) += 1;
        total += 1;
    }
    let len_f = total as f64;
    let mut entropy = 0.0;
    for count in counts.values() {
        let p = (*count as f64) / len_f;
        entropy -= p * p.log2();
    }
    entropy
}

fn luhn_checksum_valid(digits: &[u8]) -> bool {
    let mut total: u32 = 0;
    for (idx, &b) in digits.iter().rev().enumerate() {
        let mut num = (b - b'0') as u32;
        if idx % 2 == 1 {
            num *= 2;
            if num > 9 {
                num -= 9;
            }
        }
        total += num;
    }
    total % 10 == 0
}

fn validate_luhn(match_text: &str, leaf_key: &str) -> bool {
    let mut digits = Vec::with_capacity(match_text.len());
    for b in match_text.bytes() {
        if b == b' ' || b == b'-' {
            continue;
        }
        if !b.is_ascii_digit() {
            return false;
        }
        digits.push(b);
    }
    if !(13..=19).contains(&digits.len()) {
        return false;
    }
    let first = digits[0];
    if !matches!(first, b'2' | b'3' | b'4' | b'5' | b'6') {
        return false;
    }
    if digits.iter().all(|&d| d == first) {
        return false;
    }
    let is_unformatted = digits.len() == match_text.len();
    if is_unformatted && (digits.len() == 15 || digits.len() == 16) && is_id_number_key(leaf_key) {
        return false;
    }
    luhn_checksum_valid(&digits)
}

fn month_max_days(month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => 29,
        _ => 0,
    }
}

fn validate_nik(match_text: &str) -> bool {
    let bytes = match_text.as_bytes();
    if bytes.len() != 16 || !bytes.iter().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let pp = (bytes[0] - b'0') * 10 + (bytes[1] - b'0');
    let kk = (bytes[2] - b'0') * 10 + (bytes[3] - b'0');
    let cc = (bytes[4] - b'0') * 10 + (bytes[5] - b'0');
    if !VALID_NIK_PROVINCE_CODES.contains(&pp) || kk == 0 || cc == 0 {
        return false;
    }
    let dd = (bytes[6] - b'0') * 10 + (bytes[7] - b'0');
    let mm = (bytes[8] - b'0') * 10 + (bytes[9] - b'0');
    if !(1..=12).contains(&mm) {
        return false;
    }
    let actual_day = if (1..=31).contains(&dd) {
        dd
    } else if (41..=71).contains(&dd) {
        dd - 40
    } else {
        return false;
    };
    if actual_day > month_max_days(mm) {
        return false;
    }
    &bytes[12..16] != b"0000"
}

fn validate_raw_npwp(match_text: &str, leaf_key: &str) -> bool {
    if !is_npwp_key(leaf_key) {
        return false;
    }
    let bytes = match_text.as_bytes();
    if !bytes.iter().all(|b| b.is_ascii_digit()) {
        return false;
    }
    match bytes.len() {
        15 => bytes.iter().any(|&b| b != b'0'),
        16 => validate_nik(match_text),
        _ => false,
    }
}

fn validate_phone(match_text: &str) -> bool {
    let digit_count = match_text.bytes().filter(|b| b.is_ascii_digit()).count();
    if match_text.starts_with('+') {
        (8..=15).contains(&digit_count)
    } else if match_text.starts_with("08") {
        (10..=13).contains(&digit_count)
    } else {
        false
    }
}

fn prev_char(text: &str, byte_idx: usize) -> Option<char> {
    if byte_idx == 0 {
        None
    } else {
        text[..byte_idx].chars().next_back()
    }
}

fn next_char(text: &str, byte_idx: usize) -> Option<char> {
    if byte_idx >= text.len() {
        None
    } else {
        text[byte_idx..].chars().next()
    }
}

fn is_git_ssh_suffix(tail: &str) -> bool {
    let Some(rest) = tail.strip_prefix(':') else {
        return false;
    };
    let Some(first) = rest.as_bytes().first() else {
        return false;
    };
    first.is_ascii_alphanumeric() || matches!(*first, b'_' | b'.' | b'/' | b'~' | b'-')
}

fn overlaps(start: usize, end: usize, spans: &[Span<'_>]) -> bool {
    spans.iter().any(|s| start < s.end && end > s.start)
}

fn scan_spans_bytes<'a>(
    text: &'a str,
    key_name: Option<&str>,
    ignored: &HashSet<String>,
    entropy_threshold: f64,
) -> Vec<Span<'a>> {
    if text.is_empty() {
        return Vec::new();
    }
    let leaf_key = extract_leaf_key(key_name);
    let mut spans: Vec<Span<'a>> = Vec::new();

    let set_matches = RULE_SET.matches(text);
    if set_matches.matched_any() {
        for (idx, rule) in RULE_DEFS.iter().enumerate() {
            if !set_matches.matched(idx) {
                continue;
            }
            if ignored.contains(rule.name) {
                continue;
            }
            for m in COMPILED_RULES[idx].find_iter(text) {
                let start = m.start();
                let end = m.end();
                if overlaps(start, end, &spans) {
                    continue;
                }
                if rule.digit_boundary {
                    if prev_char(text, start).is_some_and(|c| c.is_ascii_digit())
                        || next_char(text, end).is_some_and(|c| c.is_ascii_digit())
                    {
                        continue;
                    }
                }
                let matched_text = m.as_str();
                let valid = match rule.validator {
                    ValidatorKind::None => true,
                    ValidatorKind::EmailNotGitSsh => !is_git_ssh_suffix(&text[end..]),
                    ValidatorKind::CreditCardLuhn => validate_luhn(matched_text, &leaf_key),
                    ValidatorKind::RawNpwp => validate_raw_npwp(matched_text, &leaf_key),
                    ValidatorKind::Nik => validate_nik(matched_text),
                    ValidatorKind::Ipv4Boundary => {
                        let bad_prev = prev_char(text, start)
                            .is_some_and(|c| c.is_ascii_digit() || c == '.');
                        let bad_next = next_char(text, end)
                            .is_some_and(|c| c.is_ascii_digit() || c == '.');
                        !bad_prev && !bad_next
                    }
                    ValidatorKind::Phone => {
                        let bad_prev = prev_char(text, start)
                            .is_some_and(|c| c.is_alphanumeric() || c == '_' || c == '+');
                        let bad_next = next_char(text, end)
                            .is_some_and(|c| c.is_alphanumeric() || c == '_');
                        !bad_prev && !bad_next && validate_phone(matched_text)
                    }
                };
                if !valid {
                    continue;
                }
                spans.push(Span {
                    rule: rule.name,
                    severity: rule.severity,
                    category: rule.category,
                    start,
                    end,
                    text: matched_text,
                    placeholder: rule.placeholder,
                });
            }
        }
    }

    if !ignored.contains("HIGH_ENTROPY_SECRET")
        && is_sensitive_key(&leaf_key)
        && !spans.iter().any(|s| s.category == "secret" || s.category == "pii")
    {
        let stripped = text.trim();
        if stripped.chars().count() >= 16
            && !stripped.chars().any(|c| c.is_whitespace())
            && !REDACTED_PLACEHOLDER_RE.is_match(stripped)
            && shannon_entropy(stripped) >= entropy_threshold
        {
            if let Some(start) = text.find(stripped) {
                let end = start + stripped.len();
                if !overlaps(start, end, &spans) {
                    spans.push(Span {
                        rule: "HIGH_ENTROPY_SECRET",
                        severity: "medium",
                        category: "entropy",
                        start,
                        end,
                        text: stripped,
                        placeholder: "[REDACTED_HIGH_ENTROPY_SECRET]",
                    });
                }
            }
        }
    }

    spans.sort_by_key(|s| (s.start, s.end));
    spans
}

fn byte_to_char_offset(text: &str, byte_idx: usize) -> usize {
    if text.is_ascii() {
        byte_idx
    } else {
        text[..byte_idx].chars().count()
    }
}

fn build_ignored_set(ignored_rules: Option<Vec<String>>) -> HashSet<String> {
    match ignored_rules {
        Some(list) => list.into_iter().map(|s| s.to_uppercase()).collect(),
        None => HashSet::new(),
    }
}

#[pyfunction]
#[pyo3(signature = (text, key_name=None, ignored_rules=None, entropy_threshold=4.2))]
fn scan_text(
    text: &str,
    key_name: Option<&str>,
    ignored_rules: Option<Vec<String>>,
    entropy_threshold: f64,
) -> Vec<(String, String, String, usize, usize, String, String)> {
    let ignored = build_ignored_set(ignored_rules);
    let spans = scan_spans_bytes(text, key_name, &ignored, entropy_threshold);
    spans
        .into_iter()
        .map(|s| {
            let start_c = byte_to_char_offset(text, s.start);
            let end_c = byte_to_char_offset(text, s.end);
            (
                s.rule.to_string(),
                s.severity.to_string(),
                s.category.to_string(),
                start_c,
                end_c,
                s.text.to_string(),
                s.placeholder.to_string(),
            )
        })
        .collect()
}

#[pyfunction]
#[pyo3(signature = (text, key_name=None, ignored_rules=None, entropy_threshold=4.2, redact_injections=false))]
fn redact_text<'py>(
    py: Python<'py>,
    text: &str,
    key_name: Option<&str>,
    ignored_rules: Option<Vec<String>>,
    entropy_threshold: f64,
    redact_injections: bool,
) -> PyResult<(String, Bound<'py, PyDict>, Bound<'py, PyDict>)> {
    let ignored = build_ignored_set(ignored_rules);
    let spans = scan_spans_bytes(text, key_name, &ignored, entropy_threshold);
    let redacted_dict = PyDict::new(py);
    let flagged_dict = PyDict::new(py);

    if spans.is_empty() {
        return Ok((text.to_string(), redacted_dict, flagged_dict));
    }

    let mut out = String::with_capacity(text.len());
    let mut redacted_counts: HashMap<&'static str, usize> = HashMap::new();
    let mut flagged_counts: HashMap<&'static str, usize> = HashMap::new();
    let mut cursor = 0;

    for span in &spans {
        if span.start > cursor {
            out.push_str(&text[cursor..span.start]);
        }
        if span.rule == "ZERO_WIDTH_CHAR" {
            *redacted_counts.entry(span.rule).or_insert(0) += 1;
        } else if span.rule == "PROMPT_INJECTION" && !redact_injections {
            out.push_str(span.text);
            *flagged_counts.entry(span.rule).or_insert(0) += 1;
        } else {
            out.push_str(span.placeholder);
            *redacted_counts.entry(span.rule).or_insert(0) += 1;
        }
        cursor = span.end;
    }
    if cursor < text.len() {
        out.push_str(&text[cursor..]);
    }

    if ZERO_WIDTH_RE.is_match(&out) {
        let count = ZERO_WIDTH_RE.find_iter(&out).count();
        if count > 0 {
            out = ZERO_WIDTH_RE.replace_all(&out, "").into_owned();
            *redacted_counts.entry("ZERO_WIDTH_CHAR").or_insert(0) += count;
        }
    }

    for (k, v) in redacted_counts {
        redacted_dict.set_item(k, v)?;
    }
    for (k, v) in flagged_counts {
        flagged_dict.set_item(k, v)?;
    }

    Ok((out, redacted_dict, flagged_dict))
}

#[pymodule]
fn dataset_shield_native(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(scan_text, m)?)?;
    m.add_function(wrap_pyfunction!(redact_text, m)?)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_nik_province_validation() {
        assert!(validate_nik("3271011203990001"));
        assert!(validate_nik("3174055508950002"));
        assert!(!validate_nik("4111111111111112"));
        assert!(!validate_nik("0071011203990001"));
    }

    #[test]
    fn test_email_excludes_git_ssh() {
        let ignored = HashSet::new();
        assert!(scan_spans_bytes("git@github.com:org/repo.git", None, &ignored, 4.2).is_empty());
        let hits = scan_spans_bytes("alice@example.com: hi", None, &ignored, 4.2);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].rule, "EMAIL");
    }

    #[test]
    fn test_unicode_char_offsets() {
        let text = "héllo \u{200b}world";
        let ignored = HashSet::new();
        let spans = scan_spans_bytes(text, None, &ignored, 4.2);
        assert_eq!(spans.len(), 1);
        assert_eq!(byte_to_char_offset(text, spans[0].start), 6);
        assert_eq!(byte_to_char_offset(text, spans[0].end), 7);
    }
}
