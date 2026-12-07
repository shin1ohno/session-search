//! Chief of Staff worker session classifier (Wave 0 C-NAME / C-WORKER contract).
use crate::util;
use ccs_pytext::json::Value;
use regex::Regex;
use std::sync::OnceLock;

pub const CWD_SEGMENT: &str = "/.local/state/chief-of-staff/";
const OPENER_PATTERN: &str =
    r"^You are the [A-Za-z -]{0,40}(?:worker|reviewer) for (?:task [0-9a-f]{16}\b|Chief of Staff)";
const NAME_PATTERN: &str =
    r"^cos-(?:[a-z][a-z0-9]*(?:-[a-z0-9]+)*-)?([0-9a-f]{8}|[0-9a-f]{16})-([1-9][0-9]{0,2})$";

fn opener_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(OPENER_PATTERN).expect("valid C-WORKER P2 regex"))
}

fn name_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(NAME_PATTERN).expect("valid C-NAME P3 regex"))
}

fn string_lossy(value: &Value) -> Option<String> {
    match value {
        Value::String(points) => Some(
            points
                .iter()
                .map(|&c| char::from_u32(c).unwrap_or(char::REPLACEMENT_CHARACTER))
                .collect(),
        ),
        _ => None,
    }
}

/// Return true when any C-WORKER predicate (P1, P2, P3) holds.
pub fn is_worker(cwd_candidates: &[&str], first_user: Option<&str>, titles: &[&str]) -> bool {
    if cwd_candidates.iter().any(|cwd| cwd.contains(CWD_SEGMENT)) {
        return true;
    }
    if let Some(first) = first_user {
        if opener_re().is_match(ccs_pytext::lstrip(first)) {
            return true;
        }
    }
    let name = name_re();
    titles.iter().any(|title| name.is_match(title))
}

/// Classify a `/search` server row (P1 on `cwd`/`resume_cwd`, P2/P3 on `title`).
pub fn row_is_worker(row: &Value) -> bool {
    if !matches!(row, Value::Object(_)) {
        return false;
    }
    let mut cwd_candidates = Vec::new();
    for key in ["cwd", "resume_cwd"] {
        if let Some(value) = string_lossy(util::get(row, key)) {
            cwd_candidates.push(value);
        }
    }
    let title = string_lossy(util::get(row, "title"));
    let cwds: Vec<&str> = cwd_candidates.iter().map(String::as_str).collect();
    let titles: Vec<&str> = title.as_deref().into_iter().collect();
    is_worker(&cwds, title.as_deref(), &titles)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ccs_pytext::json;

    const VECTORS_JSON: &str = include_str!("../../../tests/fixtures/cos_worker_vectors.json");

    fn string_list(value: &Value) -> Vec<String> {
        let Value::Array(items) = value else {
            panic!("expected JSON array");
        };
        items
            .iter()
            .map(|item| util::text(item).expect("expected string element"))
            .collect()
    }

    fn bool_field(value: &Value, key: &str) -> bool {
        match util::get(value, key) {
            Value::Bool(b) => *b,
            other => panic!("expected bool for {key}, got {other:?}"),
        }
    }

    #[test]
    fn shared_predicate_vectors() {
        let root = json::from_str(VECTORS_JSON).expect("valid vectors JSON");
        let Value::Array(cases) = util::get(&root, "predicate") else {
            panic!("missing predicate vectors");
        };
        assert!(cases.len() >= 30);
        for case in cases {
            let id = util::text(util::get(case, "id")).expect("vector id");
            let cwds = string_list(util::get(case, "cwd_candidates"));
            let cwd_refs: Vec<&str> = cwds.iter().map(String::as_str).collect();
            let first_user = match util::get(case, "first_user") {
                Value::Null => None,
                v => Some(util::text(v).expect("first_user string")),
            };
            let titles = string_list(util::get(case, "titles"));
            let title_refs: Vec<&str> = titles.iter().map(String::as_str).collect();
            let expected = bool_field(case, "expected");
            assert_eq!(
                is_worker(&cwd_refs, first_user.as_deref(), &title_refs),
                expected,
                "predicate vector {id}"
            );
        }
    }

    #[test]
    fn shared_server_row_vectors() {
        let root = json::from_str(VECTORS_JSON).expect("valid vectors JSON");
        let Value::Array(cases) = util::get(&root, "server_row") else {
            panic!("missing server_row vectors");
        };
        assert!(cases.len() >= 10);
        for case in cases {
            let id = util::text(util::get(case, "id")).expect("vector id");
            let row = util::get(case, "row");
            let expected = bool_field(case, "expected");
            assert_eq!(row_is_worker(row), expected, "server_row vector {id}");
        }
    }
}
