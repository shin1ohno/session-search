//! Local transcript extraction, retaining only human-readable conversation text.
use crate::errors::Result;
use crate::{codex, session_codex, util};
use ccs_pytext::json::{self, Value};
use std::collections::VecDeque;
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;
use util::{get, is, number, object, string, text};

const LEADING_TAGS: &[&str] = &[
    "system-reminder",
    "command-name",
    "command-message",
    "command-args",
    "local-command-stdout",
    "local-command-stderr",
    "task-notification",
    "bash-stdout",
    "bash-stderr",
];
pub fn strip_leading_blocks(mut value: &str) -> String {
    loop {
        let start = ccs_pytext::lstrip(value);
        let mut removed = false;
        for tag in LEADING_TAGS {
            if let Some(body) = start.strip_prefix(&format!("<{tag}>")) {
                let close = format!("</{tag}>");
                if let Some(end) = body.find(&close) {
                    value = ccs_pytext::lstrip(&body[end + close.len()..]);
                    removed = true;
                    break;
                }
            }
        }
        if !removed {
            return ccs_pytext::strip(value).to_owned();
        }
    }
}
/// UTF-8 display view. Use record_text_points for exact Python/JSON strings.
pub fn record_text(rec: &Value) -> String {
    display_points(&record_text_points(rec))
}
fn points(value: &Value) -> Option<&[u32]> {
    match value {
        Value::String(value) => Some(value),
        _ => None,
    }
}
fn display_points(value: &[u32]) -> String {
    value
        .iter()
        .map(|&c| char::from_u32(c).unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect()
}
pub fn strip_leading_points(mut value: &[u32]) -> Vec<u32> {
    loop {
        let start = ccs_pytext::lstrip_points(value);
        let mut removed = false;
        for tag in LEADING_TAGS {
            let open: Vec<_> = format!("<{tag}>").chars().map(u32::from).collect();
            let close: Vec<_> = format!("</{tag}>").chars().map(u32::from).collect();
            if let Some(body) = start.strip_prefix(open.as_slice()) {
                if let Some(end) = body.windows(close.len()).position(|s| s == close) {
                    value = ccs_pytext::lstrip_points(&body[end + close.len()..]);
                    removed = true;
                    break;
                }
            }
        }
        if !removed {
            return ccs_pytext::strip_points(value).to_vec();
        }
    }
}
/// Exact Python text, including lone surrogates that a Rust String cannot hold.
pub fn record_text_points(rec: &Value) -> Vec<u32> {
    if !["user", "assistant"]
        .iter()
        .any(|s| is(get(rec, "type"), s))
        || get(rec, "isMeta") == &Value::Bool(true)
        || get(rec, "isCompactSummary") == &Value::Bool(true)
    {
        return Vec::new();
    }
    let content = get(get(rec, "message"), "content");
    let parts = match content {
        Value::String(_) => points(content).into_iter().collect::<Vec<_>>(),
        Value::Array(blocks) => blocks
            .iter()
            .filter(|b| is(get(b, "type"), "text"))
            .filter_map(|b| points(get(b, "text")))
            .collect(),
        _ => vec![],
    };
    strip_leading_points(
        &parts
            .iter()
            .map(|s| strip_leading_points(s))
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(&[u32::from('\n')][..]),
    )
}
pub fn loads_strict(s: &str) -> Result<Value> {
    match json::from_str_strict(s) {
        Ok(value) => return Ok(value),
        Err(json::Error::Depth) => {}
        Err(_) => return Err(util::invalid("invalid or duplicate-key JSON")),
    }
    // A materialization bound must not change whether local text can be read.
    let parsed = json::parse_bounded(&s.chars().map(u32::from).collect::<Vec<_>>(), usize::MAX)
        .map_err(|_| util::invalid("invalid JSON"))?;
    let rejected = if parsed.flags.duplicate {
        Some("duplicate-key JSON")
    } else if parsed.flags.big_int {
        Some("JSON integer exceeds Python digit limit")
    } else {
        None
    };
    if let Some(reason) = rejected {
        // This value is deeper than the first pass allows; a normal drop
        // would recurse once per level on the worker's 2 MiB stack.
        if let Some(value) = parsed.value {
            discard_record(value);
        }
        return Err(util::invalid(reason));
    }
    parsed
        .value
        .ok_or_else(|| util::invalid("JSON nesting cannot be materialized"))
}

// Local readers deliberately materialize beyond Python's recursion limit (D10).
// Release consumed records iteratively, including on skipped-record paths, so
// a worker thread's smaller stack does not change that reading behavior.
fn discard_record(value: Value) {
    let mut pending = vec![value];
    while let Some(value) = pending.pop() {
        match value {
            Value::Array(values) => pending.extend(values),
            Value::Object(fields) => pending.extend(fields.into_iter().map(|(_, value)| value)),
            _ => {}
        }
    }
}

/// The top-level string fields scan_records_points reads from a Claude record.
const CLAUDE_STRINGS: [&str; 8] = [
    "type",
    "cwd",
    "entrypoint",
    "relocatedCwd",
    "customTitle",
    "aiTitle",
    "summary",
    "agentName",
];

/// A Claude record reduced to what scan_records_points and
/// record_text_points read: the string fields above, `isMeta` and
/// `isCompactSummary` when they are `true`, and the `type` and `text`
/// strings of `message.content`. Large tool payloads are validated but
/// never built. A line a strict load rejects, or one that is not an
/// object, gives None, as both are skipped.
fn project_claude(text: &str) -> Option<Value> {
    use json::scan::Reader;
    let mut r = Reader::new(text);
    let mut fields = Vec::new();
    let object = r
        .object(|key, r| {
            if CLAUDE_STRINGS.iter().any(|name| key.eq_str(name)) {
                if let Some(s) = r.string()? {
                    fields.push((key.points(), Value::String(s.points())));
                }
            } else if key.eq_str("isMeta") || key.eq_str("isCompactSummary") {
                if r.is_true()? {
                    fields.push((key.points(), Value::Bool(true)));
                }
            } else if key.eq_str("message") {
                let mut message = Vec::new();
                if r.object(|key, r| {
                    if !key.eq_str("content") {
                        return Ok(());
                    }
                    if let Some(s) = r.string()? {
                        message.push((key.points(), Value::String(s.points())));
                        return Ok(());
                    }
                    let mut blocks = Vec::new();
                    if r.array(|r| {
                        let mut block = Vec::new();
                        r.object(|key, r| {
                            if key.eq_str("type") || key.eq_str("text") {
                                if let Some(s) = r.string()? {
                                    block.push((key.points(), Value::String(s.points())));
                                }
                            }
                            Ok(())
                        })?;
                        if !block.is_empty() {
                            blocks.push(Value::Object(block));
                        }
                        Ok(())
                    })? {
                        message.push((key.points(), Value::Array(blocks)));
                    }
                    Ok(())
                })? {
                    fields.push((key.points(), Value::Object(message)));
                }
            }
            Ok(())
        })
        .ok()?;
    if !object {
        return None;
    }
    r.finish().ok()?;
    Some(Value::Object(fields))
}

/// How a Codex rollout line is read.
enum CodexLine {
    /// A strict load rejects it, or it is not an object: skipped, as before.
    Skip,
    /// The record reduced to what IndexState::accept and
    /// session_codex::normalize_with_context read.
    Record(Value),
    /// A tombstone, which normalize returns whole: read with a strict load.
    Full,
}

/// Key of the field that carries an unpaired surrogate into a reduced
/// record. normalize hashes a record without a string id through a JSON
/// writer that fails on unpaired surrogates, so a record must keep one when
/// its original had one anywhere, including in a skipped payload.
const LONE_SURROGATE_MARK: &str = "ccs-reduced-lone-surrogate";

/// A string or scalar at the cursor as parsed; an array or object as an
/// empty or one-element stand-in with the same truthiness. Fields read with
/// util::truthy, session_codex's python_equal or an "is a non-empty string"
/// test cannot tell the difference: a container never equals the string or
/// null session id.
fn scalar_or_stand_in(r: &mut json::scan::Reader<'_>) -> std::result::Result<Value, json::Error> {
    if let Some(s) = r.string()? {
        return Ok(Value::String(s.points()));
    }
    if let Some(raw) = r.scalar()? {
        return Ok(match raw {
            "null" => Value::Null,
            "true" => Value::Bool(true),
            "false" => Value::Bool(false),
            n => Value::Number(n.to_owned()),
        });
    }
    let mut nonempty = false;
    if r.array(|_| {
        nonempty = true;
        Ok(())
    })? {
        return Ok(Value::Array(if nonempty {
            vec![Value::Null]
        } else {
            vec![]
        }));
    }
    if r.object(|_, _| {
        nonempty = true;
        Ok(())
    })? {
        return Ok(Value::Object(if nonempty {
            vec![(Vec::new(), Value::Null)]
        } else {
            vec![]
        }));
    }
    Err(json::Error::Syntax)
}

/// A Codex record reduced to the fields IndexState::accept and
/// normalize_with_context read:
/// - top level: `type` (a string), `ordinal` (a number);
/// - payload: `type`, `role` and `channel` strings; `id`, `thread_id`,
///   `forked_from_id` and `cwd` as scalars or stand-ins; the start ordinals,
///   whose presence matters; the keys of an object `source` that name a
///   subagent, or a string `source`; and `content` as a string or the type
///   and text strings of its blocks.
///
/// Tool arguments and outputs are dropped. normalize writes them into
/// tool_use and tool_result blocks, which the scan never reads, and the
/// writer cannot fail on parsed values.
fn project_codex(text: &str) -> CodexLine {
    let mut r = json::scan::Reader::new(text);
    let mut fields = Vec::new();
    let mut tombstone = false;
    let read = r.object(|key, r| {
        if key.eq_str("type") {
            if let Some(s) = r.string()? {
                tombstone = s.eq_str("session-search-tombstone");
                fields.push((key.points(), Value::String(s.points())));
            }
        } else if key.eq_str("ordinal") {
            // Only a number is read (session_codex nonnegative_integer).
            fields.push((key.points(), scalar_or_stand_in(r)?));
        } else if key.eq_str("payload") {
            let mut payload = Vec::new();
            if r.object(|key, r| {
                if ["type", "role", "channel"]
                    .iter()
                    .any(|name| key.eq_str(name))
                {
                    if let Some(s) = r.string()? {
                        payload.push((key.points(), Value::String(s.points())));
                    }
                } else if [
                    "id",
                    "thread_id",
                    "forked_from_id",
                    "cwd",
                    // Presence selects the key; only a number is read.
                    "ccs_index_start_ordinal",
                    "subagent_history_start_ordinal",
                ]
                .iter()
                .any(|name| key.eq_str(name))
                {
                    payload.push((key.points(), scalar_or_stand_in(r)?));
                } else if key.eq_str("source") {
                    if let Some(s) = r.string()? {
                        payload.push((key.points(), Value::String(s.points())));
                    } else {
                        let mut names = Vec::new();
                        if r.object(|key, _| {
                            if key.eq_str("subagent") || key.eq_str("subAgent") {
                                names.push((key.points(), Value::Null));
                            }
                            Ok(())
                        })? {
                            payload.push((key.points(), Value::Object(names)));
                        }
                    }
                } else if key.eq_str("content") {
                    if let Some(s) = r.string()? {
                        payload.push((key.points(), Value::String(s.points())));
                        return Ok(());
                    }
                    let mut blocks = Vec::new();
                    if r.array(|r| {
                        let mut block = Vec::new();
                        r.object(|key, r| {
                            if key.eq_str("type") || key.eq_str("text") {
                                if let Some(s) = r.string()? {
                                    block.push((key.points(), Value::String(s.points())));
                                }
                            }
                            Ok(())
                        })?;
                        if !block.is_empty() {
                            blocks.push(Value::Object(block));
                        }
                        Ok(())
                    })? {
                        payload.push((key.points(), Value::Array(blocks)));
                    }
                }
                Ok(())
            })? {
                fields.push((key.points(), Value::Object(payload)));
            }
        }
        Ok(())
    });
    let lone = r.saw_lone_surrogate();
    match read.and_then(|object| r.finish().map(|_| object)) {
        Ok(true) if tombstone => CodexLine::Full,
        Ok(true) => {
            if lone {
                fields.push((
                    LONE_SURROGATE_MARK.chars().map(u32::from).collect(),
                    Value::String(vec![0xd800]),
                ));
            }
            CodexLine::Record(Value::Object(fields))
        }
        _ => CodexLine::Skip,
    }
}

/// What one Codex line changes: None for a skipped line, else whether
/// IndexState accepts it, the index state afterwards, and, when accepted,
/// whether normalize fails and otherwise what the scan can observe of the
/// normalized record plus whether its cwd is carried forward.
#[cfg(any(test, debug_assertions))]
type CodexOutcome = Option<(
    bool,
    Value,
    Option<std::result::Result<((Vec<Option<Vec<u32>>>, Vec<u32>), bool), ()>>,
)>;

#[cfg(any(test, debug_assertions))]
fn codex_outcome(
    rec: Option<&Value>,
    index: &session_codex::IndexState,
    position: usize,
    entrypoint: &Value,
    cwd: &Value,
) -> CodexOutcome {
    let rec = rec?;
    let mut index = index.clone();
    let accepted = index.accept(rec);
    let normal = accepted.then(|| {
        session_codex::normalize_with_context(rec, position, entrypoint, cwd)
            .map(|normal| {
                let seen = (observe(&normal), util::truthy(get(&normal, "cwd")));
                discard_record(normal);
                seen
            })
            .map_err(|_| ())
    });
    Some((accepted, index.state, normal))
}

/// Debug builds check every reduced Codex line against a strict load. The
/// message carries no transcript text.
#[cfg(debug_assertions)]
fn check_codex(
    text: &str,
    projected: Option<&Value>,
    index: &session_codex::IndexState,
    position: usize,
    entrypoint: &Value,
    cwd: &Value,
) {
    let reference = loads_strict(text)
        .ok()
        .filter(|v| matches!(v, Value::Object(_)));
    let same = codex_outcome(reference.as_ref(), index, position, entrypoint, cwd)
        == codex_outcome(projected, index, position, entrypoint, cwd);
    if let Some(value) = reference {
        discard_record(value);
    }
    assert!(
        same,
        "Codex record projection differs from a strict load ({} bytes)",
        text.len()
    );
}

/// Everything scan_records_points can observe of one record.
#[cfg(any(test, debug_assertions))]
fn observe(rec: &Value) -> (Vec<Option<Vec<u32>>>, Vec<u32>) {
    (
        CLAUDE_STRINGS
            .iter()
            .map(|name| points(get(rec, name)).map(<[u32]>::to_vec))
            .collect(),
        record_text_points(rec),
    )
}

/// Debug builds, which the differential oracles run, check every projected
/// line against a strict load. The message carries no transcript text.
#[cfg(debug_assertions)]
fn check_projection(text: &str, projected: &Option<Value>) {
    let reference = loads_strict(text)
        .ok()
        .filter(|v| matches!(v, Value::Object(_)));
    let same = projected.as_ref().map(observe) == reference.as_ref().map(observe);
    if let Some(value) = reference {
        discard_record(value);
    }
    assert!(
        same,
        "Claude record projection differs from a strict load ({} bytes)",
        text.len()
    );
}

/// Records for scan_records_points only. Claude records are reduced to the
/// fields it reads. Codex records are normalized from reduced records, so
/// their timestamp, version, gitBranch, uuid, message.id and tool blocks
/// are not the transcript's.
pub(crate) struct Records {
    reader: Option<BufReader<fs::File>>,
    line: Vec<u8>,
    index: Option<session_codex::IndexState>,
    position: usize,
    entrypoint: Value,
    cwd: Value,
    failure: Option<crate::errors::Error>,
}
pub(crate) fn iter_records(path: &Path) -> Records {
    let native = codex::is_path(path);
    let root = if native {
        codex::sessions_dir()
    } else {
        util::projects_dir()
    };
    Records {
        reader: util::open_regular(path, Some(&root))
            .ok()
            .map(|file| BufReader::with_capacity(1 << 20, file)),
        line: Vec::new(),
        index: if native {
            Some(session_codex::IndexState::new(
                codex::rollout_id(path).map(string).unwrap_or(Value::Null),
                None,
            ))
        } else {
            None
        },
        position: 0,
        entrypoint: Value::Null,
        cwd: Value::Null,
        failure: None,
    }
}
impl Iterator for Records {
    type Item = Value;
    fn next(&mut self) -> Option<Value> {
        loop {
            let reader = self.reader.as_mut()?;
            self.line.clear();
            if reader.read_until(b'\n', &mut self.line).is_err() || !self.line.ends_with(b"\n") {
                self.reader = None;
                return None;
            }
            let position = self.position;
            self.position += 1;
            // Valid UTF-8 decodes to itself; only invalid bytes need replacing.
            let text = match std::str::from_utf8(&self.line) {
                Ok(text) => std::borrow::Cow::Borrowed(text),
                Err(_) => std::borrow::Cow::Owned(ccs_pytext::decode_replace(&self.line)),
            };
            if self.index.is_none() {
                let projected = project_claude(&text);
                #[cfg(debug_assertions)]
                check_projection(&text, &projected);
                match projected {
                    Some(rec) => return Some(rec),
                    None => continue,
                }
            }
            let mut rec = match project_codex(&text) {
                CodexLine::Record(rec) => rec,
                CodexLine::Full => match loads_strict(&text) {
                    Ok(rec @ Value::Object(_)) => rec,
                    Ok(other) => {
                        discard_record(other);
                        continue;
                    }
                    Err(_) => continue,
                },
                CodexLine::Skip => {
                    #[cfg(debug_assertions)]
                    if let Some(index) = self.index.as_ref() {
                        check_codex(&text, None, index, position, &self.entrypoint, &self.cwd);
                    }
                    continue;
                }
            };
            #[cfg(debug_assertions)]
            if let Some(index) = self.index.as_ref() {
                check_codex(
                    &text,
                    Some(&rec),
                    index,
                    position,
                    &self.entrypoint,
                    &self.cwd,
                );
            }
            if let Some(index) = self.index.as_mut() {
                if !index.accept(&rec) {
                    discard_record(rec);
                    continue;
                }
                let normal = match session_codex::normalize_with_context(
                    &rec,
                    position,
                    &self.entrypoint,
                    &self.cwd,
                ) {
                    Ok(normal) => normal,
                    Err(error) => {
                        discard_record(rec);
                        self.failure = Some(error);
                        self.reader = None;
                        return None;
                    }
                };
                discard_record(rec);
                rec = normal;
                self.entrypoint = get(&rec, "entrypoint").clone();
                if util::truthy(get(&rec, "cwd")) {
                    self.cwd = get(&rec, "cwd").clone();
                }
            }
            return Some(rec);
        }
    }
}
#[derive(Clone, Debug)]
pub struct LocalSession {
    pub path: PathBuf,
    pub session_id: String,
    pub project_dir: String,
    pub agent: String,
    pub title: String,
    pub cwd: String,
    pub cwd_candidates: Vec<String>,
    pub entrypoint: Option<String>,
    pub hits: usize,
    pub last_texts: VecDeque<(String, String)>,
    pub mtime: f64,
    pub first_user: Option<String>,
    pub custom_title: Option<String>,
    pub agent_name: Option<String>,
    // UTF-8 fields above are display projections. JSON consumers use value(),
    // which retains Python's full code-point strings rather than these views.
    source: LocalText,
}
#[derive(Clone, Debug, Default)]
struct LocalText {
    title: Vec<u32>,
    cwd: Vec<u32>,
    cwd_candidates: Vec<Vec<u32>>,
    entrypoint: Option<Vec<u32>>,
    last_texts: VecDeque<(String, Vec<u32>)>,
    first_user: Option<Vec<u32>>,
    custom_title: Option<Vec<u32>>,
    agent_name: Option<Vec<u32>>,
}
impl LocalSession {
    pub fn interactive(&self) -> bool {
        self.entrypoint.as_deref().is_some_and(|e| {
            ["cli", "claude-desktop"].contains(&e) || session_codex::INTERACTIVE.contains(&e)
        })
    }
    pub fn cos_worker(&self) -> bool {
        let cwds: Vec<&str> = self.cwd_candidates.iter().map(String::as_str).collect();
        let mut titles = Vec::new();
        if let Some(title) = self.custom_title.as_deref() {
            titles.push(title);
        }
        if let Some(name) = self.agent_name.as_deref() {
            titles.push(name);
        }
        crate::workers::is_worker(&cwds, self.first_user.as_deref(), &titles)
    }
    pub fn resume_cwd(&self) -> &str {
        self.cwd_candidates
            .iter()
            .find(|cwd| util::encode_cwd(cwd) == self.project_dir)
            .map(String::as_str)
            .unwrap_or(&self.cwd)
    }
    pub fn cwd_points(&self) -> &[u32] {
        &self.source.cwd
    }
    pub fn resume_cwd_points(&self) -> &[u32] {
        self.source
            .cwd_candidates
            .iter()
            .find(|cwd| {
                let encoded: String = cwd
                    .iter()
                    .map(|&c| {
                        char::from_u32(c)
                            .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
                            .unwrap_or('-')
                    })
                    .collect();
                encoded == self.project_dir
            })
            .map(Vec::as_slice)
            .unwrap_or(&self.source.cwd)
    }
    pub fn value(&self) -> Value {
        object([
            ("path", string(self.path.to_string_lossy())),
            ("session_id", string(&self.session_id)),
            ("project_dir", string(&self.project_dir)),
            ("agent", string(&self.agent)),
            ("title", Value::String(self.source.title.clone())),
            ("cwd", Value::String(self.source.cwd.clone())),
            (
                "cwd_candidates",
                Value::Array(
                    self.source
                        .cwd_candidates
                        .iter()
                        .cloned()
                        .map(Value::String)
                        .collect(),
                ),
            ),
            (
                "entrypoint",
                self.source
                    .entrypoint
                    .clone()
                    .map(Value::String)
                    .unwrap_or(Value::Null),
            ),
            ("hits", number(self.hits)),
            (
                "last_texts",
                Value::Array(
                    self.source
                        .last_texts
                        .iter()
                        .map(|(r, t)| Value::Array(vec![string(r), Value::String(t.clone())]))
                        .collect(),
                ),
            ),
            ("mtime", number(format!("{:?}", self.mtime))),
            (
                "first_user",
                self.source
                    .first_user
                    .clone()
                    .map(Value::String)
                    .unwrap_or(Value::Null),
            ),
            (
                "custom_title",
                self.source
                    .custom_title
                    .clone()
                    .map(Value::String)
                    .unwrap_or(Value::Null),
            ),
            (
                "agent_name",
                self.source
                    .agent_name
                    .clone()
                    .map(Value::String)
                    .unwrap_or(Value::Null),
            ),
            ("interactive", Value::Bool(self.interactive())),
            (
                "resume_cwd",
                Value::String(self.resume_cwd_points().to_vec()),
            ),
        ])
    }
}
pub fn mtime(path: &Path) -> f64 {
    fs::metadata(path)
        .and_then(|s| s.modified())
        .ok()
        .map_or(0.0, |t| {
            t.duration_since(UNIX_EPOCH)
                .map_or_else(|e| -e.duration().as_secs_f64(), |d| d.as_secs_f64())
        })
}
pub fn scan(path: &Path, query: Option<&str>, keep_last: usize) -> LocalSession {
    scan_records(path, query, keep_last, iter_records(path))
}
/// Production result boundary: normalization errors must not become no matches.
pub fn scan_checked(path: &Path, query: Option<&str>, keep_last: usize) -> Result<LocalSession> {
    scan_reader(path, query, keep_last, iter_records(path))
}
fn scan_reader(
    path: &Path,
    query: Option<&str>,
    keep_last: usize,
    mut records: Records,
) -> Result<LocalSession> {
    let session = scan_records(path, query, keep_last, &mut records);
    match records.failure {
        Some(error) => Err(error),
        None => Ok(session),
    }
}
fn scan_records(
    path: &Path,
    query: Option<&str>,
    keep_last: usize,
    records: impl IntoIterator<Item = Value>,
) -> LocalSession {
    let query: Vec<_> = query.unwrap_or("").chars().map(u32::from).collect();
    scan_records_points(path, &query, keep_last, records)
}
pub fn scan_checked_points(path: &Path, query: &[u32], keep_last: usize) -> Result<LocalSession> {
    let mut records = iter_records(path);
    let session = scan_records_points(path, query, keep_last, &mut records);
    match records.failure {
        Some(error) => Err(error),
        None => Ok(session),
    }
}
fn scan_records_points(
    path: &Path,
    query: &[u32],
    keep_last: usize,
    records: impl IntoIterator<Item = Value>,
) -> LocalSession {
    let native = codex::is_path(path);
    let mut s = LocalSession {
        path: path.to_owned(),
        session_id: if native {
            codex::rollout_id(path).unwrap_or_default()
        } else {
            path.file_name()
                .and_then(|s| s.to_str())
                .and_then(|s| s.strip_suffix(".jsonl"))
                .unwrap_or("")
                .into()
        },
        project_dir: path
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .into(),
        agent: if native { "codex" } else { "claude" }.into(),
        title: String::new(),
        cwd: String::new(),
        cwd_candidates: vec![],
        entrypoint: None,
        hits: 0,
        last_texts: VecDeque::new(),
        mtime: mtime(path),
        first_user: None,
        custom_title: None,
        agent_name: None,
        source: LocalText::default(),
    };
    let query = ccs_pytext::casefold_points(query);
    let mut titles = [None, None, None];
    let mut agent_name = None;
    let mut first = None;
    for rec in records {
        if s.source.cwd.is_empty() {
            if let Some(cwd) = points(get(&rec, "cwd")) {
                s.source.cwd = cwd.to_vec();
                s.source.cwd_candidates.push(cwd.to_vec());
            }
        }
        if s.source.entrypoint.is_none() {
            s.source.entrypoint = points(get(&rec, "entrypoint")).map(<[u32]>::to_vec);
        }
        if let Some(cwd) = points(get(&rec, "relocatedCwd")) {
            if !s.source.cwd_candidates.iter().any(|c| c == cwd) {
                s.source.cwd_candidates.push(cwd.to_vec());
            }
        }
        for (i, (kind, key)) in [
            ("custom-title", "customTitle"),
            ("ai-title", "aiTitle"),
            ("summary", "summary"),
        ]
        .iter()
        .enumerate()
        {
            if is(get(&rec, "type"), kind) {
                if let Some(t) = points(get(&rec, key)) {
                    titles[i] = Some(t.to_vec());
                }
            }
        }
        if is(get(&rec, "type"), "agent-name") {
            if let Some(name) = points(get(&rec, "agentName")) {
                agent_name = Some(name.to_vec());
            }
        }
        let content = record_text_points(&rec);
        if content.is_empty() {
            discard_record(rec);
            continue;
        }
        if first.is_none() && is(get(&rec, "type"), "user") {
            first = Some(content.clone());
        }
        if !query.is_empty()
            && ccs_pytext::casefold_points(&content)
                .windows(query.len())
                .any(|s| s == query)
        {
            s.hits += 1;
        }
        s.source
            .last_texts
            .push_back((text(get(&rec, "type")).unwrap_or_default(), content));
        if s.source.last_texts.len() > keep_last {
            s.source.last_texts.pop_front();
        }
        discard_record(rec);
    }
    s.source.first_user = first.clone();
    s.source.custom_title = titles[0].clone();
    s.source.agent_name = agent_name;
    let title = titles
        .into_iter()
        .flatten()
        .find(|s| !s.is_empty())
        .or(first)
        .unwrap_or_default();
    s.source.title = ccs_pytext::split_points(&title)
        .join(&[u32::from(' ')][..])
        .into_iter()
        .take(120)
        .collect();
    s.title = display_points(&s.source.title);
    s.cwd = display_points(&s.source.cwd);
    s.cwd_candidates = s
        .source
        .cwd_candidates
        .iter()
        .map(|s| display_points(s))
        .collect();
    s.entrypoint = s.source.entrypoint.as_ref().map(|s| display_points(s));
    s.first_user = s.source.first_user.as_ref().map(|s| display_points(s));
    s.custom_title = s.source.custom_title.as_ref().map(|s| display_points(s));
    s.agent_name = s.source.agent_name.as_ref().map(|s| display_points(s));
    s.last_texts = s
        .source
        .last_texts
        .iter()
        .map(|(kind, text)| (kind.clone(), display_points(text)))
        .collect();
    s
}
pub fn extract(path: &Path) -> Result<Value> {
    Ok(scan_checked(path, None, 4)?.value())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn normalization_failure_reaches_result_boundary() {
        let path = std::env::temp_dir().join(format!(
            "ccs-normalize-error-{}-{}",
            std::process::id(),
            util::now_epoch().to_bits()
        ));
        fs::write(&path, concat!(r#"{"type":"response_item","payload":{"type":"message","role":"user","content":"needle\ud800"}}"#, "\n")).unwrap();
        let records = Records {
            reader: Some(BufReader::new(fs::File::open(&path).unwrap())),
            line: Vec::new(),
            index: Some(session_codex::IndexState::new(Value::Null, None)),
            position: 0,
            entrypoint: Value::Null,
            cwd: Value::Null,
            failure: None,
        };
        let error = scan_reader(&path, Some("needle"), 4, records).unwrap_err();
        assert_eq!(error.exit_status().code(), 1);
        fs::remove_file(path).unwrap();
    }
    #[test]
    fn extractor_strips_leading_blocks_and_meta() {
        assert_eq!(strip_leading_blocks("\x1c<system-reminder>ignore\n</system-reminder><bash-stdout>x</bash-stdout> real text "),"real text");
        assert_eq!(
            strip_leading_blocks("<bash-stdout>x</bash-stderr> keep"),
            "<bash-stdout>x</bash-stderr> keep"
        );
        let mut rec = object([
            ("type", string("user")),
            (
                "message",
                object([(
                    "content",
                    Value::Array(vec![
                        object([
                            ("type", string("text")),
                            ("text", string("<command-name>x</command-name> hello")),
                        ]),
                        object([("type", string("tool_use")), ("text", string("ignore"))]),
                        object([("type", string("text")), ("text", string("world"))]),
                    ]),
                )]),
            ),
        ]);
        assert_eq!(record_text(&rec), "hello\nworld");
        util::set(&mut rec, "isMeta", Value::Bool(true));
        assert_eq!(record_text(&rec), "");
    }

    #[test]
    fn title_and_resume_cwd() {
        let rec = object([
            ("type", string("user")),
            ("cwd", string("/old/place")),
            ("relocatedCwd", string("/work/demo")),
            ("entrypoint", string("cli")),
            ("message", object([("content", string("first ask"))])),
        ]);
        let title = object([
            ("type", string("ai-title")),
            ("aiTitle", string("Demo title")),
        ]);
        let s = scan_records(
            Path::new("/-work-demo/session.jsonl"),
            None,
            4,
            [rec, title],
        );
        assert_eq!(s.title, "Demo title");
        assert_eq!(s.resume_cwd(), "/work/demo");
        assert!(s.interactive());
    }
    #[test]
    fn duplicate_keys_make_the_record_unreadable() {
        assert!(loads_strict(r#"{"cwd":"/a","cwd":"/b"}"#).is_err());
        assert!(loads_strict(r#"{"message":{"a":1,"\u0061":2}}"#).is_err());
        assert!(loads_strict(r#"{"cwd":"/a","message":{"cwd":"/b"}}"#).is_ok());
    }
    #[test]
    fn codepoint_records_remain_searchable() {
        let rec = loads_strict(r#"{"type":"user","cwd":"/work/\udc80","relocatedCwd":"/resume/\ud800","entrypoint":"cli","message":{"content":"\u001c<system-reminder>\ud800</system-reminder> Stra\u00dfe\ud800needle "}}"#).unwrap();
        let expected = loads_strict(r#""Stra\u00dfe\ud800needle""#).unwrap();
        assert_eq!(Value::String(record_text_points(&rec)), expected);
        let session = scan_records(
            Path::new("/-resume--/session.jsonl"),
            Some("STRASSE"),
            4,
            [rec.clone()],
        );
        let value = session.value();
        assert_eq!(session.hits, 1);
        assert!(session.interactive());
        assert_eq!(get(&value, "title"), &expected);
        assert_eq!(get(&value, "cwd"), get(&rec, "cwd"));
        assert_eq!(get(&value, "mtime"), &Value::Number("0.0".into()));
        assert_eq!(get(&value, "resume_cwd"), get(&rec, "relocatedCwd"));
        assert_eq!(
            get(&value, "last_texts"),
            &Value::Array(vec![Value::Array(vec![string("user"), expected])])
        );
        assert_eq!(
            scan_records(
                Path::new("/session.jsonl"),
                Some("\u{fffd}"),
                4,
                [rec.clone()]
            )
            .hits,
            0
        );
        let title = loads_strict(
            r#"{"type":"custom-title","customTitle":"\u001c custom\udfff\u2003title "}"#,
        )
        .unwrap();
        let value = scan_records(Path::new("/session.jsonl"), None, 0, [rec, title]).value();
        assert_eq!(
            get(&value, "title"),
            &loads_strict(r#""custom\udfff title""#).unwrap()
        );
        assert_eq!(get(&value, "last_texts"), &Value::Array(vec![]));
    }

    #[test]
    fn cos_worker_transcript_classification() {
        let worker_ai = [
            object([
                ("type", string("user")),
                ("cwd", string("/work/demo")),
                ("entrypoint", string("cli")),
                (
                    "message",
                    object([(
                        "content",
                        string(
                            "You are the execution worker for task e0a62bfa274f4baf, attempt 1.",
                        ),
                    )]),
                ),
            ]),
            object([
                ("type", string("ai-title")),
                ("aiTitle", string("Friendly summary")),
            ]),
        ];
        let s = scan_records(Path::new("/session.jsonl"), None, 4, worker_ai);
        assert_eq!(s.title, "Friendly summary");
        assert!(s.cos_worker());

        let worker_agent_name = [
            object([
                ("type", string("user")),
                ("cwd", string("/work/demo")),
                ("entrypoint", string("cli")),
                ("message", object([("content", string("ordinary prompt"))])),
            ]),
            object([
                ("type", string("agent-name")),
                ("agentName", string("cos-b4-01234567-1")),
            ]),
        ];
        assert!(scan_records(Path::new("/session.jsonl"), None, 4, worker_agent_name).cos_worker());

        let later_opener = [
            object([
                ("type", string("user")),
                ("cwd", string("/work/demo")),
                ("entrypoint", string("cli")),
                ("message", object([("content", string("ordinary first"))])),
            ]),
            object([
                ("type", string("user")),
                (
                    "message",
                    object([(
                        "content",
                        string(
                            "You are the execution worker for task e0a62bfa274f4baf, attempt 1.",
                        ),
                    )]),
                ),
            ]),
        ];
        assert!(!scan_records(Path::new("/session.jsonl"), None, 4, later_opener).cos_worker());

        let ai_only = [
            object([
                ("type", string("user")),
                ("cwd", string("/work/demo")),
                ("entrypoint", string("cli")),
                ("message", object([("content", string("ordinary first"))])),
            ]),
            object([
                ("type", string("ai-title")),
                ("aiTitle", string("cos-b4-01234567-1")),
            ]),
        ];
        assert!(!scan_records(Path::new("/session.jsonl"), None, 4, ai_only).cos_worker());
    }
}

#[cfg(test)]
mod codex_projection_tests {
    use super::*;

    /// Each UTF-16 unit as a JSON escape, built at run time so the source
    /// holds no escape that an editor or tool could decode.
    fn escaped(s: &str) -> String {
        let backslash = char::from(92u8);
        s.encode_utf16()
            .map(|unit| format!("{backslash}u{unit:04x}"))
            .collect()
    }

    fn strict(line: &str) -> Option<Value> {
        loads_strict(line)
            .ok()
            .filter(|v| matches!(v, Value::Object(_)))
    }

    fn reduced(line: &str) -> Option<Value> {
        match project_codex(line) {
            CodexLine::Record(rec) => Some(rec),
            CodexLine::Full => strict(line),
            CodexLine::Skip => None,
        }
    }

    /// Feed lines through IndexState and normalize as Records does, reading
    /// each line either strictly or reduced, and collect what each changes.
    fn run(
        lines: &[String],
        session_id: &Value,
        saved: Option<&Value>,
        read: fn(&str) -> Option<Value>,
    ) -> Vec<CodexOutcome> {
        let mut index = session_codex::IndexState::new(session_id.clone(), saved);
        let (mut entrypoint, mut cwd) = (Value::Null, Value::Null);
        let mut outcomes = vec![];
        for (position, line) in lines.iter().enumerate() {
            let text = format!("{line}\n");
            let rec = read(&text);
            let outcome = codex_outcome(rec.as_ref(), &index, position, &entrypoint, &cwd);
            if let Some(rec) = rec {
                if index.accept(&rec) {
                    match session_codex::normalize_with_context(&rec, position, &entrypoint, &cwd) {
                        Ok(normal) => {
                            entrypoint = get(&normal, "entrypoint").clone();
                            if util::truthy(get(&normal, "cwd")) {
                                cwd = get(&normal, "cwd").clone();
                            }
                        }
                        Err(_) => {
                            outcomes.push(outcome);
                            return outcomes;
                        }
                    }
                }
                discard_record(rec);
            }
            outcomes.push(outcome);
        }
        outcomes
    }

    fn assert_same(lines: &[String], session_id: &Value, saved: Option<&Value>) {
        let strict_run = run(lines, session_id, saved, strict);
        let reduced_run = run(lines, session_id, saved, reduced);
        assert_eq!(strict_run.len(), reduced_run.len());
        for (n, (a, b)) in strict_run.iter().zip(&reduced_run).enumerate() {
            assert!(a == b, "line {n} differs: {:.200}", lines[n]);
        }
    }

    fn corpus() -> Vec<Value> {
        let text = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../vendor/memory-mcp/conformance/session_codex_v1.jsonl"
        ))
        .unwrap();
        text.lines()
            .skip(1)
            .map(|l| json::from_str(l).unwrap())
            .collect()
    }

    fn dumped(value: &Value) -> Vec<String> {
        [
            json::dumps_compact(value, true, false),
            json::dumps_compact(value, false, false),
        ]
        .into_iter()
        .flatten()
        .collect()
    }

    #[test]
    fn corpus_records_reduce_to_the_same_outcome() {
        let mut checked = 0;
        for vector in corpus() {
            let input = get(&vector, "input");
            if is(get(&vector, "op"), "normalize") {
                for line in dumped(input) {
                    let kwargs = get(&vector, "kwargs");
                    let position = text(get(kwargs, "position"))
                        .and_then(|p| p.parse().ok())
                        .unwrap_or(0);
                    let text = format!("{line}\n");
                    for session_id in [Value::Null, string("child"), string("parent")] {
                        let index = session_codex::IndexState::new(session_id, None);
                        let args = (position, get(kwargs, "entrypoint"), get(kwargs, "cwd"));
                        let a =
                            codex_outcome(strict(&text).as_ref(), &index, args.0, args.1, args.2);
                        let b =
                            codex_outcome(reduced(&text).as_ref(), &index, args.0, args.1, args.2);
                        assert!(a == b, "normalize vector differs: {line:.200}");
                        checked += 1;
                    }
                }
            } else {
                let Value::Array(records) = get(input, "records") else {
                    continue;
                };
                for ascii in [true, false] {
                    let lines: Vec<String> = records
                        .iter()
                        .filter_map(|r| json::dumps_compact(r, ascii, false).ok())
                        .collect();
                    let saved = get(input, "saved");
                    let saved = (!matches!(saved, Value::Null)).then_some(saved);
                    assert_same(&lines, get(input, "session_id"), saved);
                    checked += lines.len();
                }
            }
        }
        assert!(checked > 300, "{checked}");
    }

    #[test]
    fn hostile_codex_lines_reduce_to_the_same_outcome() {
        let bs = char::from(92u8);
        let lone = format!("{bs}ud800");
        let pair = escaped("\u{1f600}");
        let mut lines: Vec<String> = vec![];
        for id in [
            r#""S""#,
            r#""""#,
            "1",
            "1.0",
            "true",
            "null",
            "[]",
            r#"["S"]"#,
            "{}",
            r#"{"a":1}"#,
        ] {
            lines.push(format!(
                r#"{{"type":"session_meta","payload":{{"id":{id},"cwd":"/w","source":"cli"}}}}"#
            ));
        }
        for cwd in [
            r#""/w""#,
            r#""""#,
            "0",
            "7",
            "0.0",
            "[]",
            "[1]",
            "{}",
            r#"{"a":1}"#,
            "null",
            "false",
        ] {
            lines.push(format!(
                r#"{{"type":"session_meta","payload":{{"id":"S","cwd":{cwd}}}}}"#
            ));
            lines.push(format!(
                r#"{{"type":"turn_context","payload":{{"cwd":{cwd}}}}}"#
            ));
        }
        for source in [
            r#""cli""#,
            r#""vscode""#,
            r#""other""#,
            r#"{"subagent":{"x":1}}"#,
            r#"{"subAgent":1,"x":2}"#,
            r#"{"other":1}"#,
            "{}",
            "[]",
            "3",
        ] {
            lines.push(format!(
                r#"{{"type":"session_meta","payload":{{"id":"S","source":{source}}}}}"#
            ));
        }
        for extra in [
            r#","forked_from_id":"P""#,
            r#","forked_from_id":{}"#,
            r#","forked_from_id":[0]"#,
            r#","ccs_index_start_ordinal":"3""#,
            r#","ccs_index_start_ordinal":2,"subagent_history_start_ordinal":9"#,
            r#","subagent_history_start_ordinal":-0"#,
            r#","subagent_history_start_ordinal":[1]"#,
        ] {
            lines.push(format!(
                r#"{{"type":"session_meta","payload":{{"id":"S"{extra}}}}}"#
            ));
        }
        for thread in [r#""S""#, r#""T""#, "1", "[]"] {
            lines.push(format!(
                r#"{{"type":"event_msg","payload":{{"type":"thread_settings_applied","thread_id":{thread}}}}}"#
            ));
        }
        for ordinal in [
            "0",
            "-0",
            "007",
            "5",
            "1.5",
            "1e3",
            "NaN",
            r#""3""#,
            "null",
            "[]",
            &"9".repeat(40),
        ] {
            lines.push(format!(
                r#"{{"type":"response_item","ordinal":{ordinal},"payload":{{"type":"message","role":"user","content":"needle","id":"m"}}}}"#
            ));
        }
        let contents = [
            r#""needle text""#.to_string(),
            r#"[{"type":"input_text","text":"a"},{"type":"output_text","text":"b"},{"type":"image"},"x",{"text":"c","type":"text"},{"type":"text","text":7}]"#.to_string(),
            r#""  # AGENTS.md instructions here""#.to_string(),
            r#"[{"type":"input_text","text":"<environment_context>x"}]"#.to_string(),
            format!(r#""lone {lone} and pair {pair}""#),
            "7".to_string(),
            "{}".to_string(),
        ];
        for content in &contents {
            for role in [r#""user""#, r#""assistant""#, r#""system""#, "5"] {
                for tail in [
                    "",
                    r#","id":"m1""#,
                    r#","channel":"analysis""#,
                    r#","id":"""#,
                ] {
                    lines.push(format!(
                        r#"{{"type":"response_item","payload":{{"type":"message","role":{role},"content":{content}{tail}}}}}"#
                    ));
                }
            }
        }
        for (kind, key) in [
            ("function_call", "arguments"),
            ("custom_tool_call", "input"),
            ("function_call_output", "output"),
            ("custom_tool_call_output", "output"),
        ] {
            for value in [
                r#""plain""#.to_string(),
                r#"{"cmd":["ls",{"deep":[1,2]}]}"#.to_string(),
                format!(r#"{{"bad":"{lone}"}}"#),
                format!(r#""{lone}""#),
            ] {
                for id in ["", r#","id":"c1""#] {
                    lines.push(format!(
                        r#"{{"type":"response_item","payload":{{"type":"{kind}","name":"n","{key}":{value}{id}}}}}"#
                    ));
                }
            }
        }
        lines.push(format!(
            r#"{{"type":"response_item","timestamp":"{lone}","payload":{{"type":"message","role":"user","content":"x"}}}}"#
        ));
        lines.push(format!(
            r#"{{"type":"response_item","payload":{{"type":"message","role":"user","content":"x","id":"m","extra":"{lone}"}}}}"#
        ));
        lines.push(format!(r#"{{"{lone}":1,"type":"response_item","payload":{{"type":"message","role":"user","content":"x"}}}}"#));
        lines.push(r#"{"type":"session-search-tombstone","cwd":"/t","message":{"content":"x"},"payload":{"a":1}}"#.to_string());
        lines.push(format!(
            r#"{{"{}":"response_item","payload":{{"{}":"message","role":"user","{}":"esc keys","id":"m"}}}}"#,
            escaped("type"),
            escaped("type"),
            escaped("content")
        ));
        lines.push(format!(
            r#"{{"type":"session_meta","payload":{{"{}":"S","c{}d":"/esc"}}}}"#,
            escaped("id"),
            escaped("w")
        ));
        for rejected in [
            r#"{"type":"response_item","payload":{"type":"message","role":"user","content":"x","a":{"b":1,"b":2}}}"#.to_string(),
            format!(r#"{{"type":"response_item","payload":{{"type":"function_call","arguments":[{}]}}}}"#, "9".repeat(4301)),
            format!(r#"{{"type":"response_item","payload":{{"type":"function_call","output":"{bs}q"}}}}"#),
            r#"{"type":"response_item","payload":{"type":"message"}} x"#.to_string(),
            "[1,2]".to_string(),
            r#""text""#.to_string(),
        ] {
            lines.push(rejected);
        }
        lines.push(format!(
            r#"{{"type":"response_item","payload":{{"type":"message","role":"user","content":"deep","extra":{}1{}}}}}"#,
            "[".repeat(300),
            "]".repeat(300)
        ));
        let low = format!("{bs}udc00");
        for id in [
            "7",
            "true",
            "null",
            "[]",
            "[1]",
            "{}",
            r#"{"a":1}"#,
            "NaN",
            "Infinity",
            "-Infinity",
        ] {
            for content in [format!(r#""x{lone}""#), r#""plain""#.to_string()] {
                lines.push(format!(
                    r#"{{"type":"response_item","payload":{{"type":"message","role":"user","content":{content},"id":{id}}}}}"#
                ));
            }
            lines.push(format!(
                r#"{{"type":"session_meta","payload":{{"id":{id},"forked_from_id":{id},"cwd":{id}}}}}"#
            ));
            lines.push(format!(
                r#"{{"type":"event_msg","payload":{{"type":"thread_settings_applied","thread_id":{id}}}}}"#
            ));
        }
        for surrogate in [
            format!("{lone}{lone}{low}"),
            format!("{low}{lone}"),
            pair.clone(),
            format!("{lone}x"),
        ] {
            lines.push(format!(
                r#"{{"type":"response_item","payload":{{"type":"function_call","{surrogate}":1,"role":"{surrogate}","nested":{{"{surrogate}":[{{"k":"{surrogate}"}}]}}}}}}"#
            ));
            lines.push(format!(
                r#"{{"type":"session_meta","payload":{{"id":"S","source":"{surrogate}","thread_id":"{surrogate}"}}}}"#
            ));
        }
        lines.push(format!(
            r#"{{"type":"session_meta","payload":{{"id":"S","source":{{"{}":1}}}}}}"#,
            escaped("subagent")
        ));
        lines.push(format!(
            r#"{{"type":"session_meta","payload":{{"id":"S","source":{{"sub{}":1}}}}}}"#,
            escaped("Agent")
        ));
        lines.push(format!(
            r#"{{"type":"{}","cwd":"/t","message":{{"content":"x"}}}}"#,
            escaped("session-search-tombstone")
        ));
        lines.push(r#"{"type":"session-search-tombstone","cwd":"/a","cwd":"/b"}"#.to_string());
        lines.push(format!(
            r#"{{"type":"response_item","payload":{{"type":"message","{}":"user","{}":"analysis","content":"x"}}}}"#,
            escaped("role"),
            escaped("channel")
        ));
        assert!(
            lines.iter().any(|l| l.contains(bs)),
            "escapes must be literal"
        );
        for session_id in [string("S"), Value::Null] {
            assert_same(&lines, &session_id, None);
            for line in &lines {
                assert_same(std::slice::from_ref(line), &session_id, None);
            }
        }
    }

    /// project_codex drops tool arguments and outputs because writing a
    /// parsed value back cannot fail, except on an unpaired surrogate.
    #[test]
    fn writing_parsed_values_fails_only_on_unpaired_surrogates() {
        let numbers = format!(
            "[1e999999999999999999999,-1e999999999999999999999,1E-400,-0.0,-0,{},NaN,Infinity,-Infinity,0.5e-7,123456789012345678901234567890.5]",
            "7".repeat(4000)
        );
        let value = strict(&format!("{{\"a\":{numbers}}}")).unwrap();
        assert!(ccs_pytext::json_dumps_points(&value, false, false).is_ok());
        assert!(ccs_pytext::json_dumps_points(&value, true, true).is_ok());
        assert!(util::json_string(&value, false, true).is_ok());
        let lone = strict(&format!("{{\"a\":\"{}ud800\"}}", char::from(92u8))).unwrap();
        assert!(ccs_pytext::json_dumps_points(&lone, false, false).is_ok());
        assert!(util::json_string(&lone, false, true).is_err());
    }

    /// What Records yielded before the reduction: every complete line loaded
    /// strictly, accepted, normalized and carried forward.
    fn reference_scan(
        path: &Path,
        bytes: &[u8],
        session_id: &Value,
        query: Option<&str>,
    ) -> std::result::Result<Value, ()> {
        let mut index = session_codex::IndexState::new(session_id.clone(), None);
        let (mut entrypoint, mut cwd) = (Value::Null, Value::Null);
        let mut normals = vec![];
        for (position, raw) in bytes
            .split_inclusive(|&b| b == b'\n')
            .filter(|l| l.ends_with(b"\n"))
            .enumerate()
        {
            let Some(rec) = strict(&ccs_pytext::decode_replace(raw)) else {
                continue;
            };
            if !index.accept(&rec) {
                continue;
            }
            let normal = session_codex::normalize_with_context(&rec, position, &entrypoint, &cwd)
                .map_err(|_| ())?;
            entrypoint = get(&normal, "entrypoint").clone();
            if util::truthy(get(&normal, "cwd")) {
                cwd = get(&normal, "cwd").clone();
            }
            normals.push(normal);
        }
        Ok(scan_records(path, query, 4, normals).value())
    }

    #[test]
    fn records_read_codex_files_as_strict_loading_does() {
        let lone = format!("{}ud800", char::from(92u8));
        let lines = |parts: &[&str]| -> Vec<u8> { parts.concat().into_bytes() };
        let mut invalid =
            br#"{"type":"response_item","payload":{"type":"message","role":"user","content":"bad "#
                .to_vec();
        invalid.extend_from_slice(b"\xff needle\",\"id\":\"m9\"}}\n");
        let files: Vec<Vec<u8>> = vec![
            vec![],
            [
                lines(&[
                    r#"{"type":"session_meta","payload":{"id":"S","cwd":"/w","source":"cli"}}"#, "\n",
                    r#"{"type":"turn_context","payload":{"cwd":"/next"}}"#, "\r\n",
                    r#"{"type":"response_item","payload":{"type":"message","role":"user","content":"needle one","id":"m1"}}"#, "\n",
                    r#"{"type":"turn_context","payload":{"cwd":7}}"#, "\n",
                    r#"{"type":"response_item","payload":{"type":"message","role":"assistant","content":[{"type":"output_text","text":"two needle"}]}}"#, "\n",
                    r#"{"type":"response_item","payload":{"type":"function_call","arguments":{"cmd":["ls"]}}}"#, "\n",
                    "[not a record]\n",
                ]),
                invalid.clone(),
                lines(&[r#"{"type":"response_item","payload":{"type":"message","role":"user","content":"partial needle"}}"#]),
            ]
            .concat(),
            lines(&[
                r#"{"type":"session_meta","payload":{"id":"S","forked_from_id":"P"}}"#, "\n",
                r#"{"type":"response_item","payload":{"type":"message","role":"user","content":"inherited needle"}}"#, "\n",
                r#"{"type":"event_msg","payload":{"type":"thread_settings_applied","thread_id":"S"}}"#, "\n",
                r#"{"type":"response_item","payload":{"type":"message","role":"user","content":"own needle"}}"#, "\n",
            ]),
            lines(&[
                r#"{"type":"session_meta","payload":{"id":"S","cwd":"/w"}}"#, "\n",
                r#"{"type":"response_item","payload":{"type":"message","role":"user","content":"before needle"}}"#, "\n",
                &format!(r#"{{"type":"response_item","payload":{{"type":"function_call","arguments":{{"x":"{lone}"}}}}}}"#), "\n",
                r#"{"type":"response_item","payload":{"type":"message","role":"user","content":"after needle"}}"#, "\n",
            ]),
        ];
        let path = std::env::temp_dir().join(format!(
            "ccs-codex-records-{}-{}.jsonl",
            std::process::id(),
            util::now_epoch().to_bits()
        ));
        let mut failures = 0;
        for (n, bytes) in files.iter().enumerate() {
            fs::write(&path, bytes).unwrap();
            for session_id in [string("S"), Value::Null] {
                for query in [None, Some("needle")] {
                    let records = Records {
                        reader: Some(BufReader::with_capacity(
                            1 << 20,
                            fs::File::open(&path).unwrap(),
                        )),
                        line: Vec::new(),
                        index: Some(session_codex::IndexState::new(session_id.clone(), None)),
                        position: 0,
                        entrypoint: Value::Null,
                        cwd: Value::Null,
                        failure: None,
                    };
                    let got = scan_reader(&path, query, 4, records)
                        .map(|s| s.value())
                        .map_err(|_| ());
                    let want = reference_scan(&path, bytes, &session_id, query);
                    failures += usize::from(want.is_err());
                    assert!(
                        got == want,
                        "file {n}, session {session_id:?}, query {query:?}"
                    );
                }
            }
        }
        fs::remove_file(path).unwrap();
        assert!(failures > 0, "the normalize failure case must be exercised");
    }
}

#[cfg(test)]
mod projection_tests {
    use super::*;

    fn strict(line: &str) -> Option<Value> {
        loads_strict(line)
            .ok()
            .filter(|v| matches!(v, Value::Object(_)))
    }

    /// Claude-shaped lines: every field the projection reads, in every value
    /// type, under escaped keys, beside payloads that hide rejections.
    fn claude_lines() -> Vec<String> {
        let mut lines = vec![];
        let kinds = [
            r#""user""#,
            r#""assistant""#,
            r#""user""#,
            r#""summary""#,
            r#""custom-title""#,
            r#""ai-title""#,
            r#""system""#,
            "1",
            "null",
        ];
        let contents = [
            r#""plain needle text""#,
            r#""<system-reminder>x</system-reminder> Straße \ud800 tail""#,
            r#"[{"type":"text","text":"block needle"},{"type":"tool_use","input":{"a":[1,2,{"b":"c"}]}}]"#,
            r#"[{"text":"text first","type":"text"},"loose",3,[1],{"type":"thinking","thinking":"t"}]"#,
            r#"[{"type":"tool_result","content":[{"type":"text","text":"inside"}]}]"#,
            r#"[{"type":"text","text":7},{"type":1,"text":"x"},{"text":"esc","type":"text"}]"#,
            r#"{"type":"text","text":"object content"}"#,
            "12",
            "null",
            "[]",
            r#""""#,
        ];
        let messages = |content: &str| {
            vec![
                format!(r#"{{"role":"user","content":{content}}}"#),
                format!(r#"{{"content":{content},"id":"m"}}"#),
                format!(r#"[{content}]"#),
                "\"not an object\"".to_string(),
            ]
        };
        let extras = [
            String::new(),
            r#","cwd":"/w","entrypoint":"cli""#.to_string(),
            r#","cwd":"/esc","relocatedCwd":"/moved""#.to_string(),
            r#","cwd":7,"entrypoint":null,"relocatedCwd":["/x"]"#.to_string(),
            r#","isMeta":true"#.to_string(),
            r#","isMeta":"true","isCompactSummary":1"#.to_string(),
            r#","isCompactSummary":true"#.to_string(),
            r#","isMeta":false"#.to_string(),
            r#","customTitle":"T","aiTitle":"A","summary":"S""#.to_string(),
            r#","customTitle":5,"summary":"""#.to_string(),
            r#","toolUseResult":{"stdout":"big \u0000 \\ payload","nested":[[[{"k":"v"}]]]}"#
                .to_string(),
            format!(r#","payload":{}1{}"#, "[".repeat(300), "]".repeat(300)),
            // rejected lines: duplicates, a big integer, a bad escape, inside skipped payloads
            r#","payload":{"a":1,"a":2}"#.to_string(),
            r#","payload":{"x":{"y":[{"k":1,"k":2}]}}"#.to_string(),
            format!(r#","payload":[{}]"#, "9".repeat(4301)),
            r#","payload":"bad \q escape""#.to_string(),
            r#","cwd":"/a","cwd":"/b""#.to_string(),
            r#","type":"user""#.to_string(),
        ];
        for kind in kinds {
            for content in contents {
                for message in messages(content) {
                    for extra in &extras {
                        lines.push(format!(r#"{{"type":{kind},"message":{message}{extra}}}"#));
                    }
                }
            }
        }
        for tail in ["", " x", "]", ",", " \r"] {
            lines.push(format!(
                r#"{{"type":"user","message":{{"content":"t"}}}}{tail}"#
            ));
        }
        lines.extend(
            [
                "[1,2]",
                "\"a string\"",
                "null",
                "{}",
                r#"{"type":"user"}"#,
                r#"{"message":{"content":"no type"}}"#,
                "{\"type\":\"user\",\"message\":{\"content\":\"raw \u{1f600} é\"}}",
                r#"{"type":"user","message":{"content":"x"}"#,
                "",
            ]
            .map(str::to_string),
        );
        let corpus = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../vendor/memory-mcp/conformance/session_redact_r1.jsonl"
        ))
        .unwrap();
        for line in corpus.lines() {
            if let Ok(Value::Object(fields)) = json::from_str(line) {
                for (key, value) in fields {
                    if key == "input".chars().map(u32::from).collect::<Vec<_>>() {
                        if let Ok(text) = json::dumps_compact(&value, false, false) {
                            lines.push(text);
                        }
                    }
                }
            }
        }
        lines
    }

    #[test]
    fn claude_projection_matches_strict_loading() {
        let lines = claude_lines();
        assert!(lines.len() > 10_000, "{}", lines.len());
        let mut kept = 0;
        for line in &lines {
            let text = format!("{line}\n");
            let projected = project_claude(&text);
            let reference = strict(&text);
            assert!(
                projected.as_ref().map(observe) == reference.as_ref().map(observe),
                "projection differs on {line:.200}"
            );
            kept += usize::from(reference.is_some());
            if let Some(value) = reference {
                discard_record(value);
            }
        }
        assert!(
            kept > 1000 && kept < lines.len(),
            "kept {kept} of {}",
            lines.len()
        );
    }

    #[test]
    fn claude_scan_matches_strict_records() {
        let lines = claude_lines();
        for (n, chunk) in lines.chunks(11).enumerate() {
            let texts: Vec<String> = chunk.iter().map(|l| format!("{l}\n")).collect();
            let projected: Vec<Value> = texts.iter().filter_map(|t| project_claude(t)).collect();
            let reference: Vec<Value> = texts.iter().filter_map(|t| strict(t)).collect();
            for (query, keep) in [
                (None, 4),
                (Some("needle"), 4),
                (Some("STRASSE"), 0),
                (Some("t"), 1),
            ] {
                let a = scan_records(Path::new("/s.jsonl"), query, keep, projected.clone()).value();
                let b = scan_records(Path::new("/s.jsonl"), query, keep, reference.clone()).value();
                assert!(a == b, "scan differs on chunk {n} with query {query:?}");
            }
            for value in reference {
                discard_record(value);
            }
        }
    }

    #[test]
    fn deep_claude_payloads_are_read_without_recursion() {
        let deep = format!(
            r#"{{"type":"user","message":{{"content":"deep"}},"payload":{}1{}}}"#,
            "[".repeat(20_000),
            "]".repeat(20_000)
        );
        let projected = project_claude(&deep).expect("a deep valid line is kept");
        assert_eq!(
            record_text_points(&projected),
            "deep".chars().map(u32::from).collect::<Vec<_>>()
        );
        let rejected = format!(
            r#"{{"type":"user","message":{{"content":"deep"}},"payload":{}{{"a":1,"a":2}}{}}}"#,
            "[".repeat(20_000),
            "]".repeat(20_000)
        );
        assert!(project_claude(&rejected).is_none());
    }

    /// Each UTF-16 unit as a JSON escape, built at run time so the source
    /// holds no escape that an editor or tool could decode.
    fn escaped(s: &str) -> String {
        let backslash = char::from(92u8);
        s.encode_utf16()
            .map(|unit| format!("{backslash}u{unit:04x}"))
            .collect()
    }

    fn assert_same(lines: &[String]) {
        for line in lines {
            let text = format!("{line}\n");
            let projected = project_claude(&text);
            let reference = strict(&text);
            assert!(
                projected.as_ref().map(observe) == reference.as_ref().map(observe),
                "projection differs on {line:.200}"
            );
            if let Some(value) = reference {
                discard_record(value);
            }
        }
    }

    #[test]
    fn escaped_keys_and_boundaries_match_strict_loading() {
        let template = r#"{"type":"user","cwd":"/w","entrypoint":"cli","relocatedCwd":"/r","customTitle":"T","aiTitle":"A","summary":"S","agentName":"N","isMeta":true,"isCompactSummary":true,"message":{"role":"user","content":[{"type":"text","text":"hi needle"}]}}"#;
        let mut lines = vec![template.to_string()];
        for key in [
            "type",
            "cwd",
            "entrypoint",
            "relocatedCwd",
            "customTitle",
            "aiTitle",
            "summary",
            "agentName",
            "isMeta",
            "isCompactSummary",
            "message",
            "content",
            "text",
        ] {
            let raw = format!("\"{key}\":");
            let whole = format!("\"{}\":", escaped(key));
            let first = format!("\"{}{}\":", escaped(&key[..1]), &key[1..]);
            assert!(template.contains(&raw), "{key}");
            lines.push(template.replacen(&raw, &whole, 1));
            lines.push(template.replacen(&raw, &first, 1));
            // A raw and an escaped spelling of one key are a duplicate.
            lines.push(template.replacen(&raw, &format!("{raw}null,{whole}"), 1));
        }
        assert!(
            lines[1].contains(char::from(92u8)),
            "escapes must be literal"
        );
        let smile = "\u{1f600}";
        lines.push(format!(
            r#"{{"{smile}":1,"{}":2,"type":"user"}}"#,
            escaped(smile)
        ));
        lines.push(format!(
            r#"{{"{}":1,"type":"user","message":{{"content":"x"}}}}"#,
            escaped(smile)
        ));
        for (inner, outer) in [
            ("1".repeat(4300), ""),
            ("1".repeat(4301), ""),
            (format!("{}1{}", "[".repeat(255), "]".repeat(255)), ""),
            (format!("{}1{}", "[".repeat(256), "]".repeat(256)), ""),
            (format!("{}1{}", "[".repeat(257), "]".repeat(257)), ""),
            (r#"{"id":1,"id":2}"#.to_string(), ""),
            ("1".to_string(), r#","id":1,"id":2"#),
        ] {
            lines.push(format!(
                r#"{{"type":"user","payload":{inner},"message":{{"content":"x"{outer}}}}}"#
            ));
        }
        lines.push(
            r#"{"type":"user","message":{"content":[{"type":"text","text":"x","k":1,"k":2}]}}"#
                .to_string(),
        );
        lines.push(r#"{"type":"user","isMeta":truex,"message":{"content":"x"}}"#.to_string());
        lines.push(r#"{"type":"user","isMeta":true ,"message":{"content":"x"}}"#.to_string());
        assert_same(&lines);
        let kept = lines
            .iter()
            .filter(|l| strict(&format!("{l}\n")).is_some())
            .count();
        assert!(
            kept > 20 && kept < lines.len(),
            "kept {kept} of {}",
            lines.len()
        );
    }

    #[test]
    fn records_read_files_as_strict_loading_does() {
        let mut long = br#"{"type":"user","message":{"content":""#.to_vec();
        long.extend(std::iter::repeat_n(b'x', 3 << 20));
        long.extend_from_slice(
            b"needle\"}}\n{\"type\":\"user\",\"message\":{\"content\":\"short needle\"}}\n",
        );
        let cases: Vec<Vec<u8>> = vec![
            vec![],
            b"{\"type\":\"user\",\"message\":{\"content\":\"one needle\"}}\n{\"type\":\"user\",\"message\":{\"content\":\"partial needle\"}}".to_vec(),
            b"{\"type\":\"user\",\"message\":{\"content\":\"bad \xff byte needle\"}}\n".to_vec(),
            b"{\"type\":\"user\",\"message\":{\"content\":\"crlf needle\"}}\r\n{\"type\":\"assistant\",\"message\":{\"content\":\"two\"}}\r\n".to_vec(),
            b"{\"type\":\"user\",\"a\xff\":1,\"a\xfe\":2,\"message\":{\"content\":\"replaced keys collide\"}}\n".to_vec(),
            b"\n\n[1]\n{\"type\":\"user\",\"message\":{\"content\":\"after blanks needle\"}}\n".to_vec(),
            long,
        ];
        let path = std::env::temp_dir().join(format!(
            "ccs-records-{}-{}.jsonl",
            std::process::id(),
            util::now_epoch().to_bits()
        ));
        for (n, bytes) in cases.iter().enumerate() {
            fs::write(&path, bytes).unwrap();
            let reference: Vec<Value> = bytes
                .split_inclusive(|&b| b == b'\n')
                .filter(|l| l.ends_with(b"\n"))
                .filter_map(|l| strict(&ccs_pytext::decode_replace(l)))
                .collect();
            for query in [None, Some("needle")] {
                let records = Records {
                    reader: Some(BufReader::with_capacity(
                        1 << 20,
                        fs::File::open(&path).unwrap(),
                    )),
                    line: Vec::new(),
                    index: None,
                    position: 0,
                    entrypoint: Value::Null,
                    cwd: Value::Null,
                    failure: None,
                };
                let got = scan_reader(&path, query, 4, records).unwrap().value();
                let want = scan_records(&path, query, 4, reference.clone()).value();
                assert!(got == want, "case {n} with query {query:?}");
            }
        }
        fs::remove_file(path).unwrap();
    }
}

#[cfg(test)]
mod deep_line_tests {
    use super::*;

    /// Scan workers are std threads with the default 2 MiB stack.
    fn on_worker_stack<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
        std::thread::Builder::new()
            .stack_size(2 << 20)
            .spawn(f)
            .unwrap()
            .join()
            .unwrap()
    }

    #[test]
    fn a_rejected_deep_line_is_released_without_recursion() {
        let deep = 100_000;
        for inner in ["1".repeat(4301), r#"{"a":1,"a":2}"#.to_string()] {
            let text = format!("{}{inner}{}", "[".repeat(deep), "]".repeat(deep));
            assert!(on_worker_stack(move || loads_strict(&text).is_err()));
        }
        let text = format!("{}1{}", "[".repeat(deep), "]".repeat(deep));
        assert!(on_worker_stack(move || loads_strict(&text)
            .map(discard_record)
            .is_ok()));
    }

    #[test]
    fn a_deep_codex_line_is_scanned_without_recursion() {
        let deep = 100_000;
        let path = std::env::temp_dir().join(format!(
            "ccs-deep-codex-{}-{}.jsonl",
            std::process::id(),
            util::now_epoch().to_bits()
        ));
        let mut text = String::new();
        for extra in [
            format!("{}1{}", "[".repeat(deep), "]".repeat(deep)),
            format!(
                "{}{}{}",
                "[".repeat(deep),
                "9".repeat(4301),
                "]".repeat(deep)
            ),
        ] {
            text.push_str(&format!(
                r#"{{"type":"response_item","payload":{{"type":"message","role":"user","content":[{{"type":"input_text","text":"needle"}}],"extra":{extra}}}}}"#
            ));
            text.push('\n');
        }
        fs::write(&path, text).unwrap();
        let probe = path.clone();
        let hits = on_worker_stack(move || {
            let records = Records {
                reader: Some(BufReader::new(fs::File::open(&probe).unwrap())),
                line: Vec::new(),
                index: Some(session_codex::IndexState::new(Value::Null, None)),
                position: 0,
                entrypoint: Value::Null,
                cwd: Value::Null,
                failure: None,
            };
            scan_reader(&probe, Some("needle"), 4, records).map(|s| s.hits)
        });
        fs::remove_file(path).unwrap();
        // The deep line is read; the deep line with a 4301-digit integer is dropped.
        assert_eq!(hits.ok(), Some(1));
    }
}
