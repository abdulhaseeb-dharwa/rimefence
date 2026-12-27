//! Recordings: Tetragon events as JSON lines, in Tetragon's own export
//! format (`tetra getevents -o json`), so lab recordings and real exports
//! read the same way.

use std::io::{BufRead, Write};

use crate::pb::GetEventsResponse;

#[derive(Debug, thiserror::Error)]
pub enum RecordError {
    #[error("line {line}: {source}")]
    Parse {
        line: usize,
        source: serde_json::Error,
    },
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

/// Reads every event in a JSON-lines recording. Blank lines are skipped.
pub fn read_all(reader: impl BufRead) -> Result<Vec<GetEventsResponse>, RecordError> {
    let mut out = Vec::new();
    for (i, line) in reader.lines().enumerate() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let ev = serde_json::from_str(&line).map_err(|source| RecordError::Parse {
            line: i + 1,
            source,
        })?;
        out.push(ev);
    }
    Ok(out)
}

/// Writes one event as a JSON line.
pub fn write_one(writer: &mut impl Write, ev: &GetEventsResponse) -> Result<(), RecordError> {
    let text =
        serde_json::to_string(ev).map_err(|source| RecordError::Parse { line: 0, source })?;
    writeln!(writer, "{text}")?;
    Ok(())
}

/// Decodes one recorded line and encodes it again. Returns the first field
/// that did not survive, or `None` when nothing was lost.
pub fn lost_field(line: &str) -> Result<Option<String>, RecordError> {
    let parse = |source| RecordError::Parse { line: 0, source };
    let original: serde_json::Value = serde_json::from_str(line).map_err(parse)?;
    let decoded: GetEventsResponse = serde_json::from_str(line).map_err(parse)?;
    let again = serde_json::to_value(&decoded).map_err(parse)?;
    Ok(first_missing("", &original, &again))
}

fn first_missing(path: &str, want: &serde_json::Value, got: &serde_json::Value) -> Option<String> {
    use serde_json::Value;
    match (want, got) {
        (Value::Object(w), Value::Object(g)) => w.iter().find_map(|(k, wv)| {
            let here = format!("{path}.{k}");
            match g.get(k) {
                Some(gv) => first_missing(&here, wv, gv),
                None if is_default(wv) => None,
                None => Some(here),
            }
        }),
        (Value::Array(w), Value::Array(g)) if w.len() == g.len() => w
            .iter()
            .zip(g)
            .enumerate()
            .find_map(|(i, (wv, gv))| first_missing(&format!("{path}[{i}]"), wv, gv)),
        _ if same_scalar(want, got) => None,
        _ => Some(path.to_string()),
    }
}

/// Protobuf JSON may leave out fields that hold their default value.
fn is_default(v: &serde_json::Value) -> bool {
    use serde_json::Value;
    match v {
        Value::Null => true,
        Value::Bool(b) => !b,
        Value::Number(n) => n.as_f64() == Some(0.0),
        Value::String(s) => s.is_empty() || s == "0",
        Value::Array(a) => a.is_empty(),
        Value::Object(o) => o.is_empty(),
    }
}

/// Numbers may come back as strings (64-bit ints) and times may gain zeros.
fn same_scalar(want: &serde_json::Value, got: &serde_json::Value) -> bool {
    let text = |v: &serde_json::Value| match v {
        serde_json::Value::String(s) => s.clone(),
        other => other.to_string(),
    };
    let (w, g) = (text(want), text(got));
    w == g || trim_time(&w) == trim_time(&g)
}

/// Normalises an RFC 3339 UTC time: `+00:00` becomes `Z`, trailing zeros go.
pub fn trim_time(t: &str) -> String {
    let t = t
        .strip_suffix("+00:00")
        .map(|b| format!("{b}Z"))
        .unwrap_or_else(|| t.to_string());
    match t.strip_suffix('Z').and_then(|b| b.split_once('.')) {
        Some((head, frac)) => {
            let frac = frac.trim_end_matches('0');
            if frac.is_empty() {
                format!("{head}Z")
            } else {
                format!("{head}.{frac}Z")
            }
        }
        None => t,
    }
}

#[cfg(test)]
#[path = "record_tests.rs"]
mod tests;
