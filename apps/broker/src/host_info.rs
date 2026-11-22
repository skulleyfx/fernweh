//! Per-host hardware labels: a JSON file `{"<host id>": {"label": "..."}}`
//! written by admin tooling and read here. Only `label` is used; other keys
//! are ignored. A missing, oversized or invalid file yields no labels.

use std::collections::HashMap;
use std::io::Read;
use std::path::Path;

use tracing::warn;

/// Largest file accepted.
pub const MAX_FILE_BYTES: u64 = 1024 * 1024;
/// Longest label kept, in characters.
pub const MAX_LABEL_CHARS: usize = 120;

fn clean(raw: &str) -> Option<String> {
    let no_ctl: String = raw.chars().filter(|c| !c.is_control()).collect();
    let t = no_ctl.trim();
    if t.is_empty() {
        None
    } else {
        Some(t.chars().take(MAX_LABEL_CHARS).collect::<String>().trim_end().to_string())
    }
}

/// Parse file contents into host id -> label. `None` if not a JSON object.
pub fn parse(bytes: &[u8]) -> Option<HashMap<String, String>> {
    let v: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    let obj = v.as_object()?;
    let mut out = HashMap::new();
    for (id, info) in obj {
        if let Some(label) = info.get("label").and_then(|l| l.as_str()).and_then(clean) {
            out.insert(id.clone(), label);
        }
    }
    Some(out)
}

/// Load the file; never fails (logs a warning and returns no labels).
pub fn load(path: &Path) -> HashMap<String, String> {
    let read = || -> Result<Vec<u8>, String> {
        let f = std::fs::File::open(path).map_err(|e| e.to_string())?;
        let meta = f.metadata().map_err(|e| e.to_string())?;
        if !meta.is_file() {
            return Err("not a regular file".into());
        }
        if meta.len() > MAX_FILE_BYTES {
            return Err(format!("larger than {MAX_FILE_BYTES} bytes"));
        }
        let mut buf = Vec::new();
        f.take(MAX_FILE_BYTES + 1).read_to_end(&mut buf).map_err(|e| e.to_string())?;
        if buf.len() as u64 > MAX_FILE_BYTES {
            return Err(format!("larger than {MAX_FILE_BYTES} bytes"));
        }
        Ok(buf)
    };
    match read() {
        Ok(b) => parse(&b).unwrap_or_else(|| {
            warn!(path = %path.display(), "host_info file is not a JSON object; ignoring");
            HashMap::new()
        }),
        Err(e) => {
            warn!(path = %path.display(), error = %e, "host_info file unreadable; ignoring");
            HashMap::new()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_labels_and_ignores_the_rest() {
        let m = parse(br#"{"ws1.example.org":{"cpu":"x","ram_gb":128,"label":"  Ryzen \u0007 | 128 GB  "},
            "ws2.example.org":{"cpu":"y"},"ws3.example.org":{"label":5},"ws4.example.org":"str"}"#).unwrap();
        assert_eq!(m.len(), 1);
        assert_eq!(m["ws1.example.org"], "Ryzen  | 128 GB");
    }

    #[test]
    fn caps_label_length() {
        let long = "x".repeat(500);
        let m = parse(format!(r#"{{"a":{{"label":"{long}"}}}}"#).as_bytes()).unwrap();
        assert_eq!(m["a"].chars().count(), MAX_LABEL_CHARS);
    }

    #[test]
    fn rejects_non_objects() {
        assert!(parse(b"[1]").is_none());
        assert!(parse(b"not json").is_none());
    }
}
