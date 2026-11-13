//! The `raccoon.v1` JSON Schema, shared by `--json` output and the MCP
//! server's tool output schemas.

use std::collections::BTreeSet;

use serde_json::{Map, Value};

/// The `schema` field of every document.
pub const SCHEMA: &str = "raccoon.v1";

/// The schema bundle: one `$defs/doc_<kind>` per document kind.
pub const RACCOON_V1: &str = include_str!("../schemas/raccoon.v1.schema.json");

/// `body` as a `raccoon.v1` document of `kind`. Fails only when the body
/// cannot be represented as JSON (e.g. a path that is not UTF-8).
pub fn wrap(kind: &str, body: &impl serde::Serialize) -> Result<Value, serde_json::Error> {
    let mut doc = Map::new();
    doc.insert("schema".to_owned(), SCHEMA.into());
    doc.insert("kind".to_owned(), kind.into());
    match serde_json::to_value(body)? {
        Value::Object(fields) => doc.extend(fields),
        other => unreachable!("a document body is a struct or map, not {other}"),
    }
    Ok(Value::Object(doc))
}

/// A `raccoon.v1` error document.
pub fn error(code: &str, message: &str) -> Value {
    serde_json::json!({ "schema": SCHEMA, "kind": "error", "code": code, "error": message })
}

/// A self-contained schema for documents of `kind`, or `None` for an
/// unknown kind.
pub fn document(kind: &str) -> Option<Map<String, Value>> {
    let bundle: Value = serde_json::from_str(RACCOON_V1).expect("the bundled schema is valid JSON");
    let defs = bundle.get("$defs")?;
    let Value::Object(mut doc) = defs.get(format!("doc_{kind}"))?.clone() else {
        return None;
    };
    doc.insert(
        "$schema".to_owned(),
        bundle.get("$schema").cloned().unwrap_or(Value::Null),
    );
    doc.insert("$defs".to_owned(), defs.clone());
    Some(doc)
}

/// The output schema of an MCP tool that returns `kind` documents: either
/// such a document or an `error` document, with only the definitions they
/// use.
pub fn tool_output(kind: &str) -> Option<Map<String, Value>> {
    let mut schema = document(kind)?;
    let Value::Object(defs) = schema.remove("$defs")? else {
        return None;
    };
    let mut out = Map::new();
    out.insert(
        "$schema".to_owned(),
        schema.remove("$schema").unwrap_or(Value::Null),
    );
    out.insert("type".to_owned(), "object".into());
    out.insert(
        "oneOf".to_owned(),
        serde_json::json!([
            { "$ref": format!("#/$defs/doc_{kind}") },
            { "$ref": "#/$defs/doc_error" },
        ]),
    );
    let mut used = BTreeSet::new();
    referenced(&Value::Object(out.clone()), &defs, &mut used);
    let defs = defs
        .into_iter()
        .filter(|(name, _)| used.contains(name))
        .collect();
    out.insert("$defs".to_owned(), Value::Object(defs));
    Some(out)
}

/// Adds the names of the `$defs` entries reachable from `schema` to `seen`.
fn referenced(schema: &Value, defs: &Map<String, Value>, seen: &mut BTreeSet<String>) {
    match schema {
        Value::Object(map) => {
            if let Some(name) = map
                .get("$ref")
                .and_then(Value::as_str)
                .and_then(|r| r.strip_prefix("#/$defs/"))
                && seen.insert(name.to_owned())
                && let Some(def) = defs.get(name)
            {
                referenced(def, defs, seen);
            }
            map.values().for_each(|v| referenced(v, defs, seen));
        }
        Value::Array(items) => items.iter().for_each(|v| referenced(v, defs, seen)),
        _ => {}
    }
}

/// Forbids fields the schema does not list, so tests catch output that
/// drifted from the documented contract. The published schema stays open
/// for forward compatibility.
pub fn strict(schema: &mut Value) {
    match schema {
        Value::Object(map) => {
            if map.contains_key("properties") && !map.contains_key("additionalProperties") {
                map.insert("additionalProperties".to_owned(), Value::Bool(false));
            }
            map.values_mut().for_each(strict);
        }
        Value::Array(items) => items.iter_mut().for_each(strict),
        _ => {}
    }
}

/// Test helper: wraps `body` as a `raccoon.v1` document of `kind`, the way
/// the CLI prints it, and fails unless it matches the strict schema.
#[cfg(test)]
pub(crate) fn check(kind: &str, body: Value) {
    let Value::Object(mut doc) = body else {
        panic!("a document body is an object");
    };
    doc.insert("schema".to_owned(), "raccoon.v1".into());
    doc.insert("kind".to_owned(), kind.into());
    let doc = Value::Object(doc);
    let mut schema = Value::Object(document(kind).expect("known kind"));
    strict(&mut schema);
    let validator = jsonschema::validator_for(&schema).unwrap();
    let errors: Vec<String> = validator.iter_errors(&doc).map(|e| e.to_string()).collect();
    assert!(errors.is_empty(), "{kind}: {}\n{doc:#}", errors.join("\n"));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_kind_resolves_to_a_self_contained_schema() {
        let bundle: Value = serde_json::from_str(RACCOON_V1).unwrap();
        let kinds: Vec<String> = bundle["oneOf"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| {
                r["$ref"]
                    .as_str()
                    .unwrap()
                    .trim_start_matches("#/$defs/doc_")
                    .to_owned()
            })
            .collect();
        assert!(kinds.len() >= 15, "{kinds:?}");
        for kind in kinds {
            let doc = document(&kind).unwrap();
            assert_eq!(doc["properties"]["kind"]["const"], kind.as_str());
            assert!(doc.contains_key("$defs"));
        }
        assert!(document("nope").is_none());
    }

    #[test]
    fn tool_output_schemas_keep_only_what_they_reference() {
        let rules = tool_output("rules").unwrap();
        let mut names: Vec<&str> = rules["$defs"]
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        names.sort_unstable();
        assert_eq!(names, ["Risk", "Rule", "doc_error", "doc_rules"]);
        // Transitive references are kept.
        let scan = tool_output("scan").unwrap();
        for name in ["Decided", "Item", "Git", "Identity", "Totals", "Count"] {
            assert!(scan["$defs"].get(name).is_some(), "{name}");
        }
        assert!(scan["$defs"].get("Plan").is_none());
    }
}
