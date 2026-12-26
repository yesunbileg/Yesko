//! Pure, transport-independent contracts. No desktop or provider I/O.
use regex::Regex;
use serde_json::{json, Map, Value};

pub mod cli;
pub mod mcp;
pub mod omni;
pub mod wire;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fault {
    pub code: &'static str,
    pub message: String,
}

impl Fault {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
    pub fn result(&self) -> Value {
        json!({"status": self.code, "message": self.message})
    }
}

fn invalid() -> Fault {
    Fault::new("invalid_params", "Parameters do not match the contract.")
}
fn unsupported() -> Fault {
    Fault::new("unsupported", "Unknown operation or action.")
}
fn readonly_fault() -> Fault {
    Fault::new("permission_required", "This worker is read-only.")
}

#[derive(Clone, Copy)]
enum SchemaMode {
    Compact,
    Web,
    NativeRead,
}

/// Validate the supported schema subset, apply defaults, reject unknown schema keywords.
fn normalize(schema: &Value, input: &Value, mode: SchemaMode) -> Result<Value, Fault> {
    let rules = schema.as_object().ok_or_else(invalid)?;
    const SUPPORTED: &[&str] = &[
        "type",
        "properties",
        "required",
        "additionalProperties",
        "default",
        "items",
        "enum",
        "const",
        "oneOf",
        "minimum",
        "maximum",
        "minLength",
        "maxLength",
        "minItems",
        "maxItems",
        "pattern",
        "title",
        "description",
    ];
    if rules.keys().any(|k| !SUPPORTED.contains(&k.as_str())) {
        return Err(invalid());
    }
    if schema
        .get("const")
        .is_some_and(|expected| expected != input)
    {
        return Err(invalid());
    }
    if let Some(choices) = schema.get("enum") {
        if !choices.as_array().ok_or_else(invalid)?.contains(input) {
            return Err(invalid());
        }
    }
    let kind = match schema.get("type") {
        Some(kind) => kind.as_str().ok_or_else(invalid)?,
        None => {
            // Untyped alternatives and literals may appear as complete subschemas.
            if rules.keys().any(|key| {
                !matches!(
                    key.as_str(),
                    "oneOf" | "const" | "enum" | "default" | "title" | "description"
                )
            }) {
                return Err(invalid());
            }
            if let Some(branches) = schema.get("oneOf") {
                let mut matches = branches
                    .as_array()
                    .ok_or_else(invalid)?
                    .iter()
                    .filter_map(|branch| normalize(branch, input, mode).ok());
                let result = matches.next().ok_or_else(invalid)?;
                return if matches.next().is_none() {
                    Ok(result)
                } else {
                    Err(invalid())
                };
            }
            return if schema.get("const").is_some() || schema.get("enum").is_some() {
                Ok(input.clone())
            } else {
                Err(invalid())
            };
        }
    };
    if schema.get("oneOf").is_some() {
        return Err(invalid());
    }
    let check_bounds = |value: f64, min: &str, max: &str| -> Result<(), Fault> {
        if let Some(bound) = schema.get(min) {
            if value < bound.as_f64().ok_or_else(invalid)? {
                return Err(invalid());
            }
        }
        if let Some(bound) = schema.get(max) {
            if value > bound.as_f64().ok_or_else(invalid)? {
                return Err(invalid());
            }
        }
        Ok(())
    };
    match kind {
        "object" => {
            let values = input.as_object().ok_or_else(invalid)?;
            let mut output = Map::new();
            if let Some(properties) = schema.get("properties") {
                let properties = properties.as_object().ok_or_else(invalid)?;
                let required = schema
                    .get("required")
                    .map(|v| v.as_array().ok_or_else(invalid))
                    .transpose()?;
                for (k, v) in values {
                    if let Some(rule) = properties.get(k) {
                        output.insert(k.clone(), normalize(rule, v, mode)?);
                    } else if schema["additionalProperties"] == false {
                        return Err(invalid());
                    } else if schema.get("additionalProperties").is_none()
                        || schema["additionalProperties"] == true
                    {
                        output.insert(k.clone(), v.clone());
                    } else {
                        return Err(invalid());
                    }
                }
                for (k, rule) in properties {
                    if !output.contains_key(k) {
                        if let Some(default) = rule.get("default") {
                            output.insert(k.clone(), normalize(rule, default, mode)?);
                        } else if required
                            .is_some_and(|r| r.iter().any(|v| v.as_str() == Some(k.as_str())))
                        {
                            return Err(invalid());
                        }
                    }
                }
            } else {
                if schema.get("additionalProperties").is_some() || schema.get("required").is_some()
                {
                    return Err(invalid());
                }
                output = values.clone();
            }
            Ok(Value::Object(output))
        }
        "array" => {
            let values = input.as_array().ok_or_else(invalid)?;
            check_bounds(values.len() as f64, "minItems", "maxItems")?;
            let rule = schema.get("items").ok_or_else(invalid)?;
            values
                .iter()
                .map(|v| normalize(rule, v, mode))
                .collect::<Result<Vec<_>, _>>()
                .map(Value::Array)
        }
        "string" => {
            let text = input.as_str().ok_or_else(invalid)?;
            let len = match mode {
                SchemaMode::Compact => text.chars().count(),
                SchemaMode::Web => text.encode_utf16().count(),
                SchemaMode::NativeRead => text.len(),
            };
            check_bounds(len as f64, "minLength", "maxLength")?;
            if let Some(pattern) = schema.get("pattern") {
                if !Regex::new(pattern.as_str().ok_or_else(invalid)?)
                    .map_err(|_| invalid())?
                    .is_match(text)
                {
                    return Err(invalid());
                }
            }
            Ok(input.clone())
        }
        "integer" => {
            // JSON.parse/Zod accept 1.0 as an integer; Python strict int does not.
            let n = input.as_f64().ok_or_else(invalid)?;
            let is_integer = match mode {
                SchemaMode::NativeRead => input.is_u64(),
                SchemaMode::Compact => input.is_i64() || input.is_u64(),
                SchemaMode::Web => {
                    input.is_i64() || input.is_u64() || n.fract() == 0.0 && n.is_finite()
                }
            };
            if !is_integer {
                return Err(invalid());
            }
            check_bounds(n, "minimum", "maximum")?;
            Ok(input.clone())
        }
        "number" => {
            let n = input
                .as_f64()
                .filter(|n| n.is_finite())
                .ok_or_else(invalid)?;
            check_bounds(n, "minimum", "maximum")?;
            Ok(input.clone())
        }
        "boolean" if input.is_boolean() => Ok(input.clone()),
        _ => Err(invalid()),
    }
}

#[cfg(test)]
mod schema_tests {
    use super::*;

    #[test]
    fn one_of_requires_exactly_one_match() {
        let schema = json!({"oneOf":[{"const":"exact"},{"type":"string"}]});
        assert!(normalize(&schema, &json!("exact"), SchemaMode::Web).is_err());
        assert!(normalize(&schema, &json!(5), SchemaMode::Web).is_err());
        assert_eq!(
            normalize(&schema, &json!("other"), SchemaMode::Web).unwrap(),
            "other"
        );
    }
}

/// Insertion-ordered metadata registry. Runtime handlers and dependency probes
/// belong to the caller; availability must be supplied explicitly.
#[derive(Default)]
pub struct Registry {
    actions: Vec<Value>,
}

impl Registry {
    pub fn add(&mut self, mut action: Value) -> Result<(), Fault> {
        let name = action["action"]
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or_else(invalid)?;
        if self
            .actions
            .iter()
            .any(|a| a["action"].as_str() == Some(name))
        {
            return Err(Fault::new("invalid_params", "Duplicate capability."));
        }
        if !action["readonly"].is_boolean()
            || !action["description"].is_string()
            || !action["parameters"].is_object()
            || !action["availability"]["status"].is_string()
        {
            return Err(invalid());
        }
        let obj = action.as_object_mut().ok_or_else(invalid)?;
        for (k, v) in [
            ("privilege", json!("user")),
            ("dependencies", json!([])),
            (
                "verification",
                json!("Result includes backend exit status; inspect state after changes."),
            ),
            ("undo", Value::Null),
            ("idempotent", json!(false)),
            ("example", Value::Null),
        ] {
            obj.entry(k.to_owned()).or_insert(v);
        }
        self.actions.push(action);
        Ok(())
    }
    pub fn get(&self, name: &str, readonly: bool) -> Result<&Value, Fault> {
        let found = self
            .actions
            .iter()
            .find(|a| a["action"].as_str() == Some(name))
            .ok_or_else(unsupported)?;
        if readonly && found["readonly"] != true {
            return Err(readonly_fault());
        }
        Ok(found)
    }
    pub fn validate(&self, name: &str, params: &Value, readonly: bool) -> Result<Value, Fault> {
        normalize(
            &self.get(name, readonly)?["parameters"],
            params,
            SchemaMode::Compact,
        )
    }
    pub fn discover(
        &self,
        query: &str,
        action: &str,
        offset: usize,
        limit: usize,
        readonly: bool,
    ) -> Result<Value, Fault> {
        if !action.is_empty() {
            return self.get(action, readonly).cloned();
        }
        let query = query.to_lowercase();
        let words: Vec<_> = query.split_whitespace().collect();
        let found: Vec<_> = self
            .actions
            .iter()
            .filter(|a| {
                let text = format!(
                    "{} {}",
                    a["action"].as_str().unwrap_or_default(),
                    a["description"].as_str().unwrap_or_default()
                )
                .to_lowercase();
                (!readonly || a["readonly"] == true) && words.iter().all(|w| text.contains(*w))
            })
            .collect();
        let items: Vec<_> = found
            .iter()
            .skip(offset)
            .take(limit)
            .map(|a| {
                let mut row = a["availability"].as_object().cloned().unwrap_or_default();
                row.insert("action".into(), a["action"].clone());
                row.insert("readonly".into(), a["readonly"].clone());
                Value::Object(row)
            })
            .collect();
        let next = offset.saturating_add(limit);
        Ok(
            json!({"items": items, "total": found.len(), "next": (next < found.len()).then_some(next)}),
        )
    }
}
