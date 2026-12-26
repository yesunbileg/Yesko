//! Reference-aware validation of static parameter descendants.
//!
//! This is an adapter helper, not a replacement for the production registry's
//! canonical action schema or full resolved-value validation. Registry adapters
//! construct the shape from their typed contracts and supply strict leaf checks.
//! Call after workflow reference syntax and ordering have been validated.

use crate::exec::omni_workflow::Fault;
use serde_json::Value;

pub type ValueCheck = fn(&Value) -> Result<(), Fault>;
pub type KeyCheck = fn(&str) -> Result<(), Fault>;

pub struct Field<'a> {
    pub name: &'a str,
    /// Ordered accepted input paths, including the canonical name if enabled.
    /// A path can select nested object keys or list indexes.
    pub inputs: &'a [&'a [PathPart<'a>]],
    pub required: bool,
    pub schema: &'a Shape<'a>,
}

pub enum PathPart<'a> {
    Key(&'a str),
    Index(usize),
}

pub enum Extra<'a> {
    Ignore,
    Forbid,
    Validate(&'a Shape<'a>),
}

pub enum Shape<'a> {
    Any,
    /// Strict scalar or opaque type validator. Nested unresolved references in
    /// opaque values are rejected rather than silently accepting bad siblings.
    Leaf(ValueCheck),
    Array {
        item: &'a Shape<'a>,
        min: usize,
        max: usize,
    },
    Map {
        key: KeyCheck,
        item: &'a Shape<'a>,
        min: usize,
        max: usize,
    },
    Object {
        fields: &'a [Field<'a>],
        extra: Extra<'a>,
    },
    Union(&'a [&'a Shape<'a>]),
}

fn invalid(message: impl Into<String>) -> Fault {
    Fault::new("invalid_params", message)
}

fn is_ref(value: &Value) -> bool {
    value
        .as_object()
        .is_some_and(|map| map.len() == 1 && map.get("$ref").is_some_and(Value::is_string))
}

fn contains_ref(value: &Value) -> bool {
    match value {
        Value::Object(map) => map.contains_key("$ref") || map.values().any(contains_ref),
        Value::Array(items) => items.iter().any(contains_ref),
        _ => false,
    }
}

fn select<'v, 'a>(value: &'v Value, path: &[PathPart<'a>]) -> Option<(&'a str, &'v Value)> {
    let PathPart::Key(root) = path.first()? else {
        return None;
    };
    let mut current = value.get(*root)?;
    for part in &path[1..] {
        current = match part {
            PathPart::Key(key) => current.get(*key)?,
            PathPart::Index(index) => current.get(*index)?,
        };
    }
    Some((*root, current))
}

fn length(size: usize, min: usize, max: usize) -> Result<(), Fault> {
    if (min..=max).contains(&size) {
        Ok(())
    } else {
        Err(invalid("Container length outside allowed range."))
    }
}

/// Validate all statically known descendants while deferring whole reference
/// placeholders. Callers must still run full action validation after resolution.
/// All paths are explicit; missing required fields and unknown fields are checked
/// even if other values are references. Only schema-supported references defer.
pub fn validate_static(shape: &Shape<'_>, value: &Value) -> Result<(), Fault> {
    if is_ref(value) {
        return Ok(());
    }
    match shape {
        Shape::Any => Ok(()),
        Shape::Leaf(check) => {
            if contains_ref(value) {
                return Err(invalid(
                    "Cannot validate static fields for this parameter type.",
                ));
            }
            check(value)
        }
        Shape::Array { item, min, max } => {
            let items = value
                .as_array()
                .ok_or_else(|| invalid("Expected an array."))?;
            length(items.len(), *min, *max)?;
            for value in items {
                validate_static(item, value)?;
            }
            Ok(())
        }
        Shape::Map {
            key,
            item,
            min,
            max,
        } => {
            let map = value
                .as_object()
                .ok_or_else(|| invalid("Expected an object."))?;
            length(map.len(), *min, *max)?;
            for (name, value) in map {
                key(name)?;
                validate_static(item, value)?;
            }
            Ok(())
        }
        Shape::Object { fields, extra } => {
            let map = value
                .as_object()
                .ok_or_else(|| invalid("Expected an object."))?;
            let mut used = std::collections::HashSet::new();
            for field in *fields {
                if let Some((root, item)) = field.inputs.iter().find_map(|path| select(value, path))
                {
                    used.insert(root);
                    validate_static(field.schema, item)?;
                } else if field.required {
                    return Err(invalid(format!("Missing required field: {}.", field.name)));
                }
            }
            for (key, item) in map {
                if !used.contains(key.as_str()) {
                    match extra {
                        Extra::Ignore => {}
                        Extra::Forbid => return Err(invalid(format!("Unknown field: {key}."))),
                        Extra::Validate(shape) => validate_static(shape, item)?,
                    }
                }
            }
            Ok(())
        }
        Shape::Union(options) => {
            if options
                .iter()
                .any(|shape| validate_static(shape, value).is_ok())
            {
                Ok(())
            } else {
                Err(invalid("Static fields do not match any allowed type."))
            }
        }
    }
}
