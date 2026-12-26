//! Private Blender contract pinned to EL4CTEO/rust-blender-mcp v0.5.0,
//! 9feab48b0562fda7ccab701a8498ae91c248ac11. Native descriptions/schemas
//! were captured with JSON-RPC initialize and tools/list only, in an
//! isolated process with no reachable Blender. No lazy describe call
//! spawns Blender or reads a scene.
//!
//! Discovery and execution are different contracts: inputSchema is the
//! original donor data; only the narrow callSchema is enforced at call
//! time. The caller still owns consent, PID binding and process isolation.

use serde_json::Value;
use std::sync::OnceLock;

pub(super) const CATALOG: &str = include_str!("blender.json");

const NAME_PATTERN: &str = "^[A-Za-z0-9_](?:[A-Za-z0-9_ -]*[A-Za-z0-9_-])?$";
const SELECTOR_PATTERN: &str = "^[A-Za-z0-9_](?:[A-Za-z0-9._ -]*[A-Za-z0-9_-])?$";
const TARGET_PATTERN: &str = "^object:[A-Za-z0-9_](?:[A-Za-z0-9._ -]*[A-Za-z0-9_-])?$";

static ENTRIES: OnceLock<Option<Vec<Value>>> = OnceLock::new();

fn name_matches(pattern: &str, text: &str) -> bool {
    let (text, dot) = match pattern {
        NAME_PATTERN => (text, false),
        SELECTOR_PATTERN => (text, true),
        TARGET_PATTERN => {
            let Some(name) = text.strip_prefix("object:") else {
                return false;
            };
            (name, true)
        }
        _ => return false,
    };
    let b = text.as_bytes();
    if !(1..=63).contains(&b.len()) {
        return false;
    }
    (b[0].is_ascii_alphanumeric() || b[0] == b'_')
        && (b[b.len() - 1].is_ascii_alphanumeric() || matches!(b[b.len() - 1], b'_' | b'-'))
        && b.iter().all(|x| {
            x.is_ascii_alphanumeric() || matches!(x, b' ' | b'_' | b'-') || (dot && *x == b'.')
        })
}

// Only evaluate the vocabulary of our immutable callSchema, never a donor
// schema or an incoming schema. Unknown keywords/types fail closed. Every
// array/number/name has a size/range cap; every object leaf denies extra keys.
fn matches_schema(schema: &Value, value: &Value, depth: u8) -> bool {
    if depth > 24 {
        return false;
    }
    let Some(s) = schema.as_object() else {
        return false;
    };
    const KNOWN: &[&str] = &[
        "type",
        "properties",
        "required",
        "additionalProperties",
        "items",
        "minItems",
        "maxItems",
        "uniqueItems",
        "minLength",
        "maxLength",
        "pattern",
        "minimum",
        "maximum",
        "const",
        "enum",
        "oneOf",
        "anyOf",
        "description",
    ];
    if s.is_empty() || !s.keys().all(|key| KNOWN.contains(&key.as_str())) {
        return false;
    }
    if s.get("const").is_some_and(|v| v != value) {
        return false;
    }
    if s.get("enum")
        .is_some_and(|v| !v.as_array().is_some_and(|x| x.contains(value)))
    {
        return false;
    }
    if s.get("required").is_some_and(|r| {
        !r.as_array().is_some_and(|keys| {
            value.as_object().is_some_and(|o| {
                keys.iter()
                    .all(|key| key.as_str().is_some_and(|key| o.contains_key(key)))
            })
        })
    }) {
        return false;
    }
    if s.get("oneOf").is_some_and(|r| {
        !r.as_array().is_some_and(|xs| {
            xs.iter()
                .filter(|x| matches_schema(x, value, depth + 1))
                .count()
                == 1
        })
    }) {
        return false;
    }
    if s.get("anyOf").is_some_and(|r| {
        !r.as_array()
            .is_some_and(|xs| xs.iter().any(|x| matches_schema(x, value, depth + 1)))
    }) {
        return false;
    }
    match s.get("type").and_then(Value::as_str) {
        None => s.len() == 1 && s.contains_key("required"),
        Some("object") => {
            let Some(o) = value.as_object() else {
                return false;
            };
            if let Some(props) = s.get("properties").and_then(Value::as_object) {
                s.get("additionalProperties") == Some(&Value::Bool(false))
                    && o.iter().all(|(k, v)| {
                        props
                            .get(k)
                            .is_some_and(|rule| matches_schema(rule, v, depth + 1))
                    })
            } else {
                // The only property-less object nodes are validated oneOf
                // wrappers, whose alternatives are complete object schemas.
                s.contains_key("oneOf") && o.len() <= 16
            }
        }
        Some("array") => {
            let (Some(items), Some(min), Some(max), Some(rule)) = (
                value.as_array(),
                s.get("minItems").and_then(Value::as_u64),
                s.get("maxItems").and_then(Value::as_u64),
                s.get("items"),
            ) else {
                return false;
            };
            (min..=max).contains(&(items.len() as u64))
                && items.iter().all(|v| matches_schema(rule, v, depth + 1))
                && (s.get("uniqueItems") != Some(&Value::Bool(true))
                    || items
                        .iter()
                        .enumerate()
                        .all(|(i, v)| !items[..i].contains(v)))
        }
        Some("string") => {
            let Some(v) = value.as_str() else {
                return false;
            };
            if s.contains_key("const") || s.contains_key("enum") {
                return v.len() <= 64;
            }
            let (Some(min), Some(max), Some(pattern)) = (
                s.get("minLength").and_then(Value::as_u64),
                s.get("maxLength").and_then(Value::as_u64),
                s.get("pattern").and_then(Value::as_str),
            ) else {
                return false;
            };
            (min..=max).contains(&(v.len() as u64)) && name_matches(pattern, v)
        }
        Some(t @ ("number" | "integer")) => {
            let (Some(x), Some(min), Some(max)) = (
                value.as_f64(),
                s.get("minimum").and_then(Value::as_f64),
                s.get("maximum").and_then(Value::as_f64),
            ) else {
                return false;
            };
            x.is_finite()
                && (min..=max).contains(&x)
                && (t == "number" || value.is_i64() || value.is_u64())
        }
        Some("boolean") => value.is_boolean(),
        _ => false,
    }
}

pub(super) fn validate_call(action: &str, args: &Value) -> Result<(), &'static str> {
    if !args.is_object() {
        return Err("Blender arguments must be a JSON object");
    }
    let entries = ENTRIES
        .get_or_init(|| serde_json::from_str(CATALOG).ok())
        .as_ref()
        .ok_or("invalid bundled Blender catalog")?;
    let Some(entry) = entries
        .iter()
        .find(|item| item["name"].as_str() == Some(action))
    else {
        return Err("unknown Blender action");
    };
    if entry["supported"] != Value::Bool(true) {
        return Err("Blender action is discoverable but disabled by private policy");
    }
    let rule = entry
        .get("callSchema")
        .ok_or("missing Blender call policy")?;
    if matches_schema(rule, args, 0) {
        Ok(())
    } else {
        Err("invalid arguments for this Blender action; use its callSchema")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn catalog_lists_only_validated_donor_tools() {
        let items: Vec<Value> = serde_json::from_str(CATALOG).unwrap();
        assert_eq!(items.len(), 21);
        let supported: Vec<_> = items
            .iter()
            .filter(|e| e["supported"] == true)
            .map(|e| (e["name"].as_str().unwrap(), e["effect"].as_str().unwrap()))
            .collect();
        assert_eq!(
            supported,
            [
                ("animate", "write"),
                ("inspect", "read"),
                ("look", "read"),
                ("material", "write"),
                ("measure", "read"),
                ("mesh_edit", "write"),
                ("modifier", "write"),
                ("object", "write"),
                ("scene", "read"),
                ("uv", "write")
            ]
        );
        for entry in &items {
            assert!(entry["inputSchema"].is_object());
            assert!(!entry["summary"].as_str().unwrap().is_empty());
            if entry["supported"] == true {
                assert_eq!(entry["callSchema"]["type"], "object");
            } else {
                assert!(entry.get("callSchema").is_none());
                assert!(validate_call(entry["name"].as_str().unwrap(), &json!({})).is_err());
            }
        }
        // A valid upstream Exec schema is visible, but it never authorizes a call.
        let exec = items.iter().find(|e| e["name"] == "exec").unwrap();
        assert!(exec["inputSchema"]["properties"]["code"].is_object());
    }

    #[test]
    fn accepts_read_calls_with_donor_field_names() {
        for (tool, args) in [
            ("scene", json!({})),
            (
                "scene",
                json!({"fields":["loc","dims","geo"],"name":"Desk block.001","types":["MESH"],"limit":12,"offset":0,"selected":false}),
            ),
            (
                "inspect",
                json!({"action":"mesh","object":"YESKO_FIXTURE_Cube","world":true}),
            ),
            (
                "measure",
                json!({"action":"bounds","objects":["YESKO_FIXTURE_Cube"]}),
            ),
            (
                "measure",
                json!({"action":"distance","objects":["Desk block","Desk block.001"]}),
            ),
        ] {
            assert_eq!(validate_call(tool, &args), Ok(()), "{tool}");
        }
    }

    #[test]
    fn accepts_bounded_generic_primitive_creation() {
        for args in [
            json!({"action":"create","kind":"cube","name":"YESKO_FIXTURE_Cube","location":[4,0,3],"options":{"size":2}}),
            json!({"action":"create","kind":"plane","name":"Desk panel","rotation":[0,0,90],"scale":[2,1,1]}),
            json!({"action":"create","kind":"uv_sphere","name":"Round knob","options":{"radius":0.3,"segments":24,"ring_count":12}}),
            json!({"action":"create","kind":"cylinder","name":"Desk-leg_01","options":{"radius":0.2,"depth":2,"vertices":20}}),
        ] {
            assert_eq!(validate_call("object", &args), Ok(()));
        }
    }

    #[test]
    fn read_routes_reject_writes_arbitrary_fields_and_bulk_paths() {
        for (name, args) in [
            ("scene", json!({"view_layer_action":"delete"})),
            ("scene", json!({"instances":true})),
            ("scene", json!({"fields":["evaluated"]})),
            ("scene", json!({"limit":101})),
            ("scene", json!({"offset":10001})),
            ("scene", json!({"fields":["geo","geo"]})),
            ("scene", json!({"selected":null})),
            ("inspect", json!({"action":"docs","query":"*"})),
            (
                "inspect",
                json!({"action":"mesh","object":"Fixture","include":["verts"]}),
            ),
            (
                "inspect",
                json!({"action":"mesh","object":"Fixture","evaluated":true}),
            ),
            (
                "inspect",
                json!({"action":"mesh","object":"/tmp/fixture.blend"}),
            ),
            ("measure", json!({"action":"bounds","objects":["*"]})),
            ("measure", json!({"action":"bounds","objects":["A","A"]})),
            ("measure", json!({"action":"distance","objects":["A"]})),
            (
                "measure",
                json!({"action":"distance","objects":["A","B","C"]}),
            ),
            ("measure", json!({"action":"bounds","objects":[""]})),
            (
                "measure",
                json!({"action":"bounds","objects":["A"],"ground":["B"]}),
            ),
            ("measure", json!({"action":"raycast","objects":["A"]})),
            ("scene", json!([])),
        ] {
            assert!(validate_call(name, &args).is_err(), "{name} {args}");
        }
    }

    #[test]
    fn primitive_constraints_fail_closed() {
        for args in [
            json!({"kind":"cube","name":"Desk block"}),
            json!({"action":"delete","kind":"cube","name":"Desk block"}),
            json!({"action":"create","kind":"text","name":"Desk block"}),
            json!({"action":"create","kind":"cube","name":"  "}),
            json!({"action":"create","kind":"cube","name":"C:\u{0000}Users"}),
            json!({"action":"create","kind":"cube","name":"Desk\nblock"}),
            json!({"action":"create","kind":"cube","name":"x".repeat(64)}),
            json!({"action":"create","kind":"cube","name":"Desk","options":{"enter_editmode":true}}),
            json!({"action":"create","kind":"cube","name":"Desk","options":{"size":0}}),
            json!({"action":"create","kind":"cube","name":"Desk","collection_instance":true}),
            json!({"action":"create","kind":"cube","name":"Desk","location":[1001,0,0]}),
            json!({"action":"create","kind":"cube","name":"Desk","location":[0,0]}),
            json!({"action":"create","kind":"cube","name":"Desk","scale":[-1,1,1]}),
            json!({"action":"create","kind":"plane","name":"Desk","options":{"radius":1}}),
            json!({"action":"create","kind":"uv_sphere","name":"Desk","options":{"segments":65}}),
            json!({"action":"create","kind":"cylinder","name":"Desk","options":{"vertices":3.5}}),
            json!({"action":"create","kind":"cylinder","name":"Desk","options":{"depth":null}}),
        ] {
            assert!(validate_call("object", &args).is_err(), "{args}");
        }
    }

    #[test]
    fn no_unvalidated_donor_or_wire_actions_dispatch() {
        for action in [
            "exec",
            "batch",
            "file",
            "assets",
            "session",
            "render",
            "nodes",
            "undo",
            "set",
            "bake",
            "stage",
            "Ping",
            "Shutdown",
            "tools/call",
            " SCENE ",
        ] {
            assert!(validate_call(action, &json!({})).is_err(), "{action}");
        }
    }

    #[test]
    fn a_larger_but_bounded_general_modeling_workflow_is_callable() {
        for (name, args) in [
            (
                "object",
                json!({"action":"transform","objects":["Desk block.001"],"rotation":[0,5,90]}),
            ),
            (
                "modifier",
                json!({"action":"add","objects":["Desk block"],"type":"BEVEL","props":{"width":0.05,"segments":3}}),
            ),
            (
                "material",
                json!({"action":"set","name":"Blue","objects":["Desk block"],"base_color":[0.1,0.4,0.9],"roughness":0.4}),
            ),
            (
                "mesh_edit",
                json!({"op":"shade_smooth","objects":["Desk block"]}),
            ),
            (
                "uv",
                json!({"method":"smart","objects":["Desk block"],"margin":0.01}),
            ),
            (
                "animate",
                json!({"action":"key","target":"object:Desk block","keys":[{"path":"location","frame":10,"value":[0,0,1]}]}),
            ),
            (
                "look",
                json!({"view":"angles","angles":["iso","top"],"targets":["Desk block"],"size":384}),
            ),
        ] {
            assert_eq!(validate_call(name, &args), Ok(()), "{name} {args}");
        }
    }

    #[test]
    fn discovery_does_not_allow_risky_donor_subactions() {
        for (name, args) in [
            (
                "object",
                json!({"action":"transform","objects":["Desk block"]}),
            ),
            (
                "modifier",
                json!({"action":"add","type":"NODES","objects":["Desk"],"props":{"node_group":"Anything"}}),
            ),
            (
                "modifier",
                json!({"action":"add","type":"SUBSURF","objects":["Desk"],"props":{"levels":99}}),
            ),
            (
                "material",
                json!({"action":"set","name":"Paint","objects":["Desk"],"textures":{"base_color":"/some/file"}}),
            ),
            (
                "mesh_edit",
                json!({"op":"set_geometry","objects":["Desk"],"verts":[[1,2,3]],"faces":[]}),
            ),
            (
                "uv",
                json!({"method":"transfer","objects":["Desk"],"source":"Other"}),
            ),
            (
                "animate",
                json!({"action":"key","target":"object:Desk","keys":[{"path":"data.filepath","frame":1,"value":[1,2,3]}]}),
            ),
            (
                "animate",
                json!({"action":"key","target":"scene","keys":[{"path":"location","frame":1,"value":[1,2,3]}]}),
            ),
            ("look", json!({"view":"image","targets":["/some/file.png"]})),
            (
                "look",
                json!({"view":"angles","angles":["iso"],"overlay":"/some/file.png"}),
            ),
        ] {
            assert!(validate_call(name, &args).is_err(), "{name} {args}");
        }
    }
}
