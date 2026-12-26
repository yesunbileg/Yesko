//! Owner-provisioned private MCP modules. Discovery is static and never launches a donor.
//! The public HTTP/OAuth registry does not register these tools.
use crate::dispatch::{Registry, Tool, ToolFailure};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::OnceLock;

mod blender;
mod messenger;
#[cfg(test)]
mod tests;
mod transport;

pub(crate) const IDS: [&str; 2] = ["Blender", "Messenger"];
const DEFAULT_PAGE: usize = 8;
const MAX_PAGE: usize = 16;
const MAX_ARGS_BYTES: usize = 16 * 1024;

#[derive(Clone, Copy, Debug)]
enum Module {
    Blender,
    Messenger,
}
impl Module {
    fn id(self) -> &'static str {
        match self {
            Self::Blender => IDS[0],
            Self::Messenger => IDS[1],
        }
    }
    fn key(self) -> &'static str {
        match self {
            Self::Blender => "blender",
            Self::Messenger => "messenger",
        }
    }
    fn validate(self, action: &str, args: &Value) -> Result<(), &'static str> {
        match self {
            Self::Blender => blender::validate_call(action, args),
            Self::Messenger => messenger::validate_call(action, args),
        }
    }
    fn catalog(self) -> Result<&'static [Action], ToolFailure> {
        static B: OnceLock<Result<Vec<Action>, ()>> = OnceLock::new();
        static M: OnceLock<Result<Vec<Action>, ()>> = OnceLock::new();
        let (slot, src, expected) = match self {
            Self::Blender => (&B, blender::CATALOG, 21),
            Self::Messenger => (&M, messenger::CATALOG, 23),
        };
        slot.get_or_init(|| {
            let mut v: Vec<Action> = serde_json::from_str(src).map_err(|_| ())?;
            v.sort_by(|a, b| a.name.cmp(&b.name));
            if v.len() != expected
                || v.windows(2).any(|w| w[0].name == w[1].name)
                || v.iter().any(|a| {
                    !valid_name(&a.name)
                        || a.summary.trim().is_empty()
                        || !matches!(a.effect.as_str(), "read" | "write" | "external")
                        || a.input_schema.get("type").and_then(Value::as_str) != Some("object")
                })
            {
                return Err(());
            }
            Ok(v)
        })
        .as_ref()
        .map(Vec::as_slice)
        .map_err(|_| ToolFailure::Backend)
    }
}

#[derive(Deserialize)]
struct Action {
    name: String,
    summary: String,
    effect: String,
    #[serde(rename = "inputSchema")]
    input_schema: Value,
    #[serde(default, rename = "callSchema")]
    call_schema: Option<Value>,
    supported: bool,
    #[serde(default)]
    reason: Option<String>,
}
fn valid_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

enum Request<'a> {
    List { offset: usize, limit: usize },
    Describe(&'a str),
    Call(&'a str, &'a Value),
}
impl<'a> Request<'a> {
    fn parse(v: &'a Value) -> Result<Self, ToolFailure> {
        let obj = v.as_object().ok_or(ToolFailure::InvalidArguments)?;
        let mode = obj
            .get("mode")
            .and_then(Value::as_str)
            .ok_or(ToolFailure::InvalidArguments)?;
        let only = |keys: &[&str]| obj.keys().all(|k| keys.contains(&k.as_str()));
        let name = || {
            obj.get("action")
                .and_then(Value::as_str)
                .filter(|v| valid_name(v))
                .ok_or(ToolFailure::InvalidArguments)
        };
        let num = |key: &str, def: usize, max: usize| -> Result<usize, ToolFailure> {
            match obj.get(key) {
                None => Ok(def),
                Some(x) => x
                    .as_u64()
                    .and_then(|n| usize::try_from(n).ok())
                    .filter(|n| *n <= max)
                    .ok_or(ToolFailure::InvalidArguments),
            }
        };
        match mode {
            "list" if only(&["mode", "offset", "limit"]) => {
                let offset = num("offset", 0, 65535)?;
                let limit = num("limit", DEFAULT_PAGE, MAX_PAGE)?;
                if limit == 0 {
                    return Err(ToolFailure::InvalidArguments);
                }
                Ok(Self::List { offset, limit })
            }
            "describe" if only(&["mode", "action"]) => Ok(Self::Describe(name()?)),
            "call" if only(&["mode", "action", "arguments"]) => {
                let args = obj
                    .get("arguments")
                    .filter(|a| a.is_object())
                    .ok_or(ToolFailure::InvalidArguments)?;
                // Bound shape before serializing or handing it to any backend.
                fn bounded(v: &Value, depth: usize, leaves: &mut usize) -> bool {
                    if depth > 8 || *leaves >= 512 {
                        return false;
                    }
                    *leaves += 1;
                    match v {
                        Value::Object(o) => {
                            o.len() <= 64
                                && o.iter()
                                    .all(|(k, v)| k.len() <= 128 && bounded(v, depth + 1, leaves))
                        }
                        Value::Array(a) => {
                            a.len() <= 128 && a.iter().all(|v| bounded(v, depth + 1, leaves))
                        }
                        Value::String(s) => s.len() <= 8192,
                        _ => true,
                    }
                }
                if !bounded(args, 0, &mut 0)
                    || serde_json::to_vec(args)
                        .map_err(|_| ToolFailure::InvalidArguments)?
                        .len()
                        > MAX_ARGS_BYTES
                {
                    return Err(ToolFailure::InvalidArguments);
                }
                Ok(Self::Call(name()?, args))
            }
            _ => Err(ToolFailure::InvalidArguments),
        }
    }
}

fn descriptor(m: Module) -> Value {
    json!({
        "name":m.id(),
        "description":format!("{} module: list short action summaries, describe one action, or call an owner-enabled action.",m.id()),
        "annotations":{"readOnlyHint":false,"destructiveHint":true,"openWorldHint":true},
        "inputSchema":{"type":"object","additionalProperties":false,"required":["mode"],"properties":{
            "mode":{"type":"string","enum":["list","describe","call"]},
            "action":{"type":"string","minLength":1,"maxLength":64},
            "arguments":{"type":"object"},
            "offset":{"type":"integer","minimum":0,"maximum":65535},
            "limit":{"type":"integer","minimum":1,"maximum":MAX_PAGE}
        }}
    })
}
fn discovery(body: Value) -> Value {
    // Keep the donor reference in structuredContent. Text clients need
    // Blender's narrower callSchema, never the donor's unapproved variants.
    // Messenger validates inputSchema itself, so keep it in both views.
    let text = if body["module"] == Module::Blender.id() && body.get("name").is_some() {
        let mut fields = body
            .as_object()
            .expect("action description")
            .iter()
            .map(|(key, value)| (key.as_str(), value))
            .collect::<std::collections::BTreeMap<_, _>>();
        fields.remove("inputSchema");
        fields.remove("nativeDescription");
        serde_json::to_string(&fields).expect("JSON action fields")
    } else {
        body.to_string()
    };
    let mut result = json!({"content":[{"type":"text"}],"isError":false});
    result["content"][0]["text"] = Value::String(text);
    result["structuredContent"] = body;
    result
}
fn policy_reason(module: Module, name: &str) -> &'static str {
    match (module, name) {
        (Module::Messenger, "send_message" | "reply_message" | "react_message") => {
            "Outbound effects require a trusted approval for the exact action and recipient."
        }
        (Module::Messenger, "start_listener" | "stop_listener" | "recover_listener") => {
            "Persistent listener control is outside the private read-action policy."
        }
        (Module::Messenger, "download_captured_media") => {
            "Writing private media artifacts is not enabled by this module."
        }
        (Module::Messenger, _) => {
            "Broad archive, unscoped update, or online diagnostic action is not enabled."
        }
        (Module::Blender, "exec" | "batch") => {
            "Arbitrary code or composite dispatch is not exposed."
        }
        (Module::Blender, "session") => {
            "The owner selects the Blender resource; callers cannot switch, launch, or close it."
        }
        (Module::Blender, "assets" | "file" | "render" | "bake") => {
            "Unrestricted external assets, file I/O, exports and render jobs are not exposed."
        }
        (Module::Blender, _) => "This native operation has no approved bounded action contract.",
    }
}

fn summary(module: Module, a: &Action, allowed: &[String]) -> Value {
    let enabled = allowed.iter().any(|id| id == &a.name);
    let scope = match (module, a.name.as_str()) {
        (Module::Messenger,"read_messages"|"read_recipient_replies") =>
            "Read this owner's captured messages for a supplied thread. Enabling the action is account-scoped, not a per-thread grant.".to_owned(),
        (Module::Blender,"material") =>
            "Apply bounded material edits in the dedicated scene. Other objects sharing that material can change; see callSchema.".to_owned(),
        (Module::Blender,"look") =>
            "Inspect bounded views; the donor may use temporary cameras/files while producing a preview. See callSchema.".to_owned(),
        (Module::Blender,_) if a.call_schema.is_some() => format!("Bounded {} operations only; use describe and follow callSchema.", a.name),
        _ => a.summary.chars().take(160).collect::<String>(),
    };
    let mut v = json!({"name":a.name,"summary":scope,
                     "effect":a.effect,"supported":a.supported,"enabled":enabled,"callable":enabled && a.supported});
    if !a.supported {
        v["reason"] = json!(a
            .reason
            .as_deref()
            .unwrap_or_else(|| policy_reason(module, &a.name)));
    } else if !enabled {
        v["reason"] = json!("Not enabled by the owner's module configuration.");
    }
    v
}

fn route(
    module: Module,
    request: Request<'_>,
    allowed: &[String],
    invoke: impl FnOnce(&str, &Value, bool) -> Result<Value, ToolFailure>,
) -> Result<Value, ToolFailure> {
    let catalog = module.catalog()?;
    let find = |name: &str| {
        catalog
            .iter()
            .find(|a| a.name == name)
            .ok_or(ToolFailure::InvalidParams("Unknown module action."))
    };
    match request {
        Request::List { offset, limit } => {
            let actions: Vec<_> = catalog
                .iter()
                .skip(offset)
                .take(limit)
                .map(|a| summary(module, a, allowed))
                .collect();
            let end = offset.saturating_add(actions.len());
            Ok(discovery(
                json!({"module":module.id(),"total":catalog.len(),"actions":actions,"nextOffset":(end<catalog.len()).then_some(end)}),
            ))
        }
        Request::Describe(name) => {
            let a = find(name)?;
            let mut v = summary(module, a, allowed);
            v["module"] = json!(module.id());
            v["inputSchema"] = a.input_schema.clone();
            v["nativeDescription"] = json!(a.summary);
            v["permissionScope"] = json!("Action capability under the owner's private policy; not a live backend availability check.");
            if let Some(schema) = &a.call_schema {
                v["callSchema"] = schema.clone();
            }
            Ok(discovery(v))
        }
        Request::Call(name, args) => {
            let a = find(name)?;
            if !a.supported || !allowed.iter().any(|v| v == name) {
                return Err(ToolFailure::PermissionRequired);
            }
            module
                .validate(name, args)
                .map_err(ToolFailure::InvalidParams)?;
            invoke(name, args, a.effect != "read")
        }
    }
}

pub(crate) fn register(reg: &mut Registry, secure: bool) -> Result<(), &'static str> {
    for m in [Module::Blender, Module::Messenger] {
        reg.register(Tool::new(
            descriptor(m),
            |v| Request::parse(v).map(|_| ()),
            move |args, ctx| {
                if ctx.is_cancelled() || ctx.remote_identity().is_some() {
                    return Err(ToolFailure::PermissionRequired);
                }
                let request = Request::parse(&args)?;
                let (allowed, policy_error) = match transport::allowed_actions(m.key(), secure) {
                    Ok(names) => (names, false),
                    Err(err) if matches!(&request, Request::Call(_, _)) => {
                        return Err(ToolFailure::External(err));
                    }
                    Err(_) => (Vec::new(), true),
                };
                let result = route(m, request, &allowed, |action, params, is_write| {
                    if ctx.is_cancelled() {
                        return Err(ToolFailure::PermissionRequired);
                    }
                    transport::invoke(m.key(), action, params, is_write, secure, &|| {
                        ctx.is_cancelled()
                    })
                    .map_err(ToolFailure::External)
                })?;
                if policy_error {
                    let mut body = result["structuredContent"].clone();
                    body["policyStatus"] = json!("unavailable");
                    Ok(discovery(body))
                } else {
                    Ok(result)
                }
            },
        )?)?;
    }
    Ok(())
}
