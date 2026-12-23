mod observe;
pub use observe::{
    activate_owner_ui_node, discover_owner_ui_socket, inspect_owner_ui, observe_owner_window,
    ForegroundWindow, StructureNode, StructureSnapshot, UiNode, UiSnapshot,
};

use std::collections::HashSet;
pub const ACCESSIBLE: &str = "org.a11y.atspi.Accessible";
pub const ACTION: &str = "org.a11y.atspi.Action";
pub const COMPONENT: &str = "org.a11y.atspi.Component";
pub const TEXT: &str = "org.a11y.atspi.Text";
pub const EDITABLE: &str = "org.a11y.atspi.EditableText";
pub const APPLICATION: &str = "org.a11y.atspi.Application";
pub const ROOT: &str = "/org/a11y/atspi/accessible/root";
pub const PASSWORD_ROLE: u32 = 40;
pub const WALK_BUDGET: usize = 2000;
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Object {
    pub service: String,
    pub path: String,
}
impl Object {
    pub fn new(service: &str, path: &str) -> Self {
        Self {
            service: service.into(),
            path: path.into(),
        }
    }
}
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Bool(bool),
    U32(u32),
    I32(i32),
    String(String),
    Path(String),
    Array(Vec<Value>),
    Struct(Vec<Value>),
    F64(f64),
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    Refused(String),
    Transport(String),
    Protocol(&'static str),
    Policy(&'static str),
}
/// A native bus adapter must return the single reply argument, unwrapping variants.
/// It must distinguish explicit remote errors from uncertain delivery or disconnect.
pub trait Transport {
    fn call(
        &mut self,
        object: &Object,
        interface: &str,
        member: &str,
        signature: &str,
        args: &[Value],
    ) -> Result<Value, Error>;
}
pub struct Accessibility<T> {
    bus: T,
}
impl<T: Transport> Accessibility<T> {
    pub fn new(bus: T) -> Self {
        Self { bus }
    }
    pub fn transport(&mut self) -> &mut T {
        &mut self.bus
    }
    pub fn property(&mut self, obj: &Object, interface: &str, name: &str) -> Result<Value, Error> {
        self.bus.call(
            obj,
            "org.freedesktop.DBus.Properties",
            "Get",
            "ss",
            &[Value::String(interface.into()), Value::String(name.into())],
        )
    }
    pub fn role(&mut self, obj: &Object) -> Result<u32, Error> {
        match self.bus.call(obj, ACCESSIBLE, "GetRole", "", &[])? {
            Value::U32(n) => Ok(n),
            _ => Err(Error::Protocol("expected role")),
        }
    }
    pub fn name(&mut self, obj: &Object) -> Result<String, Error> {
        match self.property(obj, ACCESSIBLE, "Name") {
            Ok(Value::String(s)) => Ok(s),
            Err(Error::Refused(_)) => Ok(String::new()),
            Err(e) => Err(e),
            _ => Err(Error::Protocol("expected name")),
        }
    }
    pub fn children(&mut self, obj: &Object) -> Result<Vec<Object>, Error> {
        let list = match self.bus.call(obj, ACCESSIBLE, "GetChildren", "", &[]) {
            Ok(Value::Array(list)) => list,
            Err(Error::Refused(_)) => return Ok(vec![]),
            Err(e) => return Err(e),
            _ => return Err(Error::Protocol("expected children")),
        };
        list.into_iter()
            .map(|v| match v {
                Value::Struct(pair) => match pair.as_slice() {
                    [Value::String(s), Value::Path(p)] => Ok(Object::new(s, p)),
                    _ => Err(Error::Protocol("invalid child pair")),
                },
                _ => Err(Error::Protocol("invalid child")),
            })
            .collect()
    }
    pub fn apps(&mut self) -> Result<Vec<Object>, Error> {
        self.children(&Object::new("org.a11y.atspi.Registry", ROOT))
    }
    pub fn states(&mut self, obj: &Object) -> Result<HashSet<u32>, Error> {
        let words = match self.bus.call(obj, ACCESSIBLE, "GetState", "", &[]) {
            Ok(Value::Array(w)) => w,
            Err(Error::Refused(_)) => return Ok(HashSet::new()),
            Err(e) => return Err(e),
            _ => return Err(Error::Protocol("expected state words")),
        };
        if words.len() > 2 {
            return Err(Error::Protocol("oversized state words"));
        }
        let mut out = HashSet::new();
        for (i, word) in words.into_iter().enumerate() {
            if let Value::U32(w) = word {
                for bit in 0..32 {
                    if w & (1u32 << bit) != 0 {
                        out.insert(i as u32 * 32 + bit);
                    }
                }
            } else {
                return Err(Error::Protocol("invalid state word"));
            }
        }
        Ok(out)
    }
    pub fn extents(&mut self, obj: &Object) -> Result<Option<[i32; 4]>, Error> {
        match self
            .bus
            .call(obj, COMPONENT, "GetExtents", "u", &[Value::U32(1)])
        {
            Ok(Value::Struct(v)) => match v.as_slice() {
                [Value::I32(x), Value::I32(y), Value::I32(w), Value::I32(h)] => Ok(
                    if *w > 0
                        && *h > 0
                        && (-20000..=20000).contains(x)
                        && (-20000..=20000).contains(y)
                    {
                        Some([*x, *y, *w, *h])
                    } else {
                        None
                    },
                ),
                _ => Err(Error::Protocol("invalid extents")),
            },
            Err(Error::Refused(_)) => Ok(None),
            Err(e) => Err(e),
            _ => Err(Error::Protocol("invalid extents")),
        }
    }
    pub fn do_action(&mut self, obj: &Object, index: i32, dry_run: bool) -> Result<bool, Error> {
        if dry_run {
            return Err(Error::Policy("dry run"));
        }
        if index < 0 {
            return Err(Error::Policy("negative action index"));
        }
        boolean(
            self.bus
                .call(obj, ACTION, "DoAction", "i", &[Value::I32(index)]),
        )
    }
    pub fn grab_focus(&mut self, obj: &Object, dry_run: bool) -> Result<bool, Error> {
        if dry_run {
            return Err(Error::Policy("dry run"));
        }
        boolean(self.bus.call(obj, COMPONENT, "GrabFocus", "", &[]))
    }
    pub fn insert_text(
        &mut self,
        obj: &Object,
        text: &str,
        dry_run: bool,
        password_consent: bool,
    ) -> Result<bool, Error> {
        if dry_run {
            return Err(Error::Policy("dry run"));
        }
        let role = self.role(obj)?;
        if role == PASSWORD_ROLE && !password_consent {
            return Err(Error::Policy("password consent required"));
        }
        if !matches!(role, 40 | 61 | 79) {
            return Err(Error::Policy("not a known text role"));
        }
        let caret = match self.property(obj, TEXT, "CaretOffset")? {
            Value::I32(n) => n.max(0),
            _ => return Err(Error::Protocol("invalid caret")),
        };
        let root = Object::new(&obj.service, ROOT);
        let toolkit = match self.property(&root, APPLICATION, "ToolkitName")? {
            Value::String(s) => s,
            _ => return Err(Error::Protocol("invalid toolkit")),
        };
        let length = insert_length(text, &toolkit)?;
        boolean(self.bus.call(
            obj,
            EDITABLE,
            "InsertText",
            "isi",
            &[
                Value::I32(caret),
                Value::String(text.into()),
                Value::I32(length),
            ],
        ))
    }
    pub fn text_of(&mut self, obj: &Object) -> Result<String, Error> {
        let role = self.role(obj)?;
        if role == PASSWORD_ROLE || !matches!(role, 61 | 79) {
            return Err(Error::Policy("text read forbidden for role"));
        }
        let n = match self.property(obj, TEXT, "CharacterCount")? {
            Value::I32(n) if n >= 0 => n,
            _ => return Err(Error::Protocol("invalid character count")),
        };
        match self
            .bus
            .call(obj, TEXT, "GetText", "ii", &[Value::I32(0), Value::I32(n)])?
        {
            Value::String(s) => Ok(s),
            _ => Err(Error::Protocol("invalid text")),
        }
    }
}
fn boolean(reply: Result<Value, Error>) -> Result<bool, Error> {
    match reply {
        Ok(Value::Bool(b)) => Ok(b),
        Err(Error::Refused(_)) => Ok(false),
        Err(e) => Err(e),
        _ => Err(Error::Protocol("expected boolean")),
    }
}
pub fn insert_length(text: &str, toolkit: &str) -> Result<i32, Error> {
    let n = if toolkit.eq_ignore_ascii_case("qt") {
        text.encode_utf16().count()
    } else {
        text.len()
    };
    i32::try_from(n).map_err(|_| Error::Policy("text too long"))
}
pub fn clickable(states: &HashSet<u32>) -> bool {
    states.contains(&25) && states.contains(&30) && (states.contains(&8) || states.contains(&24))
}
pub fn walk(
    root: Object,
    budget: usize,
    mut children: impl FnMut(&Object) -> Result<Vec<Object>, Error>,
) -> Result<(Vec<Object>, bool), Error> {
    let mut stack = vec![root];
    let mut seen = HashSet::new();
    let mut nodes = Vec::new();
    while let Some(node) = stack.pop() {
        if seen.contains(&node) {
            continue;
        }
        if nodes.len() >= budget {
            return Ok((nodes, true));
        }
        seen.insert(node.clone());
        stack.extend(children(&node)?.into_iter().rev());
        nodes.push(node);
    }
    Ok((nodes, false))
}

#[cfg(test)]
#[path = "accessibility/observe_tests.rs"]
mod observe_tests;
