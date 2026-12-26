use super::observe::{
    activate_with_bus, inspect_with_bus, with_bus, ForegroundWindow, StructureNode,
};
use super::{Error, Object, Transport, Value, ACCESSIBLE, ACTION, ROOT};
use std::collections::HashMap;

const BROKER: &str = "org.freedesktop.DBus";
const PROPERTIES: &str = "org.freedesktop.DBus.Properties";
const REGISTRY: &str = ":1.1";
const OWNER: &str = ":1.2";
const OTHER: &str = ":1.3";
const VISIBLE: u32 = (1 << 25) | (1 << 30);
const ACTIVE: u32 = 1 << 1;
const WINDOW: &str = "/fixture/window";
const PASSWORD: &str = "/fixture/password";
const EDITABLE: &str = "/fixture/editable";
const BUTTON: &str = "/fixture/button";
const HIDDEN: &str = "/fixture/hidden";
const INACTIVE: &str = "/fixture/inactive";
const FOREIGN_CHILD: &str = "/fixture/foreign";
const WRONG_PARENT: &str = "/fixture/wrong_parent";

#[derive(Default)]
struct Row {
    role: u32,
    states: u32,
    parent: Option<Object>,
    children: Vec<Object>,
    count_override: Option<i32>,
}

#[derive(Default)]
struct FakeBus {
    rows: HashMap<Object, Row>,
    calls: Vec<(Object, String)>,
    action_reply: Option<Result<Value, Error>>,
    button_high_state: u32,
}

fn node(path: &str) -> Object {
    Object::new(OWNER, path)
}

fn pair(obj: &Object) -> Value {
    Value::Struct(vec![
        Value::String(obj.service.clone()),
        Value::Path(obj.path.clone()),
    ])
}

impl Transport for &mut FakeBus {
    fn call(
        &mut self,
        obj: &Object,
        iface: &str,
        method: &str,
        signature: &str,
        args: &[Value],
    ) -> Result<Value, Error> {
        let operation = if let [_, Value::String(prop)] = args {
            prop.as_str()
        } else {
            method
        };
        self.calls.push((obj.clone(), operation.into()));
        if obj.service == BROKER {
            assert_eq!(iface, BROKER);
            assert_eq!(signature, "s");
            let [Value::String(name)] = args else {
                panic!("invalid broker arguments");
            };
            return Ok(match (method, name.as_str()) {
                ("GetNameOwner", "org.a11y.atspi.Registry") => Value::String(REGISTRY.into()),
                ("GetConnectionUnixUser", OWNER) => Value::U32(1000),
                ("GetConnectionUnixUser", OTHER) => Value::U32(1001),
                // Matching PID alone must not authorize a different Unix owner.
                ("GetConnectionUnixProcessID", OWNER | OTHER) => Value::U32(2000),
                _ => panic!("unexpected broker method"),
            });
        }
        let row = self.rows.get(obj).expect("unscoped AT-SPI query");
        if obj.path == BUTTON {
            if let (PROPERTIES, "Get", "ss", [Value::String(interface), Value::String(field)]) =
                (iface, method, signature, args)
            {
                if interface == ACTION && field == "NActions" {
                    return Ok(Value::I32(1));
                }
            }
            if (iface, method, signature, args) == (ACTION, "DoAction", "i", &[Value::I32(0)][..]) {
                return self.action_reply.take().expect("unexpected UI action");
            }
        }
        Ok(match (iface, method, signature, args) {
            (PROPERTIES, "Get", "ss", [Value::String(interface), Value::String(field)])
                if interface == ACCESSIBLE =>
            {
                match field.as_str() {
                    "ChildCount" => {
                        assert!(!matches!(
                            obj.path.as_str(),
                            PASSWORD | EDITABLE | HIDDEN | INACTIVE
                        ));
                        Value::I32(row.count_override.unwrap_or(row.children.len() as i32))
                    }
                    "Parent" => pair(row.parent.as_ref().expect("unexpected parent query")),
                    _ => panic!("forbidden property"),
                }
            }
            (ACCESSIBLE, "GetChildAtIndex", "i", [Value::I32(i)]) => {
                pair(row.children.get(*i as usize).expect("child cap exceeded"))
            }
            (ACCESSIBLE, "GetRole", "", []) => Value::U32(row.role),
            (ACCESSIBLE, "GetState", "", []) => {
                let high = if obj.path == BUTTON {
                    self.button_high_state
                } else {
                    0
                };
                Value::Array(vec![Value::U32(row.states), Value::U32(high)])
            }
            _ => panic!("forbidden AT-SPI operation"),
        })
    }
}

fn fixture() -> FakeBus {
    let mut bus = FakeBus::default();
    bus.rows.insert(
        Object::new(REGISTRY, ROOT),
        Row {
            children: vec![Object::new(OTHER, ROOT), node(ROOT)],
            ..Row::default()
        },
    );
    bus.rows.insert(
        node(ROOT),
        Row {
            children: vec![node(INACTIVE), node(WINDOW)],
            ..Row::default()
        },
    );
    bus.rows.insert(
        node(INACTIVE),
        Row {
            role: 23,
            states: VISIBLE,
            parent: Some(node(ROOT)),
            ..Row::default()
        },
    );
    bus.rows.insert(
        node(WINDOW),
        Row {
            role: 23,
            states: VISIBLE | ACTIVE,
            parent: Some(node(ROOT)),
            children: vec![
                node(PASSWORD),
                node(EDITABLE),
                node(BUTTON),
                node(HIDDEN),
                Object::new(OTHER, FOREIGN_CHILD),
                node(WRONG_PARENT),
            ],
            count_override: None,
        },
    );
    for (path, role, states, parent) in [
        (PASSWORD, 40, VISIBLE | (1 << 12), WINDOW),
        (EDITABLE, 39, VISIBLE | (1 << 7), WINDOW),
        (BUTTON, 43, VISIBLE | (1 << 12) | (1 << 24), WINDOW),
        (HIDDEN, 43, 1 << 30, WINDOW),
        (WRONG_PARENT, 43, VISIBLE, INACTIVE),
    ] {
        bus.rows.insert(
            node(path),
            Row {
                role,
                states,
                parent: Some(node(parent)),
                ..Row::default()
            },
        );
    }
    bus
}

fn foreground() -> ForegroundWindow {
    ForegroundWindow {
        owner_uid: 1000,
        pid: 2000,
        process_birth: 7,
        session: "owner-desktop".into(),
        window: "window-generation-1".into(),
    }
}

fn action_fixture() -> FakeBus {
    let mut bus = fixture();
    bus.rows.get_mut(&node(WINDOW)).unwrap().children = vec![node(BUTTON)];
    bus.rows.get_mut(&node(BUTTON)).unwrap().states |= 1 << 8;
    bus
}

#[test]
fn owner_ui_action_is_one_shot_and_only_exact_verified_button() {
    let mut bus = action_fixture();
    let snapshot = inspect_with_bus(1000, |_| Ok(foreground()), |_| Ok(&mut bus)).unwrap();
    assert_eq!(snapshot.nodes().len(), 2);
    assert!(snapshot.nodes()[1].actionable);
    assert!(!snapshot.nodes()[0].actionable);
    assert!(!snapshot.truncated());
    assert!(!bus.calls.iter().any(|(_, call)| call == "DoAction"));
    bus.action_reply = Some(Ok(Value::Bool(true)));
    assert!(activate_with_bus(1000, snapshot, 1, |_| Ok(foreground()), |_| Ok(&mut bus)).unwrap());
    assert_eq!(
        bus.calls
            .iter()
            .filter(|(obj, method)| obj.path == BUTTON && method == "DoAction")
            .count(),
        1
    );
}

#[test]
fn owner_ui_action_rejects_redacted_subtrees_and_changed_identity() {
    let mut bus = fixture();
    let snapshot = inspect_with_bus(1000, |_| Ok(foreground()), |_| Ok(&mut bus)).unwrap();
    assert!(snapshot.nodes().iter().all(|node| !node.actionable));
    assert!(activate_with_bus(1000, snapshot, 3, |_| Ok(foreground()), |_| Ok(&mut bus)).is_err());
    assert!(!bus.calls.iter().any(|(_, call)| call == "DoAction"));

    let mut bus = action_fixture();
    let snapshot = inspect_with_bus(1000, |_| Ok(foreground()), |_| Ok(&mut bus)).unwrap();
    assert!(activate_with_bus(
        1000,
        snapshot,
        1,
        |_| {
            let mut current = foreground();
            current.process_birth += 1;
            Ok(current)
        },
        |_| Ok(&mut bus)
    )
    .is_err());
    assert!(!bus.calls.iter().any(|(_, call)| call == "DoAction"));
}

#[test]
fn owner_ui_action_rejects_changed_role_focus_and_cross_app_tree() {
    let mut bus = action_fixture();
    let snapshot = inspect_with_bus(1000, |_| Ok(foreground()), |_| Ok(&mut bus)).unwrap();
    bus.rows.get_mut(&node(BUTTON)).unwrap().role = 40;
    assert!(activate_with_bus(1000, snapshot, 1, |_| Ok(foreground()), |_| Ok(&mut bus)).is_err());
    assert!(!bus.calls.iter().any(|(_, call)| call == "DoAction"));

    let mut bus = action_fixture();
    let snapshot = inspect_with_bus(1000, |_| Ok(foreground()), |_| Ok(&mut bus)).unwrap();
    let mut checks = 0;
    assert!(activate_with_bus(
        1000,
        snapshot,
        1,
        |_| {
            checks += 1;
            let mut current = foreground();
            if checks >= 3 {
                current.window = "other-window".into();
            }
            Ok(current)
        },
        |_| Ok(&mut bus)
    )
    .is_err());
    assert!(!bus.calls.iter().any(|(_, call)| call == "DoAction"));

    let mut bus = action_fixture();
    let snapshot = inspect_with_bus(1000, |_| Ok(foreground()), |_| Ok(&mut bus)).unwrap();
    bus.rows
        .get_mut(&node(WINDOW))
        .unwrap()
        .children
        .push(Object::new(OTHER, FOREIGN_CHILD));
    assert!(activate_with_bus(1000, snapshot, 1, |_| Ok(foreground()), |_| Ok(&mut bus)).is_err());
    assert!(!bus.calls.iter().any(|(_, call)| call == "DoAction"));
    assert!(!bus.calls.iter().any(|(obj, _)| obj.service == OTHER));
}

#[test]
fn owner_ui_action_never_retries_uncertain_transport_or_unavailable_foreground() {
    let mut bus = action_fixture();
    let snapshot = inspect_with_bus(1000, |_| Ok(foreground()), |_| Ok(&mut bus)).unwrap();
    bus.action_reply = Some(Err(Error::Transport("synthetic timeout".into())));
    assert_eq!(
        activate_with_bus(1000, snapshot, 1, |_| Ok(foreground()), |_| Ok(&mut bus)),
        Err(Error::Transport(
            "UI action outcome unknown; do not retry".into()
        ))
    );
    assert_eq!(
        bus.calls
            .iter()
            .filter(|(_, method)| method == "DoAction")
            .count(),
        1
    );

    let mut bus = action_fixture();
    let snapshot = inspect_with_bus(1000, |_| Ok(foreground()), |_| Ok(&mut bus)).unwrap();
    assert!(activate_with_bus(
        1000,
        snapshot,
        1,
        |_| Err(Error::Policy("synthetic cancellation")),
        |_| -> Result<&mut FakeBus, Error> {
            panic!("must not connect when foreground authorization is absent")
        },
    )
    .is_err());
    assert!(!bus.calls.iter().any(|(_, call)| call == "DoAction"));
}

#[test]
fn owner_ui_bounded_structure_never_offers_actions_for_partial_trees() {
    let mut bus = action_fixture();
    let window = bus.rows.get_mut(&node(WINDOW)).unwrap();
    window.count_override = Some(17);
    window.children.resize(16, node(BUTTON));
    let snapshot = inspect_with_bus(1000, |_| Ok(foreground()), |_| Ok(&mut bus)).unwrap();
    assert!(snapshot.truncated());
    assert!(snapshot.nodes().iter().all(|node| !node.actionable));
    assert!(!bus.calls.iter().any(|(_, call)| call == "DoAction"));
}

#[test]
fn owner_ui_read_only_high_word_is_never_actionable() {
    let mut bus = action_fixture();
    bus.button_high_state = 1 << (43 - 32);
    let snapshot = inspect_with_bus(1000, |_| Ok(foreground()), |_| Ok(&mut bus)).unwrap();
    assert!(!snapshot.nodes()[1].actionable);
    assert!(activate_with_bus(1000, snapshot, 1, |_| Ok(foreground()), |_| Ok(&mut bus)).is_err());
    assert!(!bus.calls.iter().any(|(_, method)| method == "DoAction"));

    let mut bus = action_fixture();
    let snapshot = inspect_with_bus(1000, |_| Ok(foreground()), |_| Ok(&mut bus)).unwrap();
    bus.button_high_state = 1 << (43 - 32);
    assert!(activate_with_bus(1000, snapshot, 1, |_| Ok(foreground()), |_| Ok(&mut bus)).is_err());
    assert!(!bus.calls.iter().any(|(_, method)| method == "DoAction"));
}

#[test]
fn owner_accessibility_selects_one_visible_window_and_never_reads_content() {
    let mut bus = fixture();
    let snapshot = with_bus(1000, |_| Ok(foreground()), |_| Ok(&mut bus)).unwrap();
    assert_eq!(
        snapshot.nodes,
        [
            StructureNode {
                parent: None,
                role: 23,
                focused: false,
                redacted: false,
            },
            StructureNode {
                parent: Some(0),
                role: 40,
                focused: false,
                redacted: true,
            },
            StructureNode {
                parent: Some(0),
                role: 39,
                focused: false,
                redacted: true,
            },
            StructureNode {
                parent: Some(0),
                role: 43,
                focused: true,
                redacted: false,
            },
        ]
    );
    assert!(!snapshot.truncated);
    assert!(!bus.calls.iter().any(|(obj, _)| obj.service == OTHER));
}

#[test]
fn owner_accessibility_disallows_changed_and_ambiguous_foreground() {
    let mut bus = fixture();
    let mut reads = 0;
    let result = with_bus(
        1000,
        |_| {
            reads += 1;
            let mut window = foreground();
            if reads >= 3 {
                window.process_birth = 8;
            }
            Ok(window)
        },
        |_| Ok(&mut bus),
    );
    assert!(matches!(result, Err(Error::Policy(_))));

    let mut bus = fixture();
    bus.rows.get_mut(&node(INACTIVE)).unwrap().states |= ACTIVE;
    let result = with_bus(1000, |_| Ok(foreground()), |_| Ok(&mut bus));
    assert!(matches!(result, Err(Error::Policy(_))));
    assert!(!bus.calls.iter().any(|(obj, _)| obj.path == PASSWORD));
}

#[test]
fn owner_accessibility_limits_inventory_and_tree_fanout() {
    let mut bus = fixture();
    let root = Object::new(REGISTRY, ROOT);
    bus.rows.get_mut(&root).unwrap().count_override = Some(i32::MAX);
    let result = with_bus(1000, |_| Ok(foreground()), |_| Ok(&mut bus));
    assert!(matches!(result, Err(Error::Policy(_))));
    assert!(!bus.calls.iter().any(|(_, call)| call == "GetChildAtIndex"));

    let mut bus = fixture();
    let window = bus.rows.get_mut(&node(WINDOW)).unwrap();
    window.count_override = Some(i32::MAX);
    window.children.resize(16, node(BUTTON));
    let snapshot = with_bus(1000, |_| Ok(foreground()), |_| Ok(&mut bus)).unwrap();
    assert!(snapshot.truncated);
    assert_eq!(
        bus.calls
            .iter()
            .filter(|(obj, method)| obj.path == WINDOW && method == "GetChildAtIndex")
            .count(),
        16
    );
}
