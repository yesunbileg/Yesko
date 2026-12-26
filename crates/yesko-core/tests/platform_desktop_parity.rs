use std::collections::{HashSet, VecDeque};
use yesko_core::platform::{accessibility::*, background::*};

#[test]
fn guarantee_cannot_be_overridden() {
    assert!(Mode::parse(" yes ")
        .unwrap()
        .decide(true, Some(false))
        .is_err());
    assert_eq!(Mode::Automatic.decide(false, None), Ok(true));
    assert_eq!(Mode::Off.decide(false, Some(true)), Ok(true));
    assert!(Mode::parse("typo").is_err());
}
#[test]
fn workspace_order_and_exclusion() {
    let selectors = selectors("099-97,name:private").unwrap();
    let shown = [Workspace {
        id: 99,
        name: "99".into(),
    }];
    let clients = [Client {
        workspace: Workspace {
            id: 98,
            name: "98".into(),
        },
        address: "human".into(),
        tags: vec![],
    }];
    assert_eq!(
        next_workspace(&selectors, 1, &clients, &HashSet::new(), &shown, |_| true).unwrap(),
        "97"
    );
    assert!(yesko_core::platform::background::selectors("0,99").is_err());
    assert!(yesko_core::platform::background::selectors("1-1001").is_err());
}
#[derive(Default)]
struct Fake {
    replies: VecDeque<Result<Value, Error>>,
    calls: Vec<String>,
}
impl Transport for Fake {
    fn call(
        &mut self,
        _: &Object,
        interface: &str,
        member: &str,
        _: &str,
        _: &[Value],
    ) -> Result<Value, Error> {
        self.calls.push(format!("{interface}.{member}"));
        self.replies.pop_front().expect("unexpected call")
    }
}
#[test]
fn password_and_dry_run_do_not_issue_mutations() {
    let obj = Object::new(":1.2", "/test");
    let mut api = Accessibility::new(Fake::default());
    assert!(api.do_action(&obj, 0, true).is_err());
    assert!(api.grab_focus(&obj, true).is_err());
    assert!(api.transport().calls.is_empty());
    api.transport().replies.push_back(Ok(Value::U32(40)));
    assert!(api.insert_text(&obj, "synthetic", false, false).is_err());
    assert_eq!(api.transport().calls.len(), 1);
}
#[test]
fn refusal_is_distinct_from_transport_failure() {
    let mut fake = Fake::default();
    fake.replies
        .push_back(Err(Error::Refused("missing interface".into())));
    fake.replies
        .push_back(Err(Error::Transport("timeout".into())));
    let mut api = Accessibility::new(fake);
    let obj = Object::new(":1.2", "/test");
    assert_eq!(api.do_action(&obj, 0, false), Ok(false));
    assert_eq!(
        api.do_action(&obj, 0, false),
        Err(Error::Transport("timeout".into()))
    );
}
#[test]
fn toolkit_length_is_not_character_count() {
    assert_eq!(insert_length("é😀", "GTK"), Ok(6));
    assert_eq!(insert_length("é😀", "Qt"), Ok(3));
}
#[test]
fn traversal_handles_cycles_and_reports_budget() {
    let a = Object::new(":1.2", "/a");
    let b = Object::new(":1.2", "/b");
    let (nodes, truncated) = walk(a.clone(), 2, |n| {
        Ok(if n == &a {
            vec![b.clone()]
        } else {
            vec![a.clone()]
        })
    })
    .unwrap();
    assert_eq!(nodes, vec![a.clone(), b.clone()]);
    assert!(!truncated);
    assert!(walk(a, 1, |_| Ok(vec![b.clone()])).unwrap().1);
}
