use serde_json::{json, Value};
use yesko_core::integrations::browser::{adapt_arguments, Browser, BrowserBackend, Fault, TOOLS};

#[derive(Default)]
struct Fake {
    calls: Vec<(String, Value)>,
    fail_select: bool,
}
impl BrowserBackend for Fake {
    fn call(&mut self, tool: &str, args: Value) -> Result<Value, Fault> {
        let failed = self.fail_select && tool == "browser_tabs" && args["action"] == "select";
        self.calls.push((tool.to_owned(), args));
        Ok(json!({"status": if failed { "failed" } else { "ok" }, "content": []}))
    }
    fn close(&mut self) {}
}

#[test]
fn explicit_tab_selection_precedes_each_mutation() {
    let mut b = Browser::with_backend(Fake::default());
    b.invoke(
        "browser.navigate",
        json!({"tab":2,"url":"https://example.invalid"}),
    )
    .unwrap();
    b.invoke(
        "browser.click",
        json!({"tab":2,"ref":"e1","element":"button"}),
    )
    .unwrap();
    b.invoke(
        "browser.fill",
        json!({"tab":3,"ref":"e2","element":"field","text":"synthetic"}),
    )
    .unwrap();
    assert_eq!(
        b.backend().calls,
        vec![
            (
                "browser_tabs".to_owned(),
                json!({"action":"select","index":2})
            ),
            (
                "browser_navigate".to_owned(),
                json!({"url":"https://example.invalid"})
            ),
            (
                "browser_tabs".to_owned(),
                json!({"action":"select","index":2})
            ),
            (
                "browser_click".to_owned(),
                json!({"ref":"e1","element":"button"})
            ),
            (
                "browser_tabs".to_owned(),
                json!({"action":"select","index":3})
            ),
            (
                "browser_type".to_owned(),
                json!({"ref":"e2","element":"field","text":"synthetic","submit":false})
            ),
        ]
    );
}

#[test]
fn failed_selection_stops_mutation_and_preserves_result() {
    let mut b = Browser::with_backend(Fake {
        fail_select: true,
        ..Fake::default()
    });
    let f = b
        .invoke(
            "browser.click",
            json!({"tab":0,"ref":"e1","element":"button"}),
        )
        .unwrap_err();
    assert_eq!(f.code, "stale_reference");
    assert_eq!(f.result.unwrap()["status"], "failed");
    assert_eq!(b.backend().calls.len(), 1);
}

#[test]
fn invalid_arguments_do_not_contact_backend() {
    let mut b = Browser::with_backend(Fake::default());
    for (name, args) in [
        ("browser.navigate", json!({"tab":-1,"url":"x"})),
        ("browser.navigate", json!({"tab":0})),
        (
            "browser.fill",
            json!({"tab":0,"ref":"e","element":"f","text":"x","submit":"yes"}),
        ),
        ("browser.tab", json!({"operation":"list"})),
        ("browser.tab", json!({"operation":"close","tab":-1})),
    ] {
        assert_eq!(b.invoke(name, args).unwrap_err().code, "invalid_params");
    }
    assert!(b.backend().calls.is_empty());
}

#[test]
fn readonly_actions_and_tab_operations_match_gateway_contract() {
    let mut b = Browser::with_backend(Fake::default());
    b.invoke("browser.tabs", json!({})).unwrap();
    b.invoke("browser.snapshot", json!({})).unwrap();
    b.invoke("browser.tab", json!({"operation":"new"})).unwrap();
    b.invoke("browser.tab", json!({"operation":"close","tab":4}))
        .unwrap();
    assert_eq!(
        b.backend().calls,
        vec![
            ("browser_tabs".to_owned(), json!({"action":"list"})),
            ("browser_snapshot".to_owned(), json!({})),
            ("browser_tabs".to_owned(), json!({"action":"new","index":0})),
            (
                "browser_tabs".to_owned(),
                json!({"action":"close","index":4})
            ),
        ]
    );
    assert_eq!(TOOLS.iter().filter(|t| t.readonly).count(), 2);
    assert!(TOOLS
        .iter()
        .all(|t| t.readonly == t.idempotent && t.resource == "browser-session"));
}

#[test]
fn schema_migration_only_renames_when_target_replaces_ref() {
    let args = json!({"ref":"e1","element":"button"});
    assert_eq!(
        adapt_arguments(&json!({"properties":{"target":{}}}), args.clone()),
        json!({"target":"e1","element":"button"})
    );
    assert_eq!(
        adapt_arguments(&json!({"properties":{"target":{},"ref":{}}}), args.clone()),
        args
    );
    assert_eq!(adapt_arguments(&json!({}), args.clone()), args);
}
