use yesko_mcp::omni_legacy::*;

#[derive(Default)]
struct Backend {
    calls: Vec<String>,
    unavailable: Option<&'static str>,
}

impl LegacyBackend for Backend {
    type Schema = &'static str;
    type Arguments = ();
    type Structured = u32;
    type Error = &'static str;

    fn schema(&self, name: &str, _readonly: bool) -> Option<Self::Schema> {
        if self.unavailable == Some(name) {
            None
        } else {
            Some("fixture-schema")
        }
    }

    fn description(&self, _name: &str, readonly: bool) -> Option<String> {
        Some(if readonly { "read only" } else { "normal" }.into())
    }

    fn call(&mut self, name: &str, _args: ()) -> Result<LegacyResult<u32>, Self::Error> {
        self.calls.push(name.into());
        Ok(LegacyResult::Text {
            text: "dispatched; effect unknown".into(),
            outcome: Outcome::Unverified,
        })
    }
}

fn app(readonly: bool, clipboard: bool) -> LegacyApp<&'static str> {
    LegacyApp::build(
        &Backend::default(),
        "fixture",
        "0",
        "base",
        readonly,
        clipboard,
    )
    .unwrap()
}

#[test]
fn catalog_order_and_double_gate() {
    let names = |app: LegacyApp<&str>| app.tools().iter().map(|t| t.spec.name).collect::<Vec<_>>();
    let observe = vec![
        "codex_usage",
        "desktop",
        "screenshot",
        "zoom",
        "ui",
        "marks",
        "binds",
        "wait_for",
    ];
    assert_eq!(names(app(true, true)), observe);
    assert_eq!(names(app(true, false)), observe);
    let mut full = observe;
    full.extend([
        "chatgpt_agent",
        "agent",
        "opencode",
        "pointer",
        "keyboard",
        "click_ui",
        "hypr",
        "launch",
        "sequence",
    ]);
    assert_eq!(names(app(false, false)), full);
    full.push("clipboard");
    assert_eq!(names(app(false, true)), full);
}

#[test]
fn registration_metadata_preserves_explicit_vs_unspecified_hints() {
    let app = app(false, true);
    let tool = |name| {
        app.tools()
            .iter()
            .find(|t| t.spec.name == name)
            .unwrap()
            .spec
    };
    assert_eq!(
        tool("codex_usage").annotations.destructive_hint,
        Some(false)
    );
    assert_eq!(tool("desktop").annotations.destructive_hint, None);
    assert_eq!(tool("desktop").annotations.open_world_hint, Some(false));
    assert_eq!(tool("keyboard").annotations.open_world_hint, None);
    assert_eq!(tool("agent").annotations.open_world_hint, Some(true));
    for name in [
        "codex_usage",
        "screenshot",
        "zoom",
        "chatgpt_agent",
        "agent",
        "opencode",
    ] {
        assert_eq!(tool(name).structured_output, StructuredOutput::Disabled);
    }
    assert_eq!(tool("desktop").structured_output, StructuredOutput::Enabled);
    assert_eq!(tool("keyboard").structured_output, StructuredOutput::Infer);
}

#[test]
fn unregistered_calls_never_reach_backend_and_unknown_is_not_retried() {
    let mut backend = Backend::default();
    let readonly = app(true, true);
    assert!(matches!(
        readonly.call(&mut backend, "clipboard", ()),
        Err(DispatchError::UnavailableTool)
    ));
    assert!(matches!(
        readonly.call(&mut backend, "agent", ()),
        Err(DispatchError::UnavailableTool)
    ));
    assert!(backend.calls.is_empty());
    let writable = app(false, false);
    let result = writable.call(&mut backend, "agent", ()).unwrap();
    assert_eq!(result.outcome(), Outcome::Unverified);
    assert_eq!(backend.calls, vec!["agent".to_owned()]);
}

#[test]
fn missing_schema_fails_closed() {
    let backend = Backend {
        unavailable: Some("keyboard"),
        ..Backend::default()
    };
    assert!(matches!(
        LegacyApp::build(&backend, "fixture", "0", "base", false, false),
        Err(BuildError::MissingSchema("keyboard"))
    ));
    assert!(LegacyApp::build(&backend, "fixture", "0", "base", true, true).is_ok());
}

#[test]
fn typed_outcomes_preserve_wire_content_without_text_heuristics() {
    let blocks = vec![
        ContentBlock::Text("literal failure".into()),
        ContentBlock::Image {
            data: "YWJj".into(),
            mime_type: "image/png".into(),
        },
    ];
    let result = LegacyResult::<u32>::Content {
        blocks: blocks.clone(),
        outcome: Outcome::Failed,
    };
    assert_eq!(result.outcome(), Outcome::Failed);
    assert_eq!(result.into_wire(), WireResult::Content(blocks));
    let text = LegacyResult::<u32>::Text {
        text: "failure".into(),
        outcome: Outcome::Unclassified,
    };
    assert_eq!(text.outcome(), Outcome::Unclassified);
    assert_eq!(text.into_wire(), WireResult::Text("failure".into()));
    let structured = LegacyResult::Structured(42_u32);
    assert_eq!(structured.into_wire(), WireResult::Structured(42));
}

#[test]
fn mode_specific_instructions_and_descriptions() {
    let readonly = app(true, true);
    assert_eq!(readonly.instructions(), "base");
    assert_eq!(readonly.tools()[1].description, "read only");
    let writable = app(false, false);
    assert!(writable
        .instructions()
        .contains("Unknown remote outcomes must never be auto-retried."));
    assert_eq!(writable.tools()[1].description, "normal");
    assert_eq!(writable.name(), "fixture");
    assert_eq!(writable.version(), "0");
    for yes in ["1", "TRUE", "yes", "On"] {
        assert!(enabled_flag(yes));
    }
    for no in ["", "0", " true ", "false"] {
        assert!(!enabled_flag(no));
    }
}

struct IncompleteBackend;
impl LegacyBackend for IncompleteBackend {
    type Schema = ();
    type Arguments = ();
    type Structured = ();
    type Error = ();
    fn schema(&self, _: &str, _: bool) -> Option<()> {
        Some(())
    }
    fn description(&self, _: &str, _: bool) -> Option<String> {
        None
    }
    fn call(&mut self, _: &str, _: ()) -> Result<LegacyResult<()>, ()> {
        Err(())
    }
}

#[test]
fn missing_description_fails_closed() {
    assert!(matches!(
        LegacyApp::build(&IncompleteBackend, "fixture", "0", "base", true, false),
        Err(BuildError::MissingDescription("codex_usage"))
    ));
}

#[test]
fn snapshot_profile_help_and_native_descriptions() {
    use yesko_mcp::omni_legacy::profile::{native_description, BackgroundMode, LegacyProfile};
    let mut profile = LegacyProfile {
        readonly: false,
        clipboard: true,
        dry_run: true,
        background: BackgroundMode::Guarantee,
        agent_workspaces: " 88,89 ",
    };
    let backend = Backend::default();
    let app = LegacyApp::build_from_profile(&backend, "fixture", "0", &profile).unwrap();
    assert!(app
        .instructions()
        .contains("only agent OMNIMCP_AGENT_WORKSPACES=88,89"));
    assert!(app.instructions().contains("DRY RUN IS ON"));
    assert!(app
        .instructions()
        .ends_with("Unknown remote outcomes must never be auto-retried.\n"));
    assert_eq!(app.tools().len(), 18);
    assert_eq!(app.tools()[0].description, "normal");
    assert_eq!(
        app.tools()[1].description,
        native_description("desktop", false).unwrap()
    );
    assert_eq!(native_description("agent", false), None);
    profile.readonly = true;
    let app = LegacyApp::build_from_profile(&backend, "fixture", "0", &profile).unwrap();
    assert_eq!(app.tools().len(), 8);
    assert!(app.instructions().starts_with("READ-ONLY MODE:"));
    assert!(!app.instructions().contains("DRY RUN"));
    assert!(!app.instructions().contains("Background is"));
    assert!(!app.instructions().contains("Use opencode"));
    assert_eq!(
        app.tools()[1].description,
        native_description("desktop", true).unwrap()
    );
    assert_ne!(
        native_description("desktop", true),
        native_description("desktop", false)
    );
    assert_eq!(
        native_description("wait_for", true),
        native_description("wait_for", false)
    );
}

#[test]
fn background_mode_and_default_workspace_text() {
    use yesko_mcp::omni_legacy::profile::{BackgroundMode, LegacyProfile};
    let mut profile = LegacyProfile {
        readonly: false,
        clipboard: false,
        dry_run: false,
        background: BackgroundMode::Auto,
        agent_workspaces: "   ",
    };
    assert!(profile
        .base_instructions()
        .contains("workspaces 99 down to 90"));
    profile.background = BackgroundMode::Off;
    assert!(profile.base_instructions().contains("Background is off"));
    profile.background = BackgroundMode::TrustRefused;
    assert!(!profile.base_instructions().contains("Background is"));
    assert!(!profile.base_instructions().contains("DRY RUN"));
}

#[test]
fn startup_routes_preserve_precedence_and_exact_quick_doctor() {
    use yesko_mcp::omni_legacy::profile::*;
    assert_eq!(
        module_entry(&["doctor", "--quick"]),
        ModuleEntry::QuickDoctor
    );
    assert_eq!(
        module_entry(&["doctor", "--quick", "extra"]),
        ModuleEntry::Cli
    );
    assert_eq!(module_entry(&[]), ModuleEntry::Cli);
    assert_eq!(
        server_entry("gateway", &["--version"], StdinKind::Terminal),
        ServerEntry::Gateway
    );
    assert_eq!(
        server_entry("compact", &["--version"], StdinKind::Missing),
        ServerEntry::Compact
    );
    assert_eq!(
        server_entry("legacy", &["--version"], StdinKind::Terminal),
        ServerEntry::Version
    );
    assert_eq!(
        server_entry("legacy", &[], StdinKind::Terminal),
        ServerEntry::InteractiveHelp
    );
    assert_eq!(
        server_entry("legacy", &[], StdinKind::Missing),
        ServerEntry::InteractiveHelp
    );
    assert_eq!(
        server_entry("legacy", &[], StdinKind::Pipe),
        ServerEntry::LegacyStdio
    );
    assert_eq!(version_line("1.2.3"), "OmniMCP 1.2.3\n");
    assert!(interactive_help("1.2.3").starts_with("OmniMCP 1.2.3,"));
    assert!(interactive_help("1.2.3").ends_with("\n\n"));
}

#[test]
fn action_observation_preserves_head_wire_and_failure_precedence() {
    for original in [Outcome::Unclassified, Outcome::Failed, Outcome::Unverified] {
        let result = action_result::<()>("action".into(), original, ActionObservation::None);
        assert_eq!(result.outcome(), original);
        assert_eq!(result.into_wire(), WireResult::Text("action".into()));
        let result = action_result::<()>(
            "action".into(),
            original,
            ActionObservation::ScreenshotFailed("capture error".into()),
        );
        assert_eq!(
            result.outcome(),
            if original == Outcome::Failed {
                Outcome::Failed
            } else {
                Outcome::Unverified
            }
        );
        assert_eq!(
            result.into_wire(),
            WireResult::Content(vec![
                ContentBlock::Text("action".into()),
                ContentBlock::Text("screenshot failed: capture error".into())
            ])
        );
        let result = action_result::<()>(
            "action".into(),
            original,
            ActionObservation::Ui {
                payload: "read failure".into(),
                typed_failure: true,
            },
        );
        assert_eq!(
            result.outcome(),
            if original == Outcome::Failed {
                Outcome::Failed
            } else {
                Outcome::Unverified
            }
        );
        let result = action_result::<()>(
            "action".into(),
            original,
            ActionObservation::Ui {
                payload: "ui read failed: literal note".into(),
                typed_failure: false,
            },
        );
        assert_eq!(result.outcome(), original);
    }
    let image = ContentBlock::Image {
        data: "YWJj".into(),
        mime_type: "image/png".into(),
    };
    let result = action_result::<()>(
        "action".into(),
        Outcome::Unverified,
        ActionObservation::Screenshot(vec![image.clone()]),
    );
    assert_eq!(result.outcome(), Outcome::Unverified);
    assert_eq!(
        result.into_wire(),
        WireResult::Content(vec![ContentBlock::Text("action".into()), image])
    );
    let result = action_result::<()>(
        "action".into(),
        Outcome::Failed,
        ActionObservation::DesktopJson("{}".into()),
    );
    assert_eq!(result.outcome(), Outcome::Failed);
    assert_eq!(
        result.into_wire(),
        WireResult::Content(vec![
            ContentBlock::Text("action".into()),
            ContentBlock::Text("{}".into())
        ])
    );
}

#[test]
fn legacy_startup_order_and_fail_closed() {
    use yesko_mcp::omni_legacy::profile::{run_legacy_stdio, LegacyStartup};
    #[derive(Default)]
    struct Host {
        calls: Vec<&'static str>,
        stop_at: Option<&'static str>,
    }
    impl Host {
        fn step(&mut self, name: &'static str) -> Result<(), &'static str> {
            self.calls.push(name);
            if self.stop_at == Some(name) {
                Err(name)
            } else {
                Ok(())
            }
        }
    }
    impl LegacyStartup for Host {
        type Error = &'static str;
        fn ensure_session_env(&mut self) -> Result<(), Self::Error> {
            self.step("session")
        }
        fn init_safety(&mut self) -> Result<(), Self::Error> {
            self.step("safety")
        }
        fn register_release_held(&mut self) -> Result<(), Self::Error> {
            self.step("release_hook")
        }
        fn start_journal(&mut self, version: &str) -> Result<(), Self::Error> {
            assert_eq!(version, "fixture-version");
            self.step("journal")
        }
        fn register_journal_stop(&mut self) -> Result<(), Self::Error> {
            self.step("journal_hook")
        }
        fn init_marking(&mut self) -> Result<(), Self::Error> {
            self.step("mark")
        }
        fn run_app(&mut self) -> Result<(), Self::Error> {
            self.step("serve")
        }
    }
    let order = [
        "session",
        "safety",
        "release_hook",
        "journal",
        "journal_hook",
        "mark",
        "serve",
    ];
    let mut host = Host::default();
    assert_eq!(run_legacy_stdio(&mut host, "fixture-version"), Ok(()));
    assert_eq!(host.calls, order);
    for (i, name) in order.iter().copied().enumerate() {
        let mut host = Host {
            stop_at: Some(name),
            ..Host::default()
        };
        assert_eq!(run_legacy_stdio(&mut host, "fixture-version"), Err(name));
        assert_eq!(host.calls.as_slice(), &order[..=i]);
    }
}

struct ObserveFixture {
    calls: Vec<String>,
    desktop: Result<String, &'static str>,
    screenshot: Result<Vec<ContentBlock>, &'static str>,
    initial_ui: Result<UiObservation, &'static str>,
    addresses: Result<Vec<String>, &'static str>,
    focused_ui: Result<UiObservation, &'static str>,
}

fn ui_view(payload: &str, typed_failure: bool) -> UiObservation {
    UiObservation {
        payload: payload.into(),
        typed_failure,
    }
}

impl Default for ObserveFixture {
    fn default() -> Self {
        Self {
            calls: vec![],
            desktop: Ok("{}".into()),
            screenshot: Ok(vec![ContentBlock::Text("capture metadata".into())]),
            initial_ui: Ok(ui_view("[]", false)),
            addresses: Ok(vec!["0xabc".into()]),
            focused_ui: Ok(ui_view("parent view", false)),
        }
    }
}

impl ObservationBackend for ObserveFixture {
    type Error = &'static str;
    fn desktop_json(&mut self) -> Result<String, Self::Error> {
        self.calls.push("desktop".into());
        self.desktop.clone()
    }
    fn stable_screenshot(&mut self) -> Result<Vec<ContentBlock>, Self::Error> {
        self.calls.push("stable screenshot".into());
        self.screenshot.clone()
    }
    fn ui_with_hidden_note(&mut self, window: &str) -> Result<UiObservation, Self::Error> {
        self.calls.push(format!("ui:{window}"));
        self.initial_ui.clone()
    }
    fn client_addresses(&mut self) -> Result<Vec<String>, Self::Error> {
        self.calls.push("clients".into());
        self.addresses.clone()
    }
    fn focused_ui(&mut self) -> Result<UiObservation, Self::Error> {
        self.calls.push("focused ui".into());
        self.focused_ui.clone()
    }
}

fn observe(
    host: &mut ObserveFixture,
    mode: ObserveMode,
    window: &str,
    fallback: bool,
) -> Result<LegacyResult<()>, &'static str> {
    observe_action(
        host,
        "action".into(),
        Outcome::Unclassified,
        mode,
        window,
        fallback,
    )
}

fn assert_observation(result: LegacyResult<()>, tail: &str, outcome: Outcome) {
    assert_eq!(result.outcome(), outcome);
    assert_eq!(
        result.into_wire(),
        WireResult::Content(vec![
            ContentBlock::Text("action".into()),
            ContentBlock::Text(tail.into()),
        ])
    );
}

#[test]
fn observation_modes_and_error_routing() {
    for (value, mode) in ObserveMode::VALUES.into_iter().zip([
        ObserveMode::None,
        ObserveMode::Desktop,
        ObserveMode::Screenshot,
        ObserveMode::Ui,
    ]) {
        assert_eq!(ObserveMode::parse(value), Ok(mode));
    }
    for invalid in ["", "UI", " desktop "] {
        assert_eq!(
            ObserveMode::parse(invalid),
            Err(UnknownObserveMode(invalid.into()))
        );
    }
    let mut host = ObserveFixture::default();
    assert_eq!(
        observe(&mut host, ObserveMode::None, "", true)
            .unwrap()
            .into_wire(),
        WireResult::Text("action".into())
    );
    assert!(host.calls.is_empty());
    assert_observation(
        observe(&mut host, ObserveMode::Desktop, "", true).unwrap(),
        "{}",
        Outcome::Unclassified,
    );
    host.desktop = Err("IPC failure");
    assert_eq!(
        observe(&mut host, ObserveMode::Desktop, "", true),
        Err("IPC failure")
    );
    assert_observation(
        observe(&mut host, ObserveMode::Screenshot, "", true).unwrap(),
        "capture metadata",
        Outcome::Unclassified,
    );
    host.screenshot = Err("capture error");
    assert_observation(
        observe(&mut host, ObserveMode::Screenshot, "", true).unwrap(),
        "screenshot failed: capture error",
        Outcome::Unverified,
    );
    assert_eq!(
        host.calls,
        [
            "desktop",
            "desktop",
            "stable screenshot",
            "stable screenshot"
        ]
    );
}

#[test]
fn typed_ui_failure_does_not_fall_back() {
    let mut host = ObserveFixture {
        initial_ui: Ok(ui_view("no tree", true)),
        ..ObserveFixture::default()
    };
    assert_observation(
        observe(&mut host, ObserveMode::Ui, "0xabc", true).unwrap(),
        "no tree",
        Outcome::Unverified,
    );
    assert_eq!(host.calls, ["ui:0xabc"]);
}

#[test]
fn named_background_read_never_falls_back_to_human_focus() {
    for addresses in [Ok(vec!["0xabc".into()]), Ok(vec![]), Err("IPC error")] {
        let exists = matches!(&addresses, Ok(values) if values.iter().any(|v| v == "0xabc"));
        let mut host = ObserveFixture {
            initial_ui: Err("window read error"),
            addresses,
            ..ObserveFixture::default()
        };
        let expected = if exists {
            "ui read failed: window read error"
        } else {
            "0xabc is gone (the action closed it); the human's own window is not shown, since this ran in the background"
        };
        assert_observation(
            observe(&mut host, ObserveMode::Ui, "0xabc", false).unwrap(),
            expected,
            Outcome::Unclassified,
        );
        assert_eq!(host.calls, ["ui:0xabc", "clients"]);
    }
}

#[test]
fn permitted_ui_fallback_preserves_returned_view_or_original_error() {
    for (focused_ui, expected, outcome) in [
        (
            Ok(ui_view("parent view", false)),
            "parent view",
            Outcome::Unclassified,
        ),
        (Ok(ui_view("no tree", true)), "no tree", Outcome::Unverified),
        (
            Err("second read error"),
            "ui read failed: first read error",
            Outcome::Unclassified,
        ),
    ] {
        let mut host = ObserveFixture {
            initial_ui: Err("first read error"),
            focused_ui,
            ..ObserveFixture::default()
        };
        assert_observation(
            observe(&mut host, ObserveMode::Ui, "0xabc", true).unwrap(),
            expected,
            outcome,
        );
        assert_eq!(host.calls, ["ui:0xabc", "clients", "focused ui"]);
    }
    let mut host = ObserveFixture {
        initial_ui: Err("first read error"),
        ..ObserveFixture::default()
    };
    assert_observation(
        observe(&mut host, ObserveMode::Ui, "", true).unwrap(),
        "ui read failed: first read error",
        Outcome::Unclassified,
    );
    assert_eq!(host.calls, ["ui:"]);
}

#[test]
fn lazy_app_cache_reuses_success_and_does_not_cache_failed_initialization() {
    let mut cache = LegacyAppCache::default();
    let mut builds = 0;
    let first = cache.get_or_build(|| {
        builds += 1;
        Err::<LegacyApp<&'static str>, _>("schema unavailable")
    });
    assert!(matches!(first, Err("schema unavailable")));
    let registered = cache
        .get_or_build(|| {
            builds += 1;
            Ok::<_, &'static str>(app(true, false))
        })
        .unwrap();
    assert_eq!(registered.tools().len(), 8);
    let again = cache
        .get_or_build(|| {
            builds += 1;
            Ok::<_, &'static str>(app(false, true))
        })
        .unwrap();
    assert_eq!(again.tools().len(), 8);
    assert_eq!(builds, 2);
    let mut separate = LegacyAppCache::default();
    assert_eq!(
        separate
            .get_or_build(|| Ok::<_, ()>(app(false, true)))
            .unwrap()
            .tools()
            .len(),
        18
    );
}
