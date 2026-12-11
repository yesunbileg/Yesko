//! Legacy OmniMCP registration and typed outcomes.
//! The host supplies validated schemas, descriptions and execution. This module
//! does not open a desktop session, serialize JSON-RPC, or implement providers.

#[path = "omni_legacy_profile.rs"]
pub mod profile;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StructuredOutput {
    Disabled,
    Enabled,
    Infer,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Annotations {
    pub title: &'static str,
    pub read_only_hint: bool,
    pub destructive_hint: Option<bool>,
    pub open_world_hint: Option<bool>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ToolSpec {
    pub name: &'static str,
    pub annotations: Annotations,
    pub structured_output: StructuredOutput,
}

const fn spec(
    name: &'static str,
    title: &'static str,
    read_only_hint: bool,
    destructive_hint: Option<bool>,
    open_world_hint: Option<bool>,
    structured_output: StructuredOutput,
) -> ToolSpec {
    ToolSpec {
        name,
        annotations: Annotations {
            title,
            read_only_hint,
            destructive_hint,
            open_world_hint,
        },
        structured_output,
    }
}

use StructuredOutput::{Disabled, Enabled, Infer};

const OBSERVE: &[ToolSpec] = &[
    spec(
        "codex_usage",
        "Codex account usage",
        true,
        Some(false),
        Some(true),
        Disabled,
    ),
    spec("desktop", "Desktop state", true, None, Some(false), Enabled),
    spec(
        "screenshot",
        "Screenshot",
        true,
        None,
        Some(false),
        Disabled,
    ),
    spec(
        "zoom",
        "Zoom in on a point",
        true,
        None,
        Some(false),
        Disabled,
    ),
    spec("ui", "Read app controls", true, None, Some(false), Enabled),
    spec(
        "marks",
        "Number app controls",
        true,
        None,
        Some(false),
        Enabled,
    ),
    spec("binds", "List keybinds", true, None, Some(false), Enabled),
    spec(
        "wait_for",
        "Wait for a desktop event",
        true,
        None,
        Some(false),
        Enabled,
    ),
];

const ACT: &[ToolSpec] = &[
    spec(
        "chatgpt_agent",
        "ChatGPT Project agent",
        false,
        Some(true),
        Some(true),
        Disabled,
    ),
    spec(
        "agent",
        "ChatGPT Project agent (send and wait)",
        false,
        Some(true),
        Some(true),
        Disabled,
    ),
    spec(
        "opencode",
        "OpenCode subagent",
        false,
        Some(true),
        Some(true),
        Disabled,
    ),
    spec("pointer", "Mouse", false, Some(true), None, Infer),
    spec("keyboard", "Keyboard", false, Some(true), None, Infer),
    spec(
        "click_ui",
        "Click a control by name",
        false,
        Some(true),
        None,
        Infer,
    ),
    spec(
        "hypr",
        "Windows and workspaces",
        false,
        Some(true),
        None,
        Infer,
    ),
    spec("launch", "Launch an app", false, Some(true), None, Infer),
    spec(
        "sequence",
        "Run several actions",
        false,
        Some(true),
        None,
        Infer,
    ),
];

const CLIPBOARD: ToolSpec = spec("clipboard", "Clipboard", false, Some(true), None, Infer);

/// Same flag parsing as the reference: case insensitive, without trimming.
pub fn enabled_flag(value: &str) -> bool {
    ["1", "true", "yes", "on"]
        .iter()
        .any(|flag| value.eq_ignore_ascii_case(flag))
}

const DELEGATION: &str = concat!(
    "\nUse opencode to delegate an explicit subagent task in a project directory. ",
    "No desktop snapshot is needed. Poll its job_id for completion and verify effects.\n",
    "For ChatGPT delegation, use agent(action=\"list_agents\") to find persistent agents; ",
    "reuse their agent_id with send_input. Only call spawn_agent for genuinely new ",
    "agents; wait_agent reads a job without resubmission. ",
    "For five parallel agents use five direct spawn_agent calls with ",
    "distinct names and stable request_id, wait_s=0; do NOT embed a large ",
    "multi-agent script in a terminal argument. status_agents reads compact ",
    "local counts; wait_any(job_ids=[...]) and wait_all(job_ids=[...]) ",
    "observe up to 20 jobs without resubmitting. Preserve the exact job_id ",
    "and independently verify any reported success. ",
    "Unknown remote outcomes must never be auto-retried.\n"
);

/// Unclassified is deliberately not a verified-success claim.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    Unclassified,
    Failed,
    Unverified,
}

/// Only the text/image block kinds created by the supplied desktop snapshot.
/// The transport must encode `mime_type` as `mimeType` for MCP image blocks.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ContentBlock {
    Text(String),
    Image { data: String, mime_type: String },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WireResult<T> {
    Text(String),
    Content(Vec<ContentBlock>),
    Structured(T),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LegacyResult<T> {
    Text {
        text: String,
        outcome: Outcome,
    },
    Content {
        blocks: Vec<ContentBlock>,
        outcome: Outcome,
    },
    Structured(T),
}

impl<T> LegacyResult<T> {
    pub fn outcome(&self) -> Outcome {
        match self {
            Self::Text { outcome, .. } | Self::Content { outcome, .. } => *outcome,
            Self::Structured(_) => Outcome::Unclassified,
        }
    }

    /// Keep the original payload and do not expose the internal outcome as an
    /// additional content block or turn it into an inferred error string.
    pub fn into_wire(self) -> WireResult<T> {
        match self {
            Self::Text { text, .. } => WireResult::Text(text),
            Self::Content { blocks, .. } => WireResult::Content(blocks),
            Self::Structured(value) => WireResult::Structured(value),
        }
    }
}

/// Integration contract: the backend MUST validate arguments, hide validation
/// inputs in errors, enforce trust/session/background/dry-run rules, and provide
/// the original input/output schema and mode-specific descriptions. No fallback
/// execution, implicit provider discovery or automatic retry is performed here.
pub trait LegacyBackend {
    type Schema;
    type Arguments;
    type Structured;
    type Error;

    fn schema(&self, name: &str, readonly: bool) -> Option<Self::Schema>;
    fn description(&self, name: &str, readonly: bool) -> Option<String>;
    fn call(
        &mut self,
        name: &str,
        args: Self::Arguments,
    ) -> Result<LegacyResult<Self::Structured>, Self::Error>;
}

#[derive(Debug, Eq, PartialEq)]
pub enum BuildError {
    MissingSchema(&'static str),
    MissingDescription(&'static str),
}

#[derive(Debug, Eq, PartialEq)]
pub enum DispatchError<E> {
    UnavailableTool,
    Backend(E),
}

#[derive(Debug)]
pub struct RegisteredTool<S> {
    pub spec: ToolSpec,
    pub schema: S,
    pub description: String,
}

/// Immutable allowlist for one server profile. The host owns the backend and
/// must bind the same validated session to the registry for its lifetime.
#[derive(Debug)]
pub struct LegacyApp<S> {
    name: String,
    version: String,
    instructions: String,
    tools: Vec<RegisteredTool<S>>,
}

impl<S> LegacyApp<S> {
    pub fn build<B: LegacyBackend<Schema = S>>(
        backend: &B,
        name: &str,
        version: &str,
        base_instructions: &str,
        readonly: bool,
        clipboard: bool,
    ) -> Result<Self, BuildError> {
        Self::build_inner(
            backend,
            name,
            version,
            base_instructions,
            readonly,
            clipboard,
            |name, mode| backend.description(name, mode),
        )
    }

    /// Snapshot-backed help for native tools, retaining backend schemas and
    /// imported-tool descriptions. Host applies any SDK-specific normalization.
    pub fn build_from_profile<B: LegacyBackend<Schema = S>>(
        backend: &B,
        name: &str,
        version: &str,
        profile: &profile::LegacyProfile<'_>,
    ) -> Result<Self, BuildError> {
        Self::build_inner(
            backend,
            name,
            version,
            &profile.base_instructions(),
            profile.readonly,
            profile.clipboard,
            |name, mode| {
                profile::native_description(name, mode)
                    .map(str::to_owned)
                    .or_else(|| backend.description(name, mode))
            },
        )
    }

    fn build_inner<B: LegacyBackend<Schema = S>>(
        backend: &B,
        name: &str,
        version: &str,
        base_instructions: &str,
        readonly: bool,
        clipboard: bool,
        description_for: impl Fn(&str, bool) -> Option<String>,
    ) -> Result<Self, BuildError> {
        let mut specs = OBSERVE.to_vec();
        let mut instructions = base_instructions.to_owned();
        if !readonly {
            specs.extend_from_slice(ACT);
            if clipboard {
                specs.push(CLIPBOARD);
            }
            instructions.push_str(DELEGATION);
        }
        let mut tools = Vec::with_capacity(specs.len());
        for spec in specs {
            let schema = backend
                .schema(spec.name, readonly)
                .ok_or(BuildError::MissingSchema(spec.name))?;
            let description = description_for(spec.name, readonly)
                .ok_or(BuildError::MissingDescription(spec.name))?;
            tools.push(RegisteredTool {
                spec,
                schema,
                description,
            });
        }
        Ok(Self {
            name: name.into(),
            version: version.into(),
            instructions,
            tools,
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }
    pub fn version(&self) -> &str {
        &self.version
    }
    pub fn instructions(&self) -> &str {
        &self.instructions
    }
    pub fn tools(&self) -> &[RegisteredTool<S>] {
        &self.tools
    }

    /// Exactly one backend invocation for a registered tool; unknown outcomes
    /// are returned unchanged. An unregistered tool never reaches the backend.
    pub fn call<B: LegacyBackend<Schema = S>>(
        &self,
        backend: &mut B,
        name: &str,
        args: B::Arguments,
    ) -> Result<LegacyResult<B::Structured>, DispatchError<B::Error>> {
        if !self.tools.iter().any(|tool| tool.spec.name == name) {
            return Err(DispatchError::UnavailableTool);
        }
        backend.call(name, args).map_err(DispatchError::Backend)
    }
}

/// Completed observation supplied by the shared validated action backend.
/// This does not perform the observation, choose fallback windows, or retry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ActionObservation {
    None,
    DesktopJson(String),
    Screenshot(Vec<ContentBlock>),
    ScreenshotFailed(String),
    Ui {
        payload: String,
        typed_failure: bool,
    },
}

/// Compose the action head and observation using the snapshot's `_acted` rules.
/// An explicitly failed action always wins; a failed screenshot or typed UI
/// read failure makes an otherwise unclassified action unverified. Ordinary UI
/// text (including exception/fallback notes) is not classified by its wording.
pub fn action_result<T>(
    text: String,
    outcome: Outcome,
    observation: ActionObservation,
) -> LegacyResult<T> {
    let (mut tail, observation_failed) = match observation {
        ActionObservation::None => return LegacyResult::Text { text, outcome },
        ActionObservation::DesktopJson(payload) => (vec![ContentBlock::Text(payload)], false),
        ActionObservation::Screenshot(blocks) => (blocks, false),
        ActionObservation::ScreenshotFailed(error) => (
            vec![ContentBlock::Text(format!("screenshot failed: {error}"))],
            true,
        ),
        ActionObservation::Ui {
            payload,
            typed_failure,
        } => (vec![ContentBlock::Text(payload)], typed_failure),
    };
    let mut blocks = vec![ContentBlock::Text(text)];
    blocks.append(&mut tail);
    let outcome = if outcome == Outcome::Unclassified && observation_failed {
        Outcome::Unverified
    } else {
        outcome
    };
    LegacyResult::Content { blocks, outcome }
}

/// Supported post-action observation modes, in the source's advertised order.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ObserveMode {
    None,
    Desktop,
    Screenshot,
    Ui,
}

/// Invalid `then` value. The host retains responsibility for the wire error
/// representation (including Python repr compatibility, if required).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UnknownObserveMode(pub String);

impl ObserveMode {
    pub const VALUES: [&'static str; 4] = ["none", "desktop", "screenshot", "ui"];

    /// Parse the observation mode without performing any action. The source
    /// rejects unknown modes during observation fusion; the host decides
    /// validation timing and wire-error representation.
    pub fn parse(value: &str) -> Result<Self, UnknownObserveMode> {
        match value {
            "none" => Ok(Self::None),
            "desktop" => Ok(Self::Desktop),
            "screenshot" => Ok(Self::Screenshot),
            "ui" => Ok(Self::Ui),
            _ => Err(UnknownObserveMode(value.to_owned())),
        }
    }
}

/// Completed UI view, either an already serialized list or text. Only a
/// typed LegacyFailure from the UI read marks the observation as failed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UiObservation {
    pub payload: String,
    pub typed_failure: bool,
}

/// Operations used by `_acted`; all runtime effects and authorization live in
/// the shared backend. Reads must retain the same session and privacy guards
/// as the action. This contract does not implement compositor access or UI IO.
pub trait ObservationBackend {
    type Error: std::fmt::Display;

    fn desktop_json(&mut self) -> Result<String, Self::Error>;
    fn stable_screenshot(&mut self) -> Result<Vec<ContentBlock>, Self::Error>;
    fn ui_with_hidden_note(&mut self, window: &str) -> Result<UiObservation, Self::Error>;
    fn client_addresses(&mut self) -> Result<Vec<String>, Self::Error>;
    fn focused_ui(&mut self) -> Result<UiObservation, Self::Error>;
}

/// Source-backed `_acted` observation routing. Never dispatches/retries the
/// action. An unnamed UI target is read once. A named target whose read throws
/// may fall back to focused UI only when the caller permits it. A typed UI
/// failure is a normal returned view, not an exception and not a fallback.
/// Desktop snapshot errors propagate as in the reference; capture/UI errors
/// instead become the original action head plus the source's observation note.
/// The caller supplies the source action's `fallback` flag; for background
/// actions that disallow focused-window fallback this must be false.
pub fn observe_action<T, B: ObservationBackend>(
    backend: &mut B,
    text: String,
    outcome: Outcome,
    mode: ObserveMode,
    window: &str,
    fallback: bool,
) -> Result<LegacyResult<T>, B::Error> {
    let observation = match mode {
        ObserveMode::None => ActionObservation::None,
        ObserveMode::Desktop => ActionObservation::DesktopJson(backend.desktop_json()?),
        ObserveMode::Screenshot => match backend.stable_screenshot() {
            Ok(blocks) => ActionObservation::Screenshot(blocks),
            Err(error) => ActionObservation::ScreenshotFailed(error.to_string()),
        },
        ObserveMode::Ui => {
            let view = match backend.ui_with_hidden_note(window) {
                Ok(view) => view,
                Err(error) => {
                    let mut view = UiObservation {
                        payload: format!("ui read failed: {error}"),
                        typed_failure: false,
                    };
                    if !window.is_empty() {
                        // The source's `_quiet_clients` treats a query exception
                        // as an empty list. "gone" is consequently a legacy
                        // diagnostic, not independent proof of window closure.
                        let gone = !backend
                            .client_addresses()
                            .unwrap_or_default()
                            .iter()
                            .any(|address| address == window);
                        if !fallback && gone {
                            view.payload = format!(
                                "{window} is gone (the action closed it); the human's own window \
                                 is not shown, since this ran in the background"
                            );
                        } else if fallback {
                            // Reference suppresses a second read exception and
                            // retains the first diagnostic. It does not append
                            // a hidden-window note to this fallback read.
                            if let Ok(focused) = backend.focused_ui() {
                                view = focused;
                            }
                        }
                    }
                    view
                }
            };
            ActionObservation::Ui {
                payload: view.payload,
                typed_failure: view.typed_failure,
            }
        }
    };
    Ok(action_result(text, outcome, observation))
}

/// Instance-owned lazy application cache, corresponding to `server.app()`.
/// Construction occurs only on first successful use. Build errors are returned
/// without caching a partial app. This is not a global cache across sessions;
/// the host owns its lifetime, synchronization and `mcp` alias, if needed.
#[derive(Debug)]
pub struct LegacyAppCache<S> {
    app: Option<LegacyApp<S>>,
}

impl<S> Default for LegacyAppCache<S> {
    fn default() -> Self {
        Self { app: None }
    }
}

impl<S> LegacyAppCache<S> {
    pub fn get_or_build<E>(
        &mut self,
        build: impl FnOnce() -> Result<LegacyApp<S>, E>,
    ) -> Result<&LegacyApp<S>, E> {
        if self.app.is_none() {
            self.app = Some(build()?);
        }
        Ok(self.app.as_ref().expect("successful app initialization"))
    }
}
