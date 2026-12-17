//! Desktop capabilities shared by the MCP entry points that expose them.
use crate::dispatch::{Registry, Tool, ToolFailure};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{path::PathBuf, sync::Mutex};
use yesko_contract::mcp::text_result;
use yesko_platform::{
    hyprland::{process_birth, CommandRunner, Hyprland, WindowAction, WindowRefs},
    image_preview::Decoder,
    screenshot::{linux::Grim, Error as CaptureError, Rect, ScreenshotCapture, ScreenshotTarget},
};

pub(crate) const LOCAL_TOOL_IDS: [&str; 3] =
    ["capture_screenshot", "desktop_snapshot", "window_action"];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CaptureArgs {
    target: CaptureTarget,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase", deny_unknown_fields)]
enum CaptureTarget {
    Output {
        name: String,
    },
    Region {
        x: i32,
        y: i32,
        width: u32,
        height: u32,
    },
}

fn capture_target(args: &Value) -> Result<ScreenshotTarget, ToolFailure> {
    let args: CaptureArgs = parse(args)?;
    match args.target {
        CaptureTarget::Output { name } => Ok(ScreenshotTarget::Output(name)),
        CaptureTarget::Region {
            x,
            y,
            width,
            height,
        } => Rect::new(x, y, width, height)
            .map(ScreenshotTarget::Region)
            .map_err(|_| ToolFailure::InvalidArguments),
    }
}

fn capture_error(error: CaptureError) -> ToolFailure {
    use CaptureError::*;
    ToolFailure::External(match error {
        InvalidTarget | GeometryMismatch => "Invalid screenshot target.",
        NoDisplay => "Wayland display unavailable.",
        BackendMissing => "grim is unavailable.",
        Budget => "Screenshot exceeds the capture limit. Use a smaller region.",
        Busy => "Screenshot capture is busy.",
        Cancelled => "Screenshot cancelled.",
        _ => "Screenshot capture failed.",
    })
}

pub(crate) fn register_screenshot(
    reg: &mut Registry,
    worker: Option<PathBuf>,
) -> Result<(), &'static str> {
    let capture = ScreenshotCapture::new(Grim::screenshot());
    let decoder = worker.as_deref().map(Decoder::new);
    reg.register(Tool::new(
        json!({
            "name": "capture_screenshot",
            "description": "Capture one Wayland output or a screen region as PNG.",
            "annotations": {"readOnlyHint": true, "openWorldHint": false},
            "inputSchema": {
                "type": "object", "additionalProperties": false, "required": ["target"],
                "properties": {"target": {"oneOf": [
                    {"type": "object", "additionalProperties": false, "required": ["kind", "name"],
                     "properties": {"kind": {"const": "output"}, "name": {"type": "string"}}},
                    {"type": "object", "additionalProperties": false,
                     "required": ["kind", "x", "y", "width", "height"],
                     "properties": {"kind": {"const": "region"}, "x": {"type": "integer"},
                         "y": {"type": "integer"}, "width": {"type": "integer", "minimum": 1},
                         "height": {"type": "integer", "minimum": 1}}}
                ]}}
            }
        }),
        |args| capture_target(args).map(|_| ()),
        move |args, ctx| {
            let target = capture_target(&args)?;
            let decoder = decoder
                .as_ref()
                .ok_or(ToolFailure::External("Image decoder unavailable."))?;
            let image = capture
                .capture(&target, ctx.cancel_flag(), |bytes| {
                    decoder.image_content(&bytes).map_err(|e| {
                        if e == yesko_platform::image_preview::ImageError::TooLarge {
                            CaptureError::Budget
                        } else {
                            CaptureError::InvalidImage
                        }
                    })
                })
                .map_err(capture_error)?;
            Ok(json!({"content": [image]}))
        },
    )?)
}

fn parse<T: serde::de::DeserializeOwned>(args: &Value) -> Result<T, ToolFailure> {
    serde_json::from_value(args.clone()).map_err(|_| ToolFailure::InvalidArguments)
}

#[derive(Deserialize)]
struct WindowArgs {
    window: String,
    #[serde(flatten)]
    action: WindowCommand,
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
enum WindowCommand {
    Focus,
    Close,
    Move { workspace: i64 },
    ToggleFloating,
}

fn window_action(args: &Value) -> Result<(String, WindowAction), ToolFailure> {
    let parsed: WindowArgs = parse(args)?;
    let action = match parsed.action {
        WindowCommand::Focus => WindowAction::Focus,
        WindowCommand::Close => WindowAction::Close,
        WindowCommand::Move { workspace } if workspace > 0 => WindowAction::MoveSilent(workspace),
        WindowCommand::ToggleFloating => WindowAction::ToggleFloating,
        _ => return Err(ToolFailure::InvalidArguments),
    };
    let expected_fields = if matches!(action, WindowAction::MoveSilent(_)) {
        3
    } else {
        2
    };
    if parsed.window.is_empty()
        || parsed.window.len() > 64
        || args
            .as_object()
            .is_none_or(|map| map.len() != expected_fields)
    {
        return Err(ToolFailure::InvalidArguments);
    }
    Ok((parsed.window, action))
}

pub(crate) fn register_local(
    reg: &mut Registry,
    worker: Option<PathBuf>,
) -> Result<(), &'static str> {
    use std::sync::Arc;
    register_screenshot(reg, worker)?;
    // One reference table for each stdio session; initialize only when a
    // desktop operation is called so MCP discovery also works headless.
    let desktop = Arc::new(Mutex::new(None::<(Hyprland<CommandRunner>, WindowRefs)>));
    let observe = Arc::clone(&desktop);
    reg.register(Tool::new(
        json!({"name":"desktop_snapshot","description":"List active Hyprland windows, workspaces and outputs. Window references can be used with window_action.",
               "annotations":{"readOnlyHint":true,"openWorldHint":false},
               "inputSchema":{"type":"object","additionalProperties":false}}),
        |args| if args.as_object().is_some_and(|obj| obj.is_empty()) {
            Ok(())
        } else {
            Err(ToolFailure::InvalidArguments)
        },
        move |_, ctx| {
            let mut desktop = observe.lock().map_err(|_| ToolFailure::Backend)?;
            if ctx.is_cancelled() {
                return Err(ToolFailure::Backend);
            }
            let (hyprland, refs) = match desktop.as_mut() {
                Some(desktop) => desktop,
                None => {
                    let signature = std::env::var("HYPRLAND_INSTANCE_SIGNATURE")
                        .map_err(|_| ToolFailure::External("Hyprland session unavailable."))?;
                    let runner = CommandRunner::new(&signature).map_err(|_| ToolFailure::Backend)?;
                    let refs = WindowRefs::new(&signature).map_err(|_| ToolFailure::Backend)?;
                    desktop.insert((Hyprland::new(runner), refs))
                }
            };
            let snapshot = hyprland.snapshot(refs, process_birth)
                .map_err(|_| ToolFailure::External("Hyprland snapshot unavailable."))?;
            Ok(text_result(&snapshot.to_string()))
        },
    )?)?;
    reg.register(Tool::new(
        json!({"name":"window_action","description":"Focus, close, move or toggle floating on a window from desktop_snapshot.",
               "annotations":{"readOnlyHint":false,"destructiveHint":true,"openWorldHint":false},
               "inputSchema":{"type":"object","additionalProperties":false,"required":["window","action"],
                   "properties":{"window":{"type":"string","minLength":1,"maxLength":64},
                   "action":{"type":"string","enum":["focus","close","move","toggle_floating"]},
                   "workspace":{"type":"integer","minimum":1,"description":"Required for move."}}}}),
        |args| window_action(args).map(|_| ()),
        move |args, ctx| {
            let (window, action) = window_action(&args)?;
            let mut desktop = desktop.lock().map_err(|_| ToolFailure::Backend)?;
            let (hyprland, refs) = desktop.as_mut()
                .ok_or(ToolFailure::External("Call desktop_snapshot to get a window reference."))?;
            if ctx.is_cancelled() {
                return Err(ToolFailure::Backend);
            }
            let result = hyprland.act(refs, &window, action, false, process_birth)
                .map_err(|error| match error {
                    yesko_platform::hyprland::Error::StaleReference =>
                        ToolFailure::External("Window changed. Call desktop_snapshot again."),
                    _ => ToolFailure::External("Hyprland action failed. Check desktop_snapshot."),
                })?;
            Ok(text_result(&result.desktop_response(action, &window).to_string()))
        },
    )?)?;
    Ok(())
}
