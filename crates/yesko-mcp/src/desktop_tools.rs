//! Desktop capabilities shared by the MCP entry points that expose them.
use crate::dispatch::{Registry, Tool, ToolFailure};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
};
use yesko_contract::mcp::{text_result, tools, validate_tool};
use yesko_platform::{
    hyprland::{logical_rect, process_birth, CommandRunner, Hyprland, WindowAction, WindowRefs},
    image_preview::{Decoder, ImageContent, ImageError},
    screenshot::{
        linux::Grim, visible_zoom_region, Error as CaptureError, Rect, ScreenshotCapture,
        ScreenshotTarget,
    },
};

pub(crate) const LOCAL_TOOL_IDS: [&str; 4] = [
    "capture_screenshot",
    "desktop_snapshot",
    "desktop_zoom",
    "window_action",
];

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
        Refused => "Desktop capture refused: screen locked, changed, or crop outside one output.",
        _ => "Screenshot capture failed.",
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ZoomArgs {
    x: i32,
    y: i32,
    width: u32,
    height: u32,
}

fn zoom_args(value: &Value) -> Result<ZoomArgs, ToolFailure> {
    let normalized =
        validate_tool("desktop_zoom", value).map_err(|_| ToolFailure::InvalidArguments)?;
    parse(&normalized)
}

#[derive(Debug, PartialEq)]
struct ZoomTarget {
    output: String,
    geometry: Rect,
    scale: f64,
}

fn zoom_target(
    args: &ZoomArgs,
    monitors: &Value,
    locked: bool,
) -> Result<ZoomTarget, CaptureError> {
    if locked {
        return Err(CaptureError::Refused);
    }
    let mut names = Vec::new();
    let mut layout = Vec::new();
    for monitor in monitors.as_array().ok_or(CaptureError::NoDisplay)? {
        if monitor["disabled"] == true {
            continue;
        }
        let [x, y, width, height] = logical_rect(monitor).map_err(|_| CaptureError::NoDisplay)?;
        let rect = Rect::new(
            i32::try_from(x).map_err(|_| CaptureError::InvalidTarget)?,
            i32::try_from(y).map_err(|_| CaptureError::InvalidTarget)?,
            u32::try_from(width).map_err(|_| CaptureError::InvalidTarget)?,
            u32::try_from(height).map_err(|_| CaptureError::InvalidTarget)?,
        )?;
        let scale = monitor["scale"]
            .as_f64()
            .ok_or(CaptureError::InvalidScale)?;
        let name = monitor["name"]
            .as_str()
            .filter(|name| !name.is_empty())
            .ok_or(CaptureError::NoDisplay)?;
        layout.push((rect, scale));
        names.push(name);
    }
    let (index, geometry, scale) =
        visible_zoom_region((args.x, args.y), (args.width, args.height), &layout)?;
    Ok(ZoomTarget {
        output: names[index].to_owned(),
        geometry,
        scale,
    })
}

fn encode_image(decoder: &Decoder, bytes: &[u8]) -> Result<ImageContent, CaptureError> {
    decoder.image_content(bytes).map_err(|error| match error {
        ImageError::TooLarge => CaptureError::Budget,
        ImageError::Busy => CaptureError::Busy,
        _ => CaptureError::InvalidImage,
    })
}

pub(crate) fn register_screenshot(
    reg: &mut Registry,
    worker: Option<PathBuf>,
) -> Result<(), &'static str> {
    let capture = Arc::new(ScreenshotCapture::new(Grim::screenshot()));
    let decoder = worker.as_deref().map(Decoder::new);
    let zoom_capture = Arc::clone(&capture);
    let zoom_decoder = decoder.clone();
    reg.register(Tool::new(
        tools()["capture_screenshot"].clone(),
        |args| capture_target(args).map(|_| ()),
        move |args, ctx| {
            let target = capture_target(&args)?;
            let decoder = decoder
                .as_ref()
                .ok_or(ToolFailure::External("Image decoder unavailable."))?;
            let image = capture
                .capture(&target, ctx.cancel_flag(), |bytes| {
                    encode_image(decoder, &bytes)
                })
                .map_err(capture_error)?;
            Ok(json!({"content": [image]}))
        },
    )?)?;
    reg.register(Tool::new(
        tools()["desktop_zoom"].clone(),
        |args| zoom_args(args).map(|_| ()),
        move |value, ctx| {
            let args = zoom_args(&value)?;
            let decoder = zoom_decoder
                .as_ref()
                .ok_or(ToolFailure::External("Image decoder unavailable."))?;
            if ctx.is_cancelled() {
                return Err(capture_error(CaptureError::Cancelled));
            }
            let runner = std::env::var("HYPRLAND_INSTANCE_SIGNATURE")
                .ok()
                .and_then(|session| CommandRunner::new(&session).ok())
                .ok_or_else(|| capture_error(CaptureError::NoDisplay))?;
            let mut hyprland = Hyprland::new(runner);
            let (monitors, locked) = hyprland
                .zoom_layout()
                .map_err(|_| capture_error(CaptureError::Refused))?;
            let target = zoom_target(&args, &monitors, locked).map_err(capture_error)?;
            zoom_capture
                .capture_native_region(target.geometry, target.scale, ctx.cancel_flag(), |frame| {
                    if ctx.is_cancelled() {
                        return Err(CaptureError::Cancelled);
                    }
                    // Refuse to publish bytes if the requested visible crop,
                    // output, scale, or unlocked state no longer matches.
                    let (monitors, locked) =
                        hyprland.zoom_layout().map_err(|_| CaptureError::Refused)?;
                    if zoom_target(&args, &monitors, locked)? != target {
                        return Err(CaptureError::Refused);
                    }
                    let metadata = json!({
                        "target":"zoom",
                        "point":[args.x,args.y],
                        "geometry":frame.geometry.geometry(),
                        "image":frame.image,
                        "scale":frame.scale
                    });
                    let image = encode_image(decoder, &frame.bytes)?;
                    Ok(json!({
                        "content":[{"type":"text","text":metadata.to_string()},image]
                    }))
                })
                .map_err(capture_error)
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

// Test the crop and the selected output without inspecting a live desktop.
#[cfg(test)]
mod zoom_tests {
    use super::*;

    #[test]
    fn zoom_geometry_defaults_and_clamps_on_scaled_negative_monitor() {
        let args = zoom_args(&json!({"x":-799,"y":1})).unwrap();
        let monitors = json!([
            {"name":"left","x":-800,"y":0,"width":1200,"height":900,"scale":1.5},
            {"name":"right","x":0,"y":0,"width":1920,"height":1080,"scale":1.0}
        ]);
        let target = zoom_target(&args, &monitors, false).unwrap();
        assert_eq!(target.output, "left");
        assert_eq!(target.geometry.geometry(), (-800, 0, 480, 360));
        assert_eq!(target.scale, 1.5);
    }

    #[test]
    fn zoom_never_falls_back_to_locked_missing_or_overlapping_output() {
        let args = zoom_args(&json!({"x":390,"y":300,"width":400,"height":200})).unwrap();
        let left = json!({"name":"left","x":0,"y":0,"width":1000,"height":700,"scale":1.0});
        let overlapping =
            json!({"name":"overlap","x":500,"y":0,"width":1000,"height":700,"scale":1.0});
        assert!(matches!(
            zoom_target(&args, &json!([left.clone()]), true),
            Err(CaptureError::Refused)
        ));
        assert!(matches!(
            zoom_target(&args, &json!([overlapping.clone()]), false),
            Err(CaptureError::Refused)
        ));
        // The point belongs to "left" only, but the resulting crop would
        // cross into the overlapping output.
        assert!(matches!(
            zoom_target(&args, &json!([left, overlapping]), false),
            Err(CaptureError::Refused)
        ));
        assert!(zoom_args(&json!({"x":0,"y":0,"width":2049})).is_err());
        assert!(zoom_args(&json!({"x":0,"y":0,"window":"active"})).is_err());
    }
}
