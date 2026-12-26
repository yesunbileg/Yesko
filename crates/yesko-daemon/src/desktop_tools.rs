//! Desktop capabilities shared by the MCP entry points that expose them.
use crate::dispatch::{Registry, Tool, ToolFailure};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use yesko_core::contract::mcp::{text_result, tools, validate_tool};
use yesko_core::platform::{
    accessibility::{self, UiSnapshot},
    app_control,
    hyprland::{
        logical_rect, process_birth, CommandRunner, Hyprland, WaitOutcome, WindowAction,
        WindowCondition, WindowRefs,
    },
    image_preview::{Decoder, ImageContent, ImageError},
    screenshot::{
        linux::Grim, visible_zoom_region, Error as CaptureError, Rect, ScreenshotCapture,
        ScreenshotTarget,
    },
};

pub(crate) const LOCAL_TOOL_IDS: [&str; 12] = [
    "app_launch",
    "app_list",
    "capture_screenshot",
    "desktop_click",
    "desktop_drag",
    "desktop_keyboard",
    "desktop_snapshot",
    "desktop_ui",
    "desktop_ui_action",
    "desktop_wait",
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
            let (runner, _) =
                selected_session().map_err(|_| capture_error(CaptureError::NoDisplay))?;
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

struct UiReceipt {
    window: String,
    prefix: String,
    snapshot: UiSnapshot,
}
struct DesktopContext {
    native: Hyprland<CommandRunner>,
    refs: WindowRefs,
    ui: Option<UiReceipt>,
    owner: Option<yesko_core::auth::session::SessionIdentity>,
}
type Desktop = Arc<Mutex<Option<DesktopContext>>>;

fn selected_session() -> Result<(CommandRunner, String), ToolFailure> {
    match std::env::var("HYPRLAND_INSTANCE_SIGNATURE") {
        Ok(signature) => CommandRunner::new(&signature)
            .map(|runner| (runner, signature))
            .map_err(|_| ToolFailure::External("Hyprland session unavailable.")),
        Err(std::env::VarError::NotPresent) => CommandRunner::for_owner_session()
            .map_err(|_| ToolFailure::External("No unambiguous owner Hyprland session.")),
        _ => Err(ToolFailure::External("Hyprland session unavailable.")),
    }
}

fn context<'a>(
    slot: &'a mut Option<DesktopContext>,
    owner: Option<&yesko_core::auth::session::SessionIdentity>,
) -> Result<&'a mut DesktopContext, ToolFailure> {
    if slot.as_ref().is_none_or(|d| d.owner.as_ref() != owner) {
        // Never preserve a previous authenticated client's references on owner switch.
        *slot = None;
        let (runner, signature) = selected_session()?;
        let refs = WindowRefs::new(&signature).map_err(|_| ToolFailure::Backend)?;
        *slot = Some(DesktopContext {
            native: Hyprland::new(runner),
            refs,
            ui: None,
            owner: owner.cloned(),
        });
    }
    slot.as_mut().ok_or(ToolFailure::Backend)
}
fn existing_context<'a>(
    slot: &'a mut Option<DesktopContext>,
    owner: Option<&yesko_core::auth::session::SessionIdentity>,
) -> Result<&'a mut DesktopContext, ToolFailure> {
    slot.as_mut()
        .filter(|d| d.owner.as_ref() == owner)
        .ok_or(ToolFailure::External(
            "Call desktop_snapshot to get a window reference.",
        ))
}

fn desktop_error(error: yesko_core::platform::hyprland::Error) -> ToolFailure {
    use yesko_core::platform::hyprland::Error::*;
    match error {
        StaleReference => ToolFailure::External("Window changed. Call desktop_snapshot again."),
        Locked => ToolFailure::External("Desktop locked or obscured."),
        Cancelled => ToolFailure::External("Desktop observation cancelled."),
        Unsupported => {
            ToolFailure::External("Hyprland target geometry, identity, or output is unsupported.")
        }
        Ipc => ToolFailure::External("Hyprland compositor IPC unavailable."),
        Json => ToolFailure::External("Hyprland returned invalid or incomplete state."),
        Timeout => ToolFailure::External("Hyprland verification timed out."),
        _ => ToolFailure::External("Hyprland target unavailable or unverified."),
    }
}
fn validated(name: &str, args: &Value) -> Result<Value, ToolFailure> {
    validate_tool(name, args).map_err(|_| ToolFailure::InvalidArguments)
}
fn validate(name: &str, args: &Value) -> Result<(), ToolFailure> {
    validated(name, args).map(|_| ())
}
fn owner_runtime() -> PathBuf {
    // AT-SPI transport verifies the canonical owner-only runtime directory.
    PathBuf::from(format!("/run/user/{}", unsafe { libc::geteuid() }))
}

pub(crate) fn register_local(
    reg: &mut Registry,
    worker: Option<PathBuf>,
) -> Result<(), &'static str> {
    register_screenshot(reg, worker)?;
    // One bounded reference table and one-use receipt per trusted registry.
    // Shared Web cohost uses the existing owner-authenticated registry; the
    // independent Secure Tunnel, Local sessions and OAuth grant filters stay intact.
    let desktop: Desktop = Arc::new(Mutex::new(None));
    let observe = Arc::clone(&desktop);
    reg.register(Tool::new(
        tools()["desktop_snapshot"].clone(),
        |args| validate("desktop_snapshot", args),
        move |_, ctx| {
            let mut slot = observe
                .try_lock()
                .map_err(|_| ToolFailure::External("Desktop observation busy."))?;
            if ctx.is_cancelled() {
                return Err(ToolFailure::Backend);
            }
            let desktop = context(&mut slot, ctx.remote_identity())?;
            desktop.ui = None;
            let snapshot = desktop.native.snapshot(&mut desktop.refs, process_birth);
            match snapshot {
                Ok(v) => Ok(text_result(&v.to_string())),
                Err(_) => {
                    *slot = None;
                    Err(ToolFailure::External("Hyprland snapshot unavailable."))
                }
            }
        },
    )?)?;
    let window_desktop = Arc::clone(&desktop);
    reg.register(Tool::new(
        tools()["window_action"].clone(),
        |args| {
            validate("window_action", args)?;
            window_action(args).map(|_| ())
        },
        move |args, ctx| {
            let (window, action) = window_action(&args)?;
            let mut slot = window_desktop
                .try_lock()
                .map_err(|_| ToolFailure::External("Desktop observation busy."))?;
            let desktop = existing_context(&mut slot, ctx.remote_identity())?;
            if ctx.is_cancelled() {
                return Err(ToolFailure::Backend);
            }
            let (_, locked) = desktop.native.zoom_layout().map_err(desktop_error)?;
            if locked {
                return Err(ToolFailure::External("Desktop locked."));
            }
            if ctx.is_cancelled() {
                return Err(ToolFailure::Backend);
            }
            desktop.ui = None;
            let result = desktop
                .native
                .act_checked(&desktop.refs, &window, action, process_birth, || {
                    ctx.is_cancelled()
                })
                .map_err(desktop_error)?;
            Ok(text_result(
                &result.desktop_response(action, &window).to_string(),
            ))
        },
    )?)?;
    reg.register(Tool::new(
        tools()["app_list"].clone(),
        |args| validate("app_list", args),
        move |_, ctx| {
            if ctx.is_cancelled() {
                return Err(ToolFailure::Backend);
            }
            let apps = app_control::list_apps()
                .map_err(|_| ToolFailure::External("Installed application catalog unavailable."))?;
            if ctx.is_cancelled() {
                return Err(ToolFailure::Backend);
            }
            Ok(text_result(&json!({"apps":apps}).to_string()))
        },
    )?)?;
    let launcher_desktop = Arc::clone(&desktop);
    reg.register(Tool::new(
        tools()["app_launch"].clone(),
        |args| validate("app_launch", args),
        move |args, ctx| {
            if ctx.is_cancelled() {
                return Err(ToolFailure::Backend);
            }
            let id = args["id"].as_str().ok_or(ToolFailure::InvalidArguments)?;
            let mut slot = launcher_desktop
                .try_lock()
                .map_err(|_| ToolFailure::External("Desktop observation busy."))?;
            let desktop = context(&mut slot, ctx.remote_identity())?;
            let (_, locked) = desktop.native.zoom_layout().map_err(desktop_error)?;
            if locked {
                return Err(ToolFailure::External("Desktop locked."));
            }
            if ctx.is_cancelled() {
                return Err(ToolFailure::Backend);
            }
            desktop.ui = None;
            // The owner explicitly selected an installed desktop ID; launch is
            // not a background-focus guarantee or a workspace file operation.
            let result = app_control::launch_app_checked(id, ctx.cancel_flag(), || {
                desktop
                    .native
                    .check_effect_surface(Instant::now() + Duration::from_secs(1))
                    .map_err(|_| {
                        std::io::Error::new(
                            std::io::ErrorKind::PermissionDenied,
                            "desktop locked or obscured",
                        )
                    })
            })
            .map_err(|e| match e.kind() {
                std::io::ErrorKind::NotFound => ToolFailure::NotFound,
                std::io::ErrorKind::InvalidInput => ToolFailure::InvalidArguments,
                _ => ToolFailure::External(
                    "Application launch refused or outcome uncertain. Inspect before retrying.",
                ),
            })?;
            Ok(text_result(&json!(result).to_string()))
        },
    )?)?;
    let wait_desktop = Arc::clone(&desktop);
    reg.register(Tool::new(
        tools()["desktop_wait"].clone(),|args|validate("desktop_wait",args),move|args,ctx|{
            let args=validated("desktop_wait",&args)?;
            let window=args["window"].as_str().ok_or(ToolFailure::InvalidArguments)?;
            let condition=match args["condition"].as_str(){
                Some("active")=>WindowCondition::Active,
                Some("closed")=>WindowCondition::Closed,
                _=>return Err(ToolFailure::InvalidArguments),
            };
            let timeout=Duration::from_millis(args["timeout_ms"].as_u64().ok_or(ToolFailure::InvalidArguments)?);
            let mut slot=wait_desktop.try_lock().map_err(|_|ToolFailure::External("Desktop observation busy."))?;
            let desktop=existing_context(&mut slot,ctx.remote_identity())?;
            desktop.ui=None;
            let outcome=desktop.native.wait_for_window(&desktop.refs,window,condition,timeout,||ctx.is_cancelled(),process_birth)
                .map_err(desktop_error)?;
            let status=match outcome { WaitOutcome::Matched=>"matched", WaitOutcome::TimedOut=>"timed_out", WaitOutcome::Unmapped=>"unmapped" };
            Ok(text_result(&json!({"window":window,"condition":args["condition"],"matched":outcome==WaitOutcome::Matched,"status":status}).to_string()))
        }
    )?)?;
    let ui_desktop = Arc::clone(&desktop);
    reg.register(Tool::new(
        tools()["desktop_ui"].clone(),|args|validate("desktop_ui",args),move|args,ctx|{
            let window=args["window"].as_str().ok_or(ToolFailure::InvalidArguments)?;
            let mut slot=ui_desktop.try_lock().map_err(|_|ToolFailure::External("Desktop observation busy."))?;
            let desktop=existing_context(&mut slot,ctx.remote_identity())?;
            desktop.ui=None;
            let runtime=owner_runtime();
            let socket=accessibility::discover_owner_ui_socket(&runtime)
                .map_err(|_|ToolFailure::External("Owner accessibility bus unavailable."))?;
            let snapshot=accessibility::inspect_owner_ui(&runtime,&socket,|deadline:Instant|{
                if ctx.is_cancelled(){return Err(accessibility::Error::Policy("cancelled"));}
                desktop.native.foreground_window(&desktop.refs,window,deadline,process_birth)
                    .map_err(|_|accessibility::Error::Policy("unverified foreground"))
            }).map_err(|_|ToolFailure::External("Target accessibility structure unavailable or unverified."))?;
            if ctx.is_cancelled(){return Err(ToolFailure::Backend);}
            let mut random=[0u8;16];
            getrandom::getrandom(&mut random).map_err(|_|ToolFailure::Backend)?;
            let prefix=format!("u{}",random.iter().map(|b|format!("{b:02x}")).collect::<String>());
            let mut nodes=Vec::new();
            for(index,node)in snapshot.nodes().iter().enumerate(){
                let mut value=json!(node);
                if node.actionable {value["node"]=json!(format!("{prefix}-{index}"));}
                nodes.push(value);
            }
            let result=json!({"window":window,"nodes":nodes,"truncated":snapshot.truncated(),"labelsAvailable":false});
            if snapshot.nodes().iter().any(|node|node.actionable){
                desktop.ui=Some(UiReceipt{window:window.to_owned(),prefix,snapshot});
            }
            Ok(text_result(&result.to_string()))
        }
    )?)?;
    register_input_tools(reg, Arc::clone(&desktop))?;
    reg.register(Tool::new(
        tools()["desktop_ui_action"].clone(),
        |args| validate("desktop_ui_action", args),
        move |args, ctx| {
            let window = args["window"]
                .as_str()
                .ok_or(ToolFailure::InvalidArguments)?;
            let node = args["node"].as_str().ok_or(ToolFailure::InvalidArguments)?;
            let (prefix, index) = node.rsplit_once('-').ok_or(ToolFailure::InvalidArguments)?;
            let index = index
                .parse::<usize>()
                .map_err(|_| ToolFailure::InvalidArguments)?;
            let mut slot = desktop
                .try_lock()
                .map_err(|_| ToolFailure::External("Desktop observation busy."))?;
            let desktop = existing_context(&mut slot, ctx.remote_identity())?;
            let receipt = desktop
                .ui
                .as_ref()
                .filter(|receipt| {
                    receipt.window == window
                        && receipt.prefix == prefix
                        && receipt
                            .snapshot
                            .nodes()
                            .get(index)
                            .is_some_and(|node| node.actionable)
                })
                .ok_or(ToolFailure::External(
                    "UI snapshot expired or invalid. Call desktop_ui again.",
                ))?;
            let _ = receipt;
            // Consume before dispatch, including cancellation or failed verification.
            let receipt = desktop.ui.take().ok_or(ToolFailure::Backend)?;
            if ctx.is_cancelled() {
                return Err(ToolFailure::Backend);
            }
            let runtime = owner_runtime();
            let socket = accessibility::discover_owner_ui_socket(&runtime)
                .map_err(|_| ToolFailure::External("Owner accessibility bus unavailable."))?;
            let accepted = accessibility::activate_owner_ui_node(
                &runtime,
                &socket,
                receipt.snapshot,
                index,
                |deadline: Instant| {
                    if ctx.is_cancelled() {
                        return Err(accessibility::Error::Policy("cancelled"));
                    }
                    desktop
                        .native
                        .foreground_window(&desktop.refs, window, deadline, process_birth)
                        .map_err(|_| accessibility::Error::Policy("unverified foreground"))
                },
            )
            .map_err(|_| {
                ToolFailure::External(
                    "UI action refused or delivery uncertain; inspect before retrying.",
                )
            })?;
            if !accepted {
                return Err(ToolFailure::External("Application refused UI action."));
            }
            Ok(text_result(
                &json!({"window":window,"accepted":true,"postconditionVerified":false}).to_string(),
            ))
        },
    )?)?;
    Ok(())
}
fn register_input_tools(reg: &mut Registry, desktop: Desktop) -> Result<(), &'static str> {
    use yesko_core::platform::desktop_input::{
        keyboard_wayland::{self, KeyboardAction},
        pointer_wayland::{Button, GuardPhase, Point, Pointer, PointerError},
    };
    fn point(v: &Value) -> Result<[i64; 2], ToolFailure> {
        Ok([
            v["x"].as_i64().ok_or(ToolFailure::InvalidArguments)?,
            v["y"].as_i64().ok_or(ToolFailure::InvalidArguments)?,
        ])
    }
    fn relative(p: [i64; 2], rect: [i64; 4]) -> Result<Point, ToolFailure> {
        let [x, y, w, h] = rect;
        let dx = p[0].checked_sub(x).ok_or(ToolFailure::InvalidArguments)?;
        let dy = p[1].checked_sub(y).ok_or(ToolFailure::InvalidArguments)?;
        if dx < 0 || dy < 0 || dx >= w || dy >= h {
            return Err(ToolFailure::InvalidArguments);
        }
        let cv = |x: i64| u32::try_from(x).map_err(|_| ToolFailure::InvalidArguments);
        Ok(Point {
            x: cv(dx)?,
            y: cv(dy)?,
            width: cv(w)?,
            height: cv(h)?,
        })
    }
    for name in ["desktop_click", "desktop_drag", "desktop_keyboard"] {
        let controls = Arc::clone(&desktop);
        reg.register(Tool::new(
            tools()[name].clone(),
            move |v| validate(name,v),
            move |v,ctx| {
                let v=validated(name,&v)?;
                let window=v["window"].as_str().ok_or(ToolFailure::InvalidArguments)?;
                let mut slot=controls.try_lock().map_err(|_|ToolFailure::External("Desktop input busy."))?;
                let d=existing_context(&mut slot,ctx.remote_identity())?;
                d.ui=None;
                if ctx.is_cancelled(){return Err(ToolFailure::Backend);}
                let deadline=Instant::now()+Duration::from_secs(5);
                d.native.foreground_window(&d.refs,window,deadline,process_birth).map_err(desktop_error)?;
                let (runtime,display,peer)=d.native.wayland_endpoint(deadline).map_err(|_| ToolFailure::External("Wayland socket could not be bound to the current Hyprland compositor."))?;
                if name=="desktop_keyboard" {
                    let action=match v["action"]["kind"].as_str(){
                        Some("text")=>KeyboardAction::text(v["action"]["text"].as_str().ok_or(ToolFailure::InvalidArguments)?),
                        Some("key")=>KeyboardAction::chord(v["action"]["combo"].as_str().ok_or(ToolFailure::InvalidArguments)?),
                        _=>return Err(ToolFailure::InvalidArguments),
                    }.map_err(|_|ToolFailure::InvalidArguments)?;
                    keyboard_wayland::send(&runtime.join(&display),peer,&action,ctx.cancel_flag(),|until|{
                        !ctx.is_cancelled() && d.native.foreground_window(&d.refs,window,until.min(deadline),process_birth).is_ok()
                    }).map_err(|_|ToolFailure::External("Keyboard refused or delivery uncertain; inspect before retrying."))?;
                } else {
                    let start=if name=="desktop_click" {point(&v)?} else {point(&v["from"])?};
                    let end=if name=="desktop_click" {start} else {point(&v["to"])?};
                    let btn=match v["button"].as_str(){
                        Some("left")=>Button::Left,Some("right")=>Button::Right,Some("middle")=>Button::Middle,
                        _=>return Err(ToolFailure::InvalidArguments)
                    };
                    let output=d.native.foreground_pointer_output(&d.refs,window,start,false,deadline,process_birth).map_err(desktop_error)?;
                    if d.native.foreground_pointer_output(&d.refs,window,end,false,deadline,process_birth).map_err(desktop_error)?!=output {
                        return Err(ToolFailure::External("Pointer path must remain in one verified output."));
                    }
                    let a=relative(start,output.geometry)?;
                    let b=relative(end,output.geometry)?;
                    let mut pointer=Pointer::connect(&runtime,&display,&output.name,peer,deadline,ctx.cancel_flag())
                        .map_err(|_|ToolFailure::External("Wayland virtual pointer unavailable or unverified."))?;
                    let guard=|phase:GuardPhase,p:Point|{
                        if ctx.is_cancelled(){return Err(PointerError::TargetChanged);}
                        let at=[output.geometry[0]+i64::from(p.x),output.geometry[1]+i64::from(p.y)];
                        let observed=d.native.foreground_pointer_output(&d.refs,window,at,!matches!(phase,GuardPhase::BeforeMove),deadline,process_birth)
                            .map_err(|_|PointerError::TargetChanged)?;
                        if observed!=output {return Err(PointerError::TargetChanged);}
                        Ok(())
                    };
                    if name=="desktop_click" {pointer.click(a,btn,guard)} else {pointer.drag(a,b,btn,guard)}
                        .map_err(|_|ToolFailure::External("Pointer refused or delivery uncertain; inspect before retrying."))?;
                }
                Ok(text_result(&json!({"window":window,"accepted":true,"postconditionVerified":false,"scope":"foreground","atomicTargetBinding":false}).to_string()))
            },
        )?)?;
    }
    Ok(())
}

#[cfg(test)]
mod desktop_scope_tests {
    use super::*;
    use yesko_core::auth::session::{Principal, SessionIdentity};
    #[test]
    fn cached_reference_context_is_not_shared_across_authenticated_sessions() {
        let identity = |token: &str, sid: &str| {
            SessionIdentity::new(
                Principal::verified_remote("example", "https://fixture.invalid/mcp", token)
                    .unwrap(),
                sid,
            )
            .unwrap()
        };
        let first = identity("synthetic-token-a", "session-a");
        let token_changed = identity("synthetic-token-b", "session-a");
        let sid_changed = identity("synthetic-token-a", "session-b");
        let mut slot = Some(DesktopContext {
            native: Hyprland::new(CommandRunner::new("synthetic-session").unwrap()),
            refs: WindowRefs::new("synthetic-session").unwrap(),
            ui: None,
            owner: Some(first.clone()),
        });
        assert!(existing_context(&mut slot, Some(&first)).is_ok());
        assert!(existing_context(&mut slot, Some(&token_changed)).is_err());
        assert!(existing_context(&mut slot, Some(&sid_changed)).is_err());
        assert!(existing_context(&mut slot, None).is_err());
        assert!(existing_context(&mut slot, Some(&first)).is_ok());
    }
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
