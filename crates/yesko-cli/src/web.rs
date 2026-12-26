//! Explicitly opt-in loopback-only web host. External HTTPS transport and
//! client interoperability require separate acceptance; this binary never
//! starts or configures a tunnel.
use std::{
    io::{self, Write},
    net::SocketAddr,
    path::PathBuf,
    process::ExitCode,
    sync::{atomic::AtomicBool, Arc},
};
use yesko_daemon::remote_http::{owner_decide, owner_pending, serve, Gateway, WebConfig};
use yesko_daemon::server::web_capability;

pub(super) fn main(args: &[String]) -> ExitCode {
    match run(args.iter().cloned()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Yesko web: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run(mut args: impl Iterator<Item = String>) -> Result<(), String> {
    let cmd = args.next().ok_or_else(usage)?;
    if matches!(cmd.as_str(), "--help" | "-h" | "help") {
        println!("{}", usage());
        return Ok(());
    }
    let mut root = None;
    let mut state = None;
    let mut resource = None;
    let mut scope = None;
    let mut listen = None;
    let mut request = None;
    let mut decision = None;
    let mut loopback = false;
    let mut clients = Vec::new();
    let mut caps = Vec::new();
    while let Some(key) = args.next() {
        match (cmd.as_str(), key.as_str()) {
            ("serve", "--root") if root.is_none() => {
                root = Some(PathBuf::from(args.next().ok_or_else(usage)?))
            }
            (_, "--state-dir") if state.is_none() => {
                state = Some(PathBuf::from(args.next().ok_or_else(usage)?))
            }
            ("serve", "--resource") if resource.is_none() => {
                resource = Some(args.next().ok_or_else(usage)?)
            }
            ("serve", "--scope") if scope.is_none() => scope = Some(args.next().ok_or_else(usage)?),
            ("serve", "--listen") if listen.is_none() => {
                listen = Some(
                    args.next()
                        .ok_or_else(usage)?
                        .parse::<SocketAddr>()
                        .map_err(|_| "invalid listen address")?,
                )
            }
            ("serve", "--client") => {
                let v = args.next().ok_or_else(usage)?;
                let (id, redirect) = v
                    .split_once('=')
                    .ok_or("expected client_id=https://exact/callback")?;
                clients.push((id.to_owned(), redirect.to_owned()));
            }
            ("serve", "--capability") => caps.push(
                web_capability(&args.next().ok_or_else(usage)?).ok_or("invalid capability ID")?,
            ),
            ("serve", "--loopback-only") if !loopback => loopback = true,
            ("decide", "--request") if request.is_none() => {
                request = Some(args.next().ok_or_else(usage)?)
            }
            ("decide", "--allow") if decision.is_none() => decision = Some(true),
            ("decide", "--deny") if decision.is_none() => decision = Some(false),
            _ => return Err(usage()),
        }
    }
    let state = state.ok_or_else(usage)?;
    match cmd.as_str() {
        "pending" => {
            let data = owner_pending(&state).map_err(|_| "cannot read private pending requests")?;
            println!(
                "{}",
                serde_json::to_string(&data).map_err(|_| "serialization failed")?
            );
            Ok(())
        }
        "decide" => {
            let id = request.ok_or_else(usage)?;
            let allow = decision.ok_or_else(usage)?;
            owner_decide(&state, &id, allow)
                .map_err(|_| "request absent, expired, already decided, or unsafe private state")?;
            println!("{}", serde_json::json!({"request":id,"allow":allow}));
            Ok(())
        }
        "serve" => {
            let listen = listen.ok_or_else(usage)?;
            if !loopback || !listen.ip().is_loopback() {
                return Err("explicit --loopback-only and loopback listen address required".into());
            }
            let root = root.ok_or_else(usage)?;
            let resource = resource.ok_or_else(usage)?;
            let scope = scope.ok_or_else(usage)?;
            let gateway = Gateway::new_web(WebConfig {
                resource,
                scope,
                root,
                state_dir: state,
                clients,
                capabilities: caps,
            })
            .map_err(str::to_owned)?;
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .max_blocking_threads(8)
                .enable_all()
                .build()
                .map_err(|_| "runtime unavailable")?;
            rt.block_on(async move {
                let listener = tokio::net::TcpListener::bind(listen)
                    .await
                    .map_err(|_| "cannot bind loopback listener")?;
                let addr = listener
                    .local_addr()
                    .map_err(|_| "cannot determine listener address")?;
                println!("LISTEN {addr}");
                io::stdout().flush().map_err(|_| "startup receipt failed")?;
                serve(
                    listener,
                    Arc::new(gateway),
                    Arc::new(AtomicBool::new(false)),
                )
                .await
                .map_err(|_| "gateway stopped unexpectedly".to_owned())
            })
        }
        _ => Err(usage()),
    }
}
fn usage() -> String {
    "Usage: Yesko web serve --loopback-only --listen 127.0.0.1:18790 --root /canonical/workspace --state-dir /private/existing/state --resource https://owner.example/mcp --scope yesko:tools --client id=https://exact/callback --capability list_files [--client ...] [--capability ...]\n       Yesko web pending --state-dir /private/existing/state\n       Yesko web decide --state-dir /private/existing/state --request ID (--allow|--deny)\nConfigured PKCE clients require owner approval. The configured Claude callback may also use owner-armed one-use pairing. When using --root /, name the private state directory .yesko-web-private. External TLS/tunnel routing is configured separately.".into()
}
