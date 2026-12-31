//! Standalone read-only MCP stdio server for Termux / Android.
//! No shell, network listeners, privileged APIs, or background services.
use serde_json::{json, Value};
use std::fs::{self, File};
use std::io::{self, BufRead, Read, Write};
use std::path::{Path, PathBuf};

const MAX_FRAME: usize = 1024 * 1024;
const MAX_FILE: usize = 256 * 1024;
const MAX_ENTRIES: usize = 20_000;
const PROTOCOLS: &[&str] = &["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];

#[derive(Clone)]
struct Config {
    root: PathBuf,
}

enum Frame {
    Data(Vec<u8>),
    Bad,
    End,
}

fn read_frame(reader: &mut impl BufRead) -> io::Result<Frame> {
    let mut bytes = Vec::new();
    let mut oversized = false;
    loop {
        let buffer = reader.fill_buf()?;
        if buffer.is_empty() {
            return Ok(if bytes.is_empty() && !oversized {
                Frame::End
            } else {
                Frame::Bad
            });
        }
        let newline = buffer.iter().position(|byte| *byte == b'\n');
        let len = newline.unwrap_or(buffer.len());
        if !oversized {
            if len > MAX_FRAME.saturating_sub(bytes.len()) {
                oversized = true;
                bytes.clear();
            } else {
                bytes.extend_from_slice(&buffer[..len]);
            }
        }
        reader.consume(len + usize::from(newline.is_some()));
        if newline.is_some() {
            return Ok(if oversized {
                Frame::Bad
            } else {
                Frame::Data(bytes)
            });
        }
    }
}

fn reply(id: Value, value: Value) -> Value {
    let mut response = json!({"jsonrpc":"2.0"});
    response["id"] = id;
    response["result"] = value;
    response
}

fn rpc_error(id: Value, code: i64, message: &str) -> Value {
    json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":message}})
}

fn tool_ok(value: Value) -> Value {
    let mut result = json!({"content":[{"type":"text"}]});
    result["content"][0]["text"] = Value::String(value.to_string());
    result
}

fn tool_error(message: &str) -> Value {
    json!({"content":[{"type":"text","text":message}],"isError":true})
}

fn credential_path_blocked(path: &Path) -> bool {
    // Sensitive names are denied in every read-only adapter, including listings.
    let mut previous = String::new();
    let mut previous2 = String::new();
    for component in path.components() {
        let Some(name) = component.as_os_str().to_str() else {
            return true;
        };
        let name = name.to_ascii_lowercase();
        let denied = matches!(
            name.as_str(),
            ".ssh"
                | ".aws"
                | ".gnupg"
                | ".kube"
                | ".docker"
                | ".git"
                | ".password-store"
                | ".netrc"
                | ".pgpass"
                | ".npmrc"
                | ".pypirc"
                | ".env"
                | ".envrc"
                | "auth.json"
                | "token.txt"
                | "id_rsa"
                | "id_ecdsa"
                | "id_ed25519"
                | ".bash_history"
                | ".zsh_history"
                | ".python_history"
                | ".azure"
                | ".claude.json"
                | ".vault-token"
                | "cookies.json"
                | "cookies.sqlite"
                | "login data"
                | "logins.json"
                | "key4.db"
                | "msal_token_cache.json"
                | "tokens.json"
        ) || name.starts_with(".env.")
            || (name.starts_with("id_") && !name.ends_with(".pub"))
            || name.ends_with("_history")
            || name.ends_with(".pem")
            || name.ends_with(".key")
            || name.ends_with(".p12")
            || name.ends_with(".pfx")
            || name.ends_with(".kdbx")
            || name.contains("secret")
            || name.contains("credentials")
            || (previous == ".config" && matches!(name.as_str(), "gh" | "rclone" | "hub"))
            || (previous == ".m2" && name == "settings.xml")
            || (previous2 == ".local" && previous == "share" && name == "keyrings");
        if denied {
            return true;
        }
        previous2 = std::mem::replace(&mut previous, name);
    }
    false
}

/// Open via an anchored root fd; deny symlink traversal and blocking FIFOs.
fn open_confined_file(root: &Path, target: &Path) -> Result<File, &'static str> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::path::Component;
    let relative = target
        .strip_prefix(root)
        .map_err(|_| "Path outside permitted root")?;
    let name = CString::new(root.as_os_str().as_bytes()).map_err(|_| "Invalid root")?;
    // SAFETY: name is NUL-terminated; the returned fd is owned here.
    let base = unsafe {
        libc::open(
            name.as_ptr(),
            libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if base < 0 {
        return Err("Root unavailable");
    }
    // SAFETY: base is a fresh valid descriptor.
    let mut dir = unsafe { OwnedFd::from_raw_fd(base) };
    let mut parts = relative.components().peekable();
    while let Some(part) = parts.next() {
        let Component::Normal(part) = part else {
            return Err("Invalid path");
        };
        let name = CString::new(part.as_bytes()).map_err(|_| "Invalid path")?;
        let last = parts.peek().is_none();
        let flags = if last {
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC
        } else {
            libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC
        };
        // SAFETY: both dir and name remain valid throughout the call.
        let fd = unsafe { libc::openat(dir.as_raw_fd(), name.as_ptr(), flags) };
        if fd < 0 {
            return Err("Cannot open confined file");
        }
        // SAFETY: fd is fresh and now owned exclusively.
        let opened = unsafe { OwnedFd::from_raw_fd(fd) };
        if last {
            return Ok(File::from(opened));
        }
        dir = opened;
    }
    Err("Not a regular file")
}

fn allowed_path(cfg: &Config, supplied: &str) -> Result<PathBuf, &'static str> {
    if supplied.is_empty() || supplied.len() > 2048 || supplied.contains('\0') {
        return Err("Invalid path");
    }
    let path = Path::new(supplied);
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        cfg.root.join(path)
    };
    if credential_path_blocked(&absolute) {
        return Err("Credential path denied");
    }
    // Resolve parent components and deny escapes, including symlinks to outside.
    let resolved = absolute.canonicalize().map_err(|_| "Path unavailable")?;
    if credential_path_blocked(&resolved) {
        return Err("Credential path denied");
    }
    if !resolved.starts_with(&cfg.root) {
        return Err("Path outside permitted root");
    }
    // Do not open a symlink as the final path component.
    if fs::symlink_metadata(absolute)
        .map_err(|_| "Path unavailable")?
        .file_type()
        .is_symlink()
    {
        return Err("Symlink access denied");
    }
    Ok(resolved)
}

fn list_files(cfg: &Config, args: &Value) -> Result<Value, &'static str> {
    let object = args.as_object().ok_or("Arguments must be an object")?;
    if object
        .keys()
        .any(|key| !matches!(key.as_str(), "path" | "limit" | "offset"))
    {
        return Err("Unexpected argument");
    }
    let path = match object.get("path") {
        None => ".",
        Some(value) => value.as_str().ok_or("path must be a string")?,
    };
    let limit = match object.get("limit") {
        None => 100,
        Some(value) => value
            .as_u64()
            .filter(|v| (1..=200).contains(v))
            .ok_or("Invalid limit")?,
    };
    let offset = match object.get("offset") {
        None => 0,
        Some(value) => value
            .as_u64()
            .filter(|v| *v <= 9_007_199_254_740_991)
            .ok_or("Invalid offset")?,
    };
    let dir = allowed_path(cfg, path)?;
    let mut entries = Vec::new();
    for item in fs::read_dir(&dir).map_err(|_| "Cannot list directory")? {
        if entries.len() >= MAX_ENTRIES {
            return Err("Directory entry limit exceeded");
        }
        let entry = item.map_err(|_| "Cannot read directory entry")?;
        if credential_path_blocked(&entry.path()) {
            continue;
        }
        let kind = entry.file_type().map_err(|_| "Cannot inspect entry")?;
        let kind = if kind.is_dir() {
            "directory"
        } else if kind.is_file() {
            "file"
        } else {
            "other"
        };
        entries.push((entry.file_name(), kind));
    }
    let total = entries.len();
    let start = usize::try_from(offset).unwrap_or(usize::MAX).min(total);
    let end = (start + limit as usize).min(total);
    // Credential filtering excludes non-UTF8 names. Partition in the same byte
    // order as the wire names, then sort and build JSON only for this page.
    if end < total {
        entries.select_nth_unstable(end);
    }
    if start > 0 && start < end {
        entries[..end].select_nth_unstable(start);
    }
    entries[start..end].sort_unstable();
    let next = (end < total).then_some(end);
    let mut result = json!({"path":dir,"total":total,"nextOffset":next});
    result["entries"] = Value::Array(
        entries[start..end]
            .iter()
            .map(|(name, kind)| json!({"name":name.to_string_lossy(),"kind":kind}))
            .collect(),
    );
    Ok(result)
}

fn read_file(cfg: &Config, args: &Value) -> Result<Value, &'static str> {
    let object = args.as_object().ok_or("Arguments must be an object")?;
    if object.len() != 1 {
        return Err("Expected only path");
    }
    let path = object
        .get("path")
        .and_then(Value::as_str)
        .ok_or("Missing path")?;
    let resolved = allowed_path(cfg, path)?;
    let mut file = open_confined_file(&cfg.root, &resolved)?;
    let metadata = file.metadata().map_err(|_| "Cannot inspect file")?;
    if !metadata.is_file() || metadata.len() > MAX_FILE as u64 {
        return Err("Not a bounded regular file");
    }
    let mut data = Vec::new();
    Read::by_ref(&mut file)
        .take((MAX_FILE + 1) as u64)
        .read_to_end(&mut data)
        .map_err(|_| "Cannot read file")?;
    if data.len() > MAX_FILE {
        return Err("File exceeds size limit");
    }
    let content = String::from_utf8(data).map_err(|_| "File is not UTF-8")?;
    if content.contains('\0') {
        return Err("Binary content is not supported");
    }
    let mut result = json!({"path":resolved,"sizeBytes":content.len()});
    result["content"] = Value::String(content);
    Ok(result)
}

fn tools_list() -> Value {
    json!({"tools":[
        {
            "name":"device_info",
            "description":"Inspect local Termux server platform and allowed root; does not inspect other apps.",
            "inputSchema":{"type":"object","properties":{},"additionalProperties":false},
            "annotations":{"readOnlyHint":true,"destructiveHint":false,"openWorldHint":false}
        },
        {
            "name":"list_files",
            "description":"List entries inside the configured Termux root, sorted and paginated.",
            "inputSchema":{"type":"object","properties":{
                "path":{"type":"string","default":"."},
                "limit":{"type":"integer","minimum":1,"maximum":200,"default":100},
                "offset":{"type":"integer","minimum":0,"maximum":9_007_199_254_740_991_i64,"default":0}
            },"additionalProperties":false},
            "annotations":{"readOnlyHint":true,"destructiveHint":false,"openWorldHint":false}
        },
        {
            "name":"read_file",
            "description":"Read a UTF-8 text file of at most 256 KiB within the configured root.",
            "inputSchema":{"type":"object","properties":{
                "path":{"type":"string","minLength":1,"maxLength":2048}
            },"required":["path"],"additionalProperties":false},
            "annotations":{"readOnlyHint":true,"destructiveHint":false,"openWorldHint":false}
        }
    ]})
}

fn call(cfg: &Config, params: &Value) -> Result<Value, Value> {
    let name = params
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| tool_error("Missing tool name"))?;
    let args = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));
    if !args.is_object() {
        return Err(tool_error("Arguments must be an object"));
    }
    let result = match name {
        "device_info" => {
            if args.as_object().is_some_and(|v| !v.is_empty()) {
                Err("Unexpected argument")
            } else {
                Ok(
                    json!({"os":std::env::consts::OS,"arch":std::env::consts::ARCH,
                    "root":cfg.root,"readOnly":true,"transport":"stdio"}),
                )
            }
        }
        "list_files" => list_files(cfg, &args),
        "read_file" => read_file(cfg, &args),
        _ => return Err(tool_error("Unknown tool")),
    };
    result.map(tool_ok).map_err(tool_error)
}

fn valid_id(id: &Value) -> bool {
    id.is_string() || id.as_i64().is_some() || id.as_u64().is_some()
}

fn serve<R: BufRead, W: Write>(mut reader: R, output: &mut W, cfg: &Config) -> io::Result<()> {
    let mut phase = 0_u8; // 0=new, 1=initialized, 2=ready
    loop {
        let response = match read_frame(&mut reader)? {
            Frame::End => return Ok(()),
            Frame::Bad => Some(rpc_error(Value::Null, -32700, "Invalid or oversized frame")),
            Frame::Data(bytes) => match serde_json::from_slice::<Value>(&bytes) {
                Err(_) => Some(rpc_error(Value::Null, -32700, "Parse error")),
                Ok(msg) => {
                    if !msg.is_object()
                        || msg.get("jsonrpc") != Some(&json!("2.0"))
                        || msg.get("result").is_some()
                        || msg.get("error").is_some()
                    {
                        Some(rpc_error(Value::Null, -32600, "Invalid Request"))
                    } else {
                        let id = msg.get("id").cloned();
                        let method = msg.get("method").and_then(Value::as_str);
                        let params = msg.get("params").cloned().unwrap_or_else(|| json!({}));
                        match (id, method) {
                            (None, Some("notifications/initialized")) if phase == 1 => {
                                if params.is_object() {
                                    phase = 2;
                                }
                                None
                            }
                            (None, _) => None,
                            (Some(id), Some(method)) if valid_id(&id) => {
                                if !params.is_object() {
                                    Some(rpc_error(id, -32602, "Invalid params"))
                                } else {
                                    Some(match method {
                                        "ping" => reply(id, json!({})),
                                        "initialize" if phase == 0 => {
                                            if !params
                                                .get("clientInfo")
                                                .is_some_and(Value::is_object)
                                                || !params
                                                    .get("capabilities")
                                                    .is_some_and(Value::is_object)
                                                || params
                                                    .get("protocolVersion")
                                                    .and_then(Value::as_str)
                                                    .is_none()
                                            {
                                                rpc_error(id, -32602, "Invalid initialization")
                                            } else {
                                                let proposed = params["protocolVersion"]
                                                    .as_str()
                                                    .unwrap_or("");
                                                let agreed = if PROTOCOLS.contains(&proposed) {
                                                    proposed
                                                } else {
                                                    PROTOCOLS[0]
                                                };
                                                phase = 1;
                                                reply(
                                                    id,
                                                    json!({"protocolVersion":agreed,
                                                    "capabilities":{"tools":{"listChanged":false}},
                                                    "serverInfo":{"name":"yesko-android-mcp","version":"0.1.0"},
                                                    "instructions":"Local read-only Termux MCP. No shell, writes, networking or other-app control."}),
                                                )
                                            }
                                        }
                                        "initialize" => {
                                            rpc_error(id, -32600, "Already initialized")
                                        }
                                        _ if phase != 2 => {
                                            rpc_error(id, -32002, "Server not initialized")
                                        }
                                        "tools/list" if params.get("cursor").is_none() => {
                                            reply(id, tools_list())
                                        }
                                        "tools/list" => rpc_error(id, -32602, "Invalid cursor"),
                                        "tools/call" => match call(cfg, &params) {
                                            Ok(value) | Err(value) => reply(id, value),
                                        },
                                        _ => rpc_error(id, -32601, "Method not found"),
                                    })
                                }
                            }
                            _ => Some(rpc_error(Value::Null, -32600, "Invalid Request")),
                        }
                    }
                }
            },
        };
        if let Some(value) = response {
            serde_json::to_writer(&mut *output, &value)?;
            output.write_all(b"\n")?;
            output.flush()?;
        }
    }
}

fn config(args: &[String]) -> Result<Option<Config>, &'static str> {
    if args == ["--help"] || args == ["-h"] {
        return Ok(None);
    }
    let raw = match args {
        [flag, value] if flag == "--root" => PathBuf::from(value),
        _ => return Err("Usage: yesko-android-mcp --root ABSOLUTE_DIRECTORY"),
    };
    if !raw.is_absolute() {
        return Err("Root must be an absolute directory");
    }
    let root = raw.canonicalize().map_err(|_| "Root unavailable")?;
    if !root.is_dir() {
        return Err("Root must be a directory");
    }
    Ok(Some(Config { root }))
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match config(&args) {
        Ok(None) => println!("Usage: yesko-android-mcp --root ABSOLUTE_DIRECTORY\nRead-only stdio MCP server for Termux."),
        Ok(Some(cfg)) => {
            if let Err(error) = serve(io::stdin().lock(), &mut io::stdout().lock(), &cfg) {
                eprintln!("yesko-android-mcp: {error}");
                std::process::exit(1);
            }
        }
        Err(error) => {
            eprintln!("yesko-android-mcp: {error}");
            std::process::exit(2);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Self {
            let n = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path =
                std::env::temp_dir().join(format!("yesko-android-{}-{n}", std::process::id()));
            fs::create_dir(&path).unwrap();
            Self(path.canonicalize().unwrap())
        }
        fn cfg(&self) -> Config {
            Config {
                root: self.0.clone(),
            }
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn conversation(cfg: &Config, extra: &str) -> Vec<Value> {
        let input = format!(
            "{}\n{}\n{extra}",
            json!({"jsonrpc":"2.0","id":1,"method":"initialize",
                "params":{"protocolVersion":"2025-06-18","capabilities":{},
                    "clientInfo":{"name":"test","version":"1"}}}),
            json!({"jsonrpc":"2.0","method":"notifications/initialized","params":{}})
        );
        let mut out = Vec::new();
        serve(io::Cursor::new(input), &mut out, cfg).unwrap();
        String::from_utf8(out)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    #[test]
    fn listing_partitions_visible_entries_before_building_pages() {
        let f = Fixture::new();
        for name in ["雪", "b", "a", ".env", "d", "c"] {
            fs::write(f.0.join(name), b"").unwrap();
        }
        for offset in 0..=6 {
            let page = list_files(&f.cfg(), &json!({"offset":offset,"limit":2})).unwrap();
            let expected: Vec<_> = ["a", "b", "c", "d", "雪"]
                .into_iter()
                .skip(offset)
                .take(2)
                .collect();
            let names: Vec<_> = page["entries"]
                .as_array()
                .unwrap()
                .iter()
                .map(|e| e["name"].as_str().unwrap())
                .collect();
            assert_eq!(names, expected);
            assert_eq!(page["total"], 5);
            assert_eq!(
                page["nextOffset"],
                json!((offset + 2 < 5).then_some(offset + 2))
            );
        }
    }

    #[test]
    fn lists_three_read_only_tools() {
        let f = Fixture::new();
        let request = json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}});
        let rows = conversation(&f.cfg(), &format!("{request}\n"));
        let names: Vec<_> = rows[1]["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|tool| tool["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, ["device_info", "list_files", "read_file"]);
    }

    #[test]
    fn read_and_traversal_denial() {
        let f = Fixture::new();
        fs::write(f.0.join("hello.txt"), "Hello Android").unwrap();
        let request = |id, path| {
            json!({"jsonrpc":"2.0","id":id,"method":"tools/call",
            "params":{"name":"read_file","arguments":{"path":path}}})
        };
        let input = format!(
            "{}\n{}\n",
            request(2, "hello.txt"),
            request(3, "../outside.txt")
        );
        let rows = conversation(&f.cfg(), &input);
        assert!(rows[1]["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("Hello Android"));
        assert_eq!(rows[2]["result"]["isError"], true);
    }

    #[test]
    fn reject_symlinks_binary_and_unknown_tools() {
        let f = Fixture::new();
        fs::write(f.0.join("binary"), [0xff_u8, 0]).unwrap();
        symlink(f.0.join("binary"), f.0.join("alias")).unwrap();
        let req = |id, name, path| {
            json!({"jsonrpc":"2.0","id":id,"method":"tools/call",
            "params":{"name":name,"arguments":{"path":path}}})
        };
        let rows = conversation(
            &f.cfg(),
            &format!(
                "{}\n{}\n{}\n",
                req(2, "read_file", "binary"),
                req(3, "read_file", "alias"),
                req(4, "write_file", "binary")
            ),
        );
        for row in rows.iter().skip(1) {
            assert_eq!(row["result"]["isError"], true);
        }
    }

    #[test]
    fn requires_explicit_root_for_private_data_safety() {
        assert!(config(&[]).is_err());
        assert!(config(&["--root".to_owned(), "relative".to_owned()]).is_err());
    }

    #[test]
    fn credential_names_are_denied_and_hidden_from_listings() {
        let f = Fixture::new();
        for name in [
            ".netrc",
            ".pgpass",
            ".npmrc",
            "token.txt",
            ".envrc",
            ".bash_history",
        ] {
            fs::write(f.0.join(name), b"synthetic fixture").unwrap();
            assert!(
                read_file(&f.cfg(), &json!({"path":name})).is_err(),
                "{name}"
            );
        }
        for (parent, name) in [
            (".ssh", "id_ecdsa"),
            (".aws", "config"),
            (".docker", "config.json"),
            (".kube", "config"),
            (".config/gh", "hosts.yml"),
        ] {
            fs::create_dir_all(f.0.join(parent)).unwrap();
            fs::write(f.0.join(parent).join(name), b"synthetic fixture").unwrap();
            assert!(read_file(&f.cfg(), &json!({"path":format!("{parent}/{name}")})).is_err());
        }
        fs::write(f.0.join("ordinary.txt"), b"harmless").unwrap();
        assert!(read_file(&f.cfg(), &json!({"path":"ordinary.txt"})).is_ok());
        let listing = list_files(&f.cfg(), &json!({"path":"."})).unwrap();
        let names: Vec<_> = listing["entries"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|entry| entry["name"].as_str())
            .collect();
        assert!(names.contains(&"ordinary.txt"));
        assert!(!names.contains(&".netrc"));
        assert!(!names.contains(&".ssh"));
    }

    #[test]
    fn fifo_and_nested_symlinks_cannot_be_read() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        let f = Fixture::new();
        let fifo = f.0.join("pipe");
        let cname = CString::new(fifo.as_os_str().as_bytes()).unwrap();
        // SAFETY: cname is an owned NUL-terminated filename.
        assert_eq!(unsafe { libc::mkfifo(cname.as_ptr(), 0o600) }, 0);
        assert!(read_file(&f.cfg(), &json!({"path":"pipe"})).is_err());
        fs::create_dir(f.0.join("subdir")).unwrap();
        fs::write(f.0.join("subdir/good.txt"), b"safe").unwrap();
        assert!(read_file(&f.cfg(), &json!({"path":"subdir/good.txt"})).is_ok());
        symlink("/etc", f.0.join("outside")).unwrap();
        assert!(read_file(&f.cfg(), &json!({"path":"outside/passwd"})).is_err());
    }

    #[test]
    fn oversized_frame_drained_without_running_suffix() {
        let f = Fixture::new();
        let data = format!(
            "{}\n{}\n",
            "a".repeat(MAX_FRAME + 5),
            json!({"jsonrpc":"2.0","id":7,"method":"ping"})
        );
        let mut out = Vec::new();
        serve(io::Cursor::new(data), &mut out, &f.cfg()).unwrap();
        let replies: Vec<Value> = String::from_utf8(out)
            .unwrap()
            .lines()
            .map(|v| serde_json::from_str(v).unwrap())
            .collect();
        assert_eq!(replies.len(), 2);
        assert_eq!(replies[0]["error"]["code"], -32700);
        assert_eq!(replies[1]["id"], 7);
    }
}
