use crate::{
    dispatch::{CallContext, Registry, Tool, ToolFailure},
    read_capabilities::{verify_owner_root_path, workspace_path_denied},
    server::ServerConfig,
};
use serde_json::{json, Value};
use std::{
    ffi::OsStr,
    io,
    path::{Component, Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};
use yesko_core::auth::private_paths::private_dir_recursive;
use yesko_core::contract::mcp::{text_result, tools, validate_tool};
use yesko_core::exec::{
    command::{self, CommandSpec, Profile},
    jobs::native_runtime::{Client, InteractiveSpec, JobView, LaunchSpec, Runtime},
    workspace_policy::{configured_path, WorkspacePolicy},
};
use yesko_core::platform::file_ops::revision;

const TOOLS: [(&str, &str); 7] = [
    ("run_command", "Run a program directly in the workspace with a timeout and bounded output."),
    ("run_long_command", "Start a noninteractive background job. Use process_output to read its output."),
    ("process_start", "Start an interactive program in a terminal. Use process_input and process_output to interact."),
    ("process_input", "Send literal text and optionally Enter to an interactive process."),
    ("process_output", "Read a bounded page of retained job output."),
    ("process_sessions", "List retained jobs and their current execution state."),
    ("process_stop", "Stop a background or interactive job."),
];

pub(crate) fn requires_worker(name: &str) -> bool {
    name != "run_command" && TOOLS.iter().any(|tool| tool.0 == name)
}

pub(crate) fn register(
    registry: &mut Registry,
    root: &Path,
    config: &ServerConfig,
    isolated_owner_root: bool,
) -> Result<(), &'static str> {
    let context = Arc::new(CommandTools {
        root: root.to_owned(),
        search_state: config.state_dir.clone(),
        job_dir: config.job_dir.clone(),
        worker: config.job_worker.clone(),
        runtime: Arc::clone(&config.jobs),
        isolated_policy: config.isolated_policy.clone(),
        isolated_owner_root,
    });
    for (name, description) in TOOLS {
        let mut descriptor = tools()[name].clone();
        descriptor["description"] = json!(description);
        let context = Arc::clone(&context);
        let tool = Tool::new(
            descriptor,
            move |args| {
                validate_tool(name, args)
                    .map(|_| ())
                    .map_err(|_| ToolFailure::InvalidArguments)
            },
            move |args, call| context.call(name, &args, call),
        )?;
        let tool = if matches!(name, "process_output" | "process_sessions") {
            tool.with_job_observation()?
        } else {
            tool
        };
        let tool = if name == "run_command" {
            tool.with_command_access()
        } else {
            tool
        };
        registry.register(tool)?;
    }
    Ok(())
}

struct CommandTools {
    root: PathBuf,
    search_state: PathBuf,
    job_dir: PathBuf,
    worker: PathBuf,
    runtime: Arc<Mutex<Option<Runtime>>>,
    isolated_policy: Option<Arc<WorkspacePolicy>>,
    isolated_owner_root: bool,
}

impl CommandTools {
    fn client(&self, call: &CallContext) -> Result<Client, ToolFailure> {
        let mut guard = self.runtime.lock().map_err(|_| ToolFailure::Backend)?;
        if call.is_cancelled() {
            return Err(ToolFailure::External("Request cancelled before dispatch."));
        }
        if guard.is_none() {
            if !self.job_dir.is_absolute()
                || self.job_dir.components().any(|c| c == Component::ParentDir)
                || (self.job_dir.starts_with(&self.root)
                    && !yesko_core::exec::workspace_policy::state_can_be_inside_root(
                        &self.root,
                        &self.job_dir,
                    ))
                || self.root.starts_with(&self.job_dir)
                || self.job_dir.starts_with(&self.search_state)
                    && !self.search_state.as_os_str().is_empty()
            {
                return Err(ToolFailure::Backend);
            }
            let dir = private_dir_recursive(&self.job_dir).map_err(job_error)?;
            *guard = Some(Runtime::open(&dir, &self.worker).map_err(job_error)?);
        }
        Ok(guard
            .as_ref()
            .expect("runtime opened")
            .client()
            .with_cancellation(call.shared_cancellation()))
    }

    fn cwd(&self, raw: &str, command: &str) -> Result<PathBuf, ToolFailure> {
        let relative;
        let mut input = Path::new(raw);
        if !input.is_absolute() {
            relative = raw.replace('\\', "/");
            input = Path::new(&relative);
            if input.is_absolute() || input.components().any(|c| c == Component::ParentDir) {
                return Err(ToolFailure::PermissionRequired);
            }
        }
        let target = self.root.join(input);
        if workspace_path_denied(&target, self.isolated_owner_root) {
            return Err(ToolFailure::PermissionRequired);
        }
        if self.isolated_owner_root {
            verify_owner_root_path(&target)?;
        }
        let cwd = target
            .canonicalize()
            .map_err(|e| not_found(e, "Working directory not found."))?;
        if !cwd.starts_with(&self.root)
            || !cwd.is_dir()
            || workspace_path_denied(&cwd, self.isolated_owner_root)
            || (self.isolated_owner_root && cwd != target)
        {
            return Err(ToolFailure::PermissionRequired);
        }
        if let Some(policy) = self.isolated_policy.as_deref() {
            return command_in_policy(&cwd, command, policy)
                .then_some(cwd)
                .ok_or(ToolFailure::PermissionRequired);
        }
        let configured = configured_path();
        if configured.is_none() && self.search_state.as_os_str().is_empty() {
            return Ok(cwd);
        }
        let default = self.search_state.join("security-policy.json");
        let policy_file = configured.as_deref().unwrap_or(&default);
        match WorkspacePolicy::read(policy_file) {
            Ok(Some(policy)) => {
                if !command_in_policy(&cwd, command, &policy) {
                    return Err(ToolFailure::PermissionRequired);
                }
            }
            Ok(None) if configured.is_none() => {}
            _ => {
                return Err(ToolFailure::External(
                    "The workspace policy is unavailable or invalid.",
                ))
            }
        }
        Ok(cwd)
    }

    fn call(&self, name: &str, args: &Value, call: &CallContext) -> Result<Value, ToolFailure> {
        let args = validate_tool(name, args).map_err(|_| ToolFailure::InvalidArguments)?;
        let result = if let Some(program) = args["command"].as_str() {
            let argv: Vec<_> = args["args"]
                .as_array()
                .expect("validated argv")
                .iter()
                .map(|arg| arg.as_str().expect("validated arg"))
                .collect();
            let raw_cwd = args["cwd"].as_str().expect("validated cwd");
            if raw_cwd.is_empty()
                || [program, raw_cwd]
                    .into_iter()
                    .chain(argv.iter().copied())
                    .any(|s| s.contains('\0'))
            {
                return Err(ToolFailure::InvalidArguments);
            }
            let cwd = self.cwd(raw_cwd, program)?;
            if name == "run_command" {
                let mut spec = CommandSpec::new(program, Profile::Workspace);
                spec.root = Some(self.root.clone());
                spec.cwd = Some(cwd);
                spec.args = argv.into_iter().map(Into::into).collect();
                spec.timeout = Duration::from_millis(number(&args, "timeoutMs") as u64);
                command_payload(
                    command::run(&spec, call.cancel_flag())
                        .map_err(|e| not_found(e, "Program not found."))?,
                )
            } else {
                let client = self.client(call)?;
                let argv = argv.into_iter().map(str::to_owned).collect::<Vec<_>>();
                let view = if name == "run_long_command" {
                    let fingerprint = revision(
                        &serde_json::to_vec(&(&program, &argv, &cwd))
                            .map_err(|_| ToolFailure::InvalidArguments)?,
                    );
                    client.run_long_command(LaunchSpec {
                        cwd,
                        command: program.to_owned(),
                        args: argv,
                        fingerprint,
                        request_id: args["requestId"].as_str().map(str::to_owned),
                    })
                } else {
                    client.process_start(InteractiveSpec {
                        cwd,
                        command: program.to_owned(),
                        args: argv,
                    })
                }
                .map_err(|e| not_found(e, "Program not found."))?;
                let mut result = job_payload(&view.job);
                result["persistent"] = json!(view.persistent);
                result["offset"] = json!(view.offset);
                if let Some(cwd) = view.cwd {
                    result["cwd"] = json!(cwd);
                }
                if name == "run_long_command" {
                    result["reused"] = json!(view.reused);
                }
                result
            }
        } else {
            self.process(name, &args, call)?
        };
        Ok(text_result(&result.to_string()))
    }

    fn process(&self, name: &str, args: &Value, call: &CallContext) -> Result<Value, ToolFailure> {
        let client = self.client(call)?;
        let id = args["id"].as_str().unwrap_or_default();
        match name {
            "process_sessions" => {
                let rows = client.process_sessions().map_err(job_error)?;
                Ok(json!({"sessions": rows.iter().map(job_payload).collect::<Vec<_>>()}))
            }
            "process_output" => {
                let view = client
                    .process_output(id, number(args, "offset"), number(args, "limitBytes"))
                    .map_err(|e| not_found(e, NO_JOB))?;
                let mut result = job_payload(&view.job);
                result["output"] = json!(view.output);
                result["offset"] = json!(view.offset);
                result["nextOffset"] = json!(view.next_offset);
                result["totalBytes"] = json!(view.total_bytes);
                result["truncated"] = json!(view.truncated);
                result["initialPane"] = json!(view.initial_pane);
                Ok(result)
            }
            "process_input" => {
                let input = args["input"].as_str().expect("validated input");
                let enter = args["pressEnter"].as_bool().expect("validated pressEnter");
                client
                    .process_input(id, input, enter)
                    .map_err(|e| not_found(e, NO_JOB))?;
                Ok(json!({"id": id, "accepted": true, "running": true}))
            }
            "process_stop" => {
                let view = client.process_stop(id).map_err(|e| not_found(e, NO_JOB))?;
                let mut result = job_payload(&view.job);
                result["stopped"] = json!(view.stopped);
                Ok(result)
            }
            _ => unreachable!("registered process tool"),
        }
    }
}

fn command_in_policy(cwd: &Path, command: &str, policy: &WorkspacePolicy) -> bool {
    policy
        .allowed_directories
        .iter()
        .any(|allowed| cwd.starts_with(allowed))
        && !Path::new(command).file_name().is_some_and(|name| {
            policy
                .blocked_commands
                .iter()
                .any(|blocked| name == OsStr::new(blocked))
        })
}

fn number(args: &Value, key: &str) -> usize {
    args[key].as_f64().expect("validated integer") as usize
}

fn job_payload(job: &JobView) -> Value {
    json!({
        "id": job.id, "kind": job.kind.as_str(), "running": job.running, "state": job.state,
        "exitCode": job.exit_code, "idleWarning": job.idle_warning, "idleSeconds": job.idle_seconds,
        "cleanupPending": job.cleanup_pending,
    })
}

fn command_payload(output: command::CommandResult) -> Value {
    let mut result =
        json!({"code": output.code, "stdout": String::from_utf8_lossy(&output.stdout)});
    if !output.stderr.is_empty() {
        result["stderr"] = json!(String::from_utf8_lossy(&output.stderr));
    }
    for (key, tail) in [
        ("stdoutTail", &output.stdout_tail),
        ("stderrTail", &output.stderr_tail),
    ] {
        if !tail.is_empty() {
            result[key] = json!(String::from_utf8_lossy(tail));
        }
    }
    if let Some(signal) = output.signal {
        result["signal"] = match signal {
            libc::SIGHUP => json!("SIGHUP"),
            libc::SIGINT => json!("SIGINT"),
            libc::SIGQUIT => json!("SIGQUIT"),
            libc::SIGILL => json!("SIGILL"),
            libc::SIGABRT => json!("SIGABRT"),
            libc::SIGBUS => json!("SIGBUS"),
            libc::SIGFPE => json!("SIGFPE"),
            libc::SIGKILL => json!("SIGKILL"),
            libc::SIGUSR1 => json!("SIGUSR1"),
            libc::SIGSEGV => json!("SIGSEGV"),
            libc::SIGUSR2 => json!("SIGUSR2"),
            libc::SIGPIPE => json!("SIGPIPE"),
            libc::SIGALRM => json!("SIGALRM"),
            libc::SIGTERM => json!("SIGTERM"),
            _ => json!(signal),
        };
    }
    for (key, set) in [
        ("timedOut", output.timed_out()),
        ("requestInterrupted", output.request_interrupted()),
        (
            "mayHavePartiallyCompleted",
            output.may_have_partially_completed,
        ),
        ("truncated", output.truncated),
    ] {
        if set {
            result[key] = json!(true);
        }
    }
    result
}

const NO_JOB: &str = "Job not found. Next: list the retained jobs.";

fn not_found(error: io::Error, message: &'static str) -> ToolFailure {
    if error.kind() == io::ErrorKind::NotFound {
        ToolFailure::External(message)
    } else {
        job_error(error)
    }
}

fn job_error(error: io::Error) -> ToolFailure {
    match error.kind() {
        io::ErrorKind::InvalidInput => ToolFailure::InvalidArguments,
        io::ErrorKind::NotFound => ToolFailure::External("Program, job or directory not found."),
        io::ErrorKind::PermissionDenied => ToolFailure::PermissionRequired,
        io::ErrorKind::Interrupted => ToolFailure::External("Request interrupted before dispatch."),
        io::ErrorKind::WouldBlock => ToolFailure::External("The job service is busy."),
        _ => ToolFailure::Backend,
    }
}
