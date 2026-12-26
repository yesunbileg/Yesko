use std::{collections::BTreeMap, ffi::OsString, path::Path, time::Duration};
use yesko_core::integrations::openai_tunnel::*;

fn settings(entries: &[(&str, &str)]) -> BTreeMap<String, String> {
    entries
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

#[test]
fn default_ports_and_exact_argument_boundaries() {
    let cfg =
        Config::from_settings(&settings(&[("CONTROL_PLANE_TUNNEL_ID", "synthetic id")])).unwrap();
    assert_eq!(cfg.dashboard_port(), 18789);
    assert_eq!(cfg.health_addr(), "127.0.0.1:18080");
    assert_eq!(
        cfg.client_args(),
        [
            "run",
            "--control-plane.tunnel-id",
            "synthetic id",
            "--health.listen-addr",
            "127.0.0.1:18080"
        ]
        .map(OsString::from)
    );
}

#[test]
fn rejects_invalid_ports_and_non_loopback() {
    for (key, value) in [
        ("DASHBOARD_PORT", "1023"),
        ("DASHBOARD_PORT", "65536"),
        ("DASHBOARD_PORT", "018789"),
        ("HEALTH_LISTEN_ADDR", "0.0.0.0:18080"),
        ("HEALTH_LISTEN_ADDR", "127.0.0.1:0"),
        ("HEALTH_LISTEN_ADDR", "127.0.0.1:65536"),
    ] {
        assert!(Config::from_settings(&settings(&[
            ("CONTROL_PLANE_TUNNEL_ID", "fixture"),
            (key, value)
        ]))
        .is_err());
    }
}

#[test]
fn credential_file_precedence_and_missing_key() {
    let no_key =
        Config::from_settings(&settings(&[("CONTROL_PLANE_TUNNEL_ID", "fixture")])).unwrap();
    assert!(no_key
        .start_command(Path::new("/fixture/mcp"), "yesko-mcp stdio")
        .is_err());
    let cfg = Config::from_settings(&settings(&[
        ("CONTROL_PLANE_TUNNEL_ID", "fixture"),
        ("UD_TUNNEL_API_KEY_FILE", "/not-a-real-file synthetic"),
        ("CONTROL_PLANE_API_KEY", "synthetic-only"),
    ]))
    .unwrap();
    assert_eq!(
        cfg.client_args().last().unwrap(),
        &OsString::from("file:/not-a-real-file synthetic")
    );
    assert!(cfg
        .start_command(Path::new("/fixture/mcp"), "yesko-mcp stdio")
        .is_err());
    let cfg = Config::from_settings(&settings(&[
        ("CONTROL_PLANE_TUNNEL_ID", "fixture"),
        ("UD_TUNNEL_API_KEY_FILE", "/legacy-key"),
        ("YESKO_TUNNEL_API_KEY_FILE", "/current-key"),
    ]))
    .unwrap();
    assert_eq!(cfg.client_args().last().unwrap(), "file:/current-key");
}

#[test]
fn launch_uses_rust_command_and_does_not_put_inline_key_in_argv() {
    let cfg = Config::from_settings(&settings(&[
        ("CONTROL_PLANE_TUNNEL_ID", "fixture"),
        ("CONTROL_PLANE_API_KEY", "synthetic-only"),
    ]))
    .unwrap();
    let cmd = cfg
        .start_command(Path::new("/fixture/mcp"), "yesko-mcp stdio")
        .unwrap();
    assert_eq!(
        cmd.get_program(),
        Path::new("/fixture/mcp/bin/tunnel-client-runtime").as_os_str()
    );
    assert_eq!(cmd.get_current_dir(), Some(Path::new("/fixture")));
    assert!(!cmd.get_args().any(|arg| arg == "synthetic-only"));
    assert!(cmd
        .get_envs()
        .any(|(key, val)| key == "MCP_COMMAND"
            && val == Some(std::ffi::OsStr::new("yesko-mcp stdio"))));
    assert!(cmd
        .get_envs()
        .any(|(key, val)| key == "NODE_ENV" && val.is_none()));
}

#[test]
fn web_tunnel_routes_to_existing_yesko_http_without_a_child_server() {
    let cfg = Config::from_settings(&settings(&[
        ("CONTROL_PLANE_TUNNEL_ID", "fixture"),
        ("CONTROL_PLANE_API_KEY", "synthetic-only"),
    ]))
    .unwrap();
    let client = Path::new("/fixture/bin/tunnel-client");
    let workdir = Path::new("/fixture/yesko");
    let cmd = cfg.start_web_command(client, workdir).unwrap();
    assert_eq!(cmd.get_program(), client.as_os_str());
    assert_eq!(cmd.get_current_dir(), Some(workdir));
    assert!(!cmd.get_args().any(|arg| arg == "synthetic-only"));
    assert!(cmd.get_envs().any(|(key, val)| key == "MCP_SERVER_URL"
        && val == Some(std::ffi::OsStr::new("http://127.0.0.1:18790/mcp"))));
    for key in [
        "MCP_COMMAND",
        "MCP_EXTRA_HEADERS",
        "MCP_DISCOVERY_EXTRA_HEADERS",
        "TUNNEL_CLIENT_CONFIG",
    ] {
        assert!(!cmd
            .get_envs()
            .any(|(name, value)| name == key && value.is_some()));
    }
    let custom = cfg
        .start_web_command_at(client, workdir, "[::1]:19237".parse().unwrap())
        .unwrap();
    let args: Vec<_> = custom.get_args().collect();
    assert!(args
        .windows(2)
        .any(|pair| pair[0] == "--mcp.server-url" && pair[1] == "http://[::1]:19237/mcp"));
    assert!(args.contains(&std::ffi::OsStr::new("--control-plane.poll-channel=main")));
    assert!(args.contains(&std::ffi::OsStr::new("--log.http-raw-unsafe=false")));
    assert!(cfg
        .start_web_command_at(client, workdir, "0.0.0.0:19237".parse().unwrap())
        .is_err());
    assert!(cfg
        .start_web_command_at(client, workdir, "127.0.0.1:0".parse().unwrap())
        .is_err());
    assert!(cfg
        .start_web_command(Path::new("tunnel-client"), workdir)
        .is_err());
}

#[test]
fn dotenv_is_literal_not_shell() {
    let parsed = parse_settings(
        "# comment\nexport DASHBOARD_PORT=18789\nCONTROL_PLANE_TUNNEL_ID='synthetic id'\n",
    )
    .unwrap();
    assert_eq!(parsed["CONTROL_PLANE_TUNNEL_ID"], "synthetic id");
    assert!(parse_settings("CONTROL_PLANE_TUNNEL_ID=$(touch /tmp/example)").is_err());
    assert!(parse_settings("CONTROL_PLANE_TUNNEL_ID=foo; echo x").is_err());
}

#[test]
fn exact_argv_matching_rejects_other_project_and_extra_flags() {
    let cfg = Config::from_settings(&settings(&[("CONTROL_PLANE_TUNNEL_ID", "fixture")])).unwrap();
    let client = Path::new("/fixture/mcp/bin/tunnel-client-runtime");
    let mut argv = vec![client.as_os_str().to_os_string()];
    argv.extend(cfg.client_args());
    assert!(matches_process(client, &cfg, &argv));
    argv[0] = OsString::from("/other/bin/tunnel-client-runtime");
    assert!(!matches_process(client, &cfg, &argv));
    argv[0] = client.as_os_str().to_os_string();
    argv.push(OsString::from("--extra"));
    assert!(!matches_process(client, &cfg, &argv));
}

struct FakeBackend {
    processes: Vec<Process<u32>>,
    signalled: Vec<u32>,
    alive: bool,
    waits: usize,
}
impl StopBackend for FakeBackend {
    type Handle = u32;
    fn processes(&mut self) -> std::io::Result<Vec<Process<u32>>> {
        Ok(std::mem::take(&mut self.processes))
    }
    fn terminate(&mut self, handle: &u32) -> std::io::Result<()> {
        self.signalled.push(*handle);
        Ok(())
    }
    fn alive(&mut self, _: &u32) -> std::io::Result<bool> {
        Ok(self.alive)
    }
    fn wait(&mut self, delay: Duration) {
        assert_eq!(delay, Duration::from_millis(250));
        self.waits += 1;
    }
}

#[test]
fn stop_is_scoped_and_reports_timeout() {
    let cfg = Config::from_settings(&settings(&[("CONTROL_PLANE_TUNNEL_ID", "fixture")])).unwrap();
    let client = Path::new("/fixture/mcp/bin/tunnel-client-runtime");
    let mut argv = vec![client.as_os_str().to_os_string()];
    argv.extend(cfg.client_args());
    let mut backend = FakeBackend {
        processes: vec![
            Process { handle: 1, argv },
            Process {
                handle: 2,
                argv: vec![OsString::from("other")],
            },
        ],
        signalled: vec![],
        alive: true,
        waits: 0,
    };
    assert_eq!(
        stop_matching(&mut backend, client, &cfg).unwrap(),
        StopOutcome::StillStopping(1)
    );
    assert_eq!(backend.signalled, vec![1]);
    assert_eq!(backend.waits, 40);
    assert_eq!(
        stop_matching(&mut backend, client, &cfg).unwrap(),
        StopOutcome::AlreadyStopped
    );
}

#[test]
fn systemd_stop_requires_project_ownership_and_stops_remote_first() {
    assert!(service_stop_commands(false, true).is_empty());
    let commands = service_stop_commands(true, true);
    assert_eq!(commands.len(), 2);
    assert!(!commands[0].1);
    assert!(commands[1].1);
    assert_eq!(
        commands[0].0.get_args().last().unwrap(),
        "yesko-web.service"
    );
    assert_eq!(
        commands[1].0.get_args().last().unwrap(),
        "yesko-personal-tunnel.service"
    );
}

#[test]
fn tunnel_profile_rejects_non_origin_oauth_trust() {
    let listener = "127.0.0.1:19237".parse().unwrap();
    for origin in [
        "http://fixture.example",
        "https://*.fixture.example",
        "https://fixture.example/path",
        "https://fixture.example?key=fixture",
        "https://owner@fixture.example",
    ] {
        assert!(web_tunnel_profile(listener, origin).is_err(), "{origin}");
    }
}
