use std::collections::VecDeque;
use yesko_core::integrations::omni_native::*;

#[derive(Default)]
struct Fixture {
    calls: Vec<Command>,
    replies: VecDeque<Reply>,
}
impl Runner for Fixture {
    fn run(&mut self, command: Command) -> Result<Reply, Fault> {
        self.calls.push(command);
        self.replies.pop_front().ok_or(Fault::Execution)
    }
}
fn reply(code: i32, text: &str, truncated: bool) -> Reply {
    Reply {
        code,
        text: text.into(),
        truncated,
    }
}
fn fixture(replies: Vec<Reply>) -> Fixture {
    Fixture {
        calls: vec![],
        replies: replies.into(),
    }
}
#[test]
fn command_validation() {
    assert_eq!(
        user_command(&["/usr/bin/sudo".into()], "", 1.0, false),
        Err(Fault::PermissionRequired)
    );
    assert_eq!(
        user_command(&["echo".into()], "", f64::NAN, false),
        Err(Fault::InvalidParams)
    );
    assert_eq!(user_command(&[], "", 1.0, false), Err(Fault::InvalidParams));
    let cmd = user_command(&["echo".into(), "a; b".into()], "/tmp", 2.5, false).unwrap();
    assert_eq!(cmd.argv, ["echo", "a; b"]);
    assert_eq!(cmd.timeout_ms, 2500);
    assert!(!cmd.admin);
}
#[test]
fn flatpak_readback_is_required() {
    let mut r = fixture(vec![reply(0, "", false), reply(1, "", false)]);
    let receipt = flatpak(
        &mut r,
        PackageOperation::Remove,
        "org.example.App",
        Scope::System,
        "flathub",
    )
    .unwrap();
    assert!(receipt.verified);
    assert!(r.calls[0].admin);
    assert!(!r.calls[1].admin);
    assert_eq!(
        r.calls[0].argv,
        ["flatpak", "--system", "uninstall", "-y", "org.example.App"]
    );
    let mut failed = fixture(vec![reply(2, "failed", false)]);
    assert_eq!(
        flatpak(
            &mut failed,
            PackageOperation::Install,
            "org.example.App",
            Scope::User,
            "flathub"
        ),
        Err(Fault::Execution)
    );
    assert_eq!(failed.calls.len(), 1);
    assert_eq!(
        flatpak(
            &mut failed,
            PackageOperation::Install,
            "--help",
            Scope::User,
            "flathub"
        ),
        Err(Fault::InvalidParams)
    );
}
#[test]
fn service_change_checks_state_and_undo() {
    let mut r = fixture(vec![
        reply(0, "ActiveState=inactive\nUnitFileState=disabled\n", false),
        reply(0, "", false),
        reply(0, "ActiveState=active\nUnitFileState=disabled\n", false),
    ]);
    let receipt =
        service_change(&mut r, "demo.service", Scope::User, ServiceOperation::Start).unwrap();
    assert!(receipt.verified);
    assert_eq!(receipt.undo, ServiceOperation::Stop);
    assert_eq!(
        r.calls[1].argv,
        ["systemctl", "--no-pager", "--user", "start", "demo.service"]
    );
    let mut truncated = fixture(vec![reply(0, "ActiveState=active", true)]);
    assert_eq!(
        service_status(&mut truncated, "demo.service", Scope::User),
        Err(Fault::VerificationFailed)
    );
    assert_eq!(
        service_status(&mut truncated, "--all", Scope::User),
        Err(Fault::InvalidParams)
    );
}
#[test]
fn dnd_false_readback_and_brightness_validation() {
    let mut r = fixture(vec![reply(0, "", false), reply(0, "TRUE\n", false)]);
    assert!(!set_dnd(&mut r, false).unwrap().verified);
    assert_eq!(
        r.calls[0].argv,
        ["caelestia", "shell", "notifs", "disableDnd"]
    );
    assert_eq!(brightness_command(0), Err(Fault::InvalidParams));
    assert_eq!(
        brightness_command(100).unwrap().argv,
        ["caelestia", "shell", "brightness", "set", "1.0"]
    );
}
#[test]
fn search_and_desktop_validation() {
    let search = file_search("/tmp", "--foo", "*.rs", true).unwrap();
    assert_eq!(
        &search.argv[search.argv.len() - 3..],
        ["--", "--foo", "/tmp"]
    );
    assert_eq!(search.accepted, [0, 1]);
    assert_eq!(desktop_launch("../foo.desktop"), Err(Fault::InvalidParams));
    assert_eq!(
        desktop_launch("org.example.App.desktop").unwrap().argv,
        ["gtk-launch", "org.example.App.desktop"]
    );
}
#[test]
fn recipes_stop_on_failure() {
    let steps = diagnose_slow();
    let mut seen = Vec::new();
    let result = run_recipe(&steps, |step| {
        seen.push(step.id);
        if step.id == "processes" {
            Err(Fault::Execution)
        } else {
            Ok(())
        }
    });
    assert_eq!(result, Err(Fault::Execution));
    assert_eq!(seen, ["system", "processes"]);
    assert_eq!(
        alias("service.restart"),
        Some(("service.change", Some("restart")))
    );
    assert_eq!(alias("server.start"), Some(("pty.start", None)));
}
