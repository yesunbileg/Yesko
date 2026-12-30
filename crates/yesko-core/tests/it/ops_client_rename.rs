use yesko_core::ops::client_rename::{
    command_edit, environment_edits, qualified_tool_edit, server_key_edit, CommandEdit,
    EnvDisposition, EnvEdit,
};

#[test]
fn exact_legacy_executable_and_python_module_are_renamed() {
    assert_eq!(
        command_edit("agentic-os-mcp", &["--example"]),
        Some(CommandEdit::Executable("OmniMCP"))
    );
    assert_eq!(
        command_edit("python", &["-m", "agentic_os_mcp", "--example"]),
        Some(CommandEdit::Argument {
            index: 1,
            replacement: "omnimcp"
        })
    );
}

#[test]
fn unsupported_commands_and_already_migrated_commands_are_not_guessed() {
    for (exe, args) in [
        ("python", &["-m", "agentic_os_mcp_extra"][..]),
        ("python", &["-m"][..]),
        ("python", &["agentic_os_mcp"][..]),
        ("python", &["-m", "omnimcp"][..]),
        ("OmniMCP", &[][..]),
        ("/some/path/agentic-os-mcp", &[][..]),
        ("agentic-os-mcp --example", &[][..]),
    ] {
        assert_eq!(command_edit(exe, args), None);
    }
}

#[test]
fn server_key_uses_exact_match() {
    assert_eq!(server_key_edit("agentic-os-mcp"), Some("omnimcp"));
    assert_eq!(server_key_edit("other-agentic-os-mcp"), None);
    assert_eq!(server_key_edit("omnimcp"), None);
}

#[test]
fn qualified_tool_prefix_preserves_suffix() {
    assert_eq!(
        qualified_tool_edit("mcp__agentic-os-mcp__desktop").as_deref(),
        Some("mcp__omnimcp__desktop")
    );
    assert_eq!(
        qualified_tool_edit("mcp__agentic-os-mcp__a__b").as_deref(),
        Some("mcp__omnimcp__a__b")
    );
    assert_eq!(qualified_tool_edit("mcp__agentic-os-mcp__"), None);
    assert_eq!(qualified_tool_edit("mcp__omnimcp__desktop"), None);
    assert_eq!(
        qualified_tool_edit("other_mcp__agentic-os-mcp__desktop"),
        None
    );
}

#[test]
fn old_environment_names_move_without_touching_unrelated_names() {
    assert_eq!(
        environment_edits([
            "PATH",
            "AGENTIC_OS_SOCKET",
            "AGENTIC_OS_READONLY",
            "OMNIMCP_KANBAN_FILE"
        ]),
        vec![
            EnvEdit {
                old: "AGENTIC_OS_READONLY".into(),
                new: "OMNIMCP_READONLY".into(),
                disposition: EnvDisposition::MoveOriginal
            },
            EnvEdit {
                old: "AGENTIC_OS_SOCKET".into(),
                new: "OMNIMCP_SOCKET".into(),
                disposition: EnvDisposition::MoveOriginal
            },
        ]
    );
}

#[test]
fn new_key_presence_wins_even_if_value_is_empty() {
    // An empty new value is still represented by presence of its name.
    // The planner intentionally cannot read or compare values.
    let edits = environment_edits([
        "OMNIMCP_READONLY",
        "AGENTIC_OS_READONLY",
        "AGENTIC_OS_READONLY",
    ]);
    assert_eq!(
        edits,
        vec![EnvEdit {
            old: "AGENTIC_OS_READONLY".into(),
            new: "OMNIMCP_READONLY".into(),
            disposition: EnvDisposition::KeepExistingNew
        }]
    );
    assert!(environment_edits(["OMNIMCP_READONLY", "PATH"]).is_empty());
}
