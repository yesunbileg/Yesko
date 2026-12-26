use std::{path::Path, process::ExitCode};
use yesko_core::exec::native_worker::worker_main;
pub(super) fn main(args: &[String]) -> ExitCode {
    let result = match args {
        [flag, root, id, program, tail @ ..] if flag == "--interactive-worker" => {
            yesko_core::exec::native_pty::interactive_worker_main(
                Path::new(root),
                id,
                program,
                tail,
            )
        }
        [root, id, program, tail @ ..] if !root.starts_with("--") => {
            worker_main(Path::new(root), id, program, tail)
        }
        _ => return ExitCode::from(2),
    };
    if result.is_ok() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
