use std::{path::Path, process::ExitCode};

pub(super) fn main(args: &[String]) -> ExitCode {
    let [state, id, rg] = args else {
        eprintln!("Yesko worker search: expected STATE ID RG");
        return ExitCode::from(2);
    };
    match yesko_core::exec::search::run_worker(Path::new(state), id, Path::new(rg)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Yesko worker search: {error}");
            ExitCode::FAILURE
        }
    }
}
