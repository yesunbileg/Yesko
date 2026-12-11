use std::{env, path::Path};
fn main() -> std::io::Result<()> {
    let args: Vec<_> = env::args().collect();
    if args.len() != 4 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "expected STATE ID RG",
        ));
    }
    yesko_exec::search::run_worker(Path::new(&args[1]), &args[2], Path::new(&args[3]))
}
