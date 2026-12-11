use std::{
    path::Path,
    thread,
    time::{Duration, Instant},
};
use yesko_exec::{
    native_worker::{launch, output, worker_main},
    Supervisor,
};
fn main() {
    let a: Vec<String> = std::env::args().collect();
    if a.get(1).map(String::as_str) == Some("--interactive-worker") {
        if a.len() < 5 {
            std::process::exit(2);
        }
        if yesko_exec::native_pty::interactive_worker_main(Path::new(&a[2]), &a[3], &a[4], &a[5..])
            .is_err()
        {
            std::process::exit(1);
        }
        return;
    }
    if a.get(1).map(String::as_str) == Some("--test-supervisor") {
        let root = Path::new(&a[2]);
        let mut s = Supervisor::open(root).unwrap();
        let (r, _child) = launch(
            &mut s,
            &std::env::current_exe().unwrap(),
            Path::new("/tmp"),
            "/bin/sh",
            &[
                "-c".into(),
                "printf '%s ' \"$$\"; sleep 30 & printf '%s\\n' \"$!\"; wait".into(),
            ],
            &"3".repeat(64),
            None,
        )
        .unwrap();
        let until = Instant::now() + Duration::from_secs(5);
        loop {
            let p = output(&s, &r.job.id, 0, 1024).unwrap();
            if p.data.ends_with(b"\n") {
                let tmp = root.join("ready.tmp");
                std::fs::write(
                    &tmp,
                    format!("{} {}", r.job.id, String::from_utf8_lossy(&p.data)),
                )
                .unwrap();
                std::fs::rename(tmp, root.join("ready")).unwrap();
                break;
            }
            if Instant::now() >= until {
                std::process::exit(3);
            }
            thread::sleep(Duration::from_millis(10));
        }
        loop {
            thread::sleep(Duration::from_secs(1));
        }
    }
    if a.len() < 4 {
        std::process::exit(2);
    }
    if worker_main(Path::new(&a[1]), &a[2], &a[3], &a[4..]).is_err() {
        std::process::exit(1);
    }
}
