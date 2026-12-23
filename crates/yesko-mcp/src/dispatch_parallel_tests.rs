//! Local-only tests of the real JSON-RPC dispatcher with inert fixture handlers.
use super::{serve, Gate, Registry, Tool, ToolFailure, WORKERS};
use serde_json::{json, Value};
use std::{
    collections::BTreeSet,
    io::{BufRead, BufReader, Write},
    os::unix::net::UnixStream,
    sync::{
        atomic::{AtomicUsize, Ordering},
        mpsc, Arc, Condvar, Mutex, TryLockError,
    },
    thread,
    time::{Duration, Instant},
};

const TIMEOUT: Duration = Duration::from_secs(8);

struct Client(BufReader<UnixStream>);

impl Client {
    fn send(&mut self, frame: Value) {
        writeln!(self.0.get_mut(), "{frame}").expect("write fixture request");
    }

    fn receive(&mut self) -> Value {
        let mut line = String::new();
        assert!(
            self.0.read_line(&mut line).expect("bounded fixture reply") > 0,
            "server closed before fixture reply"
        );
        let frame: Value = serde_json::from_str(&line).expect("fixture JSON-RPC framing");
        assert_eq!(frame["jsonrpc"], "2.0");
        frame
    }

    fn initialize(&mut self) {
        self.send(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "clientInfo": {"name": "parallel-fixture", "version": "1"},
                "capabilities": {}
            }
        }));
        let opened = self.receive();
        assert_eq!(opened["id"], 1);
        assert_eq!(opened["result"]["protocolVersion"], "2025-06-18");
        self.send(json!({"jsonrpc":"2.0","method":"notifications/initialized"}));
    }

    fn request(&mut self, id: u64, name: &str) {
        self.send(json!({
            "jsonrpc": "2.0", "id": id, "method": "tools/call",
            "params": {"name": name, "arguments": {"sample": id}},
        }));
    }

    fn receive_sample(&mut self) -> u64 {
        let reply = self.receive();
        let id = reply["id"].as_u64().expect("numeric fixture response ID");
        let content = &reply["result"]["content"][0];
        assert_eq!(content["type"], "text");
        assert_eq!(
            content["text"],
            id.to_string(),
            "response must match its ID"
        );
        id
    }
}

fn session<T>(registry: &Registry, run: impl FnOnce(&mut Client) -> T) -> T {
    // An anonymous connected pair needs no socket path, no listener, and
    // no network access. It does not test Secure Tunnel peer admission.
    let (mut host, client) = UnixStream::pair().expect("anonymous fixture stream");
    client.set_read_timeout(Some(TIMEOUT)).unwrap();
    client.set_write_timeout(Some(TIMEOUT)).unwrap();
    thread::scope(|threads| {
        let reader = BufReader::new(host.try_clone().unwrap());
        let host = threads.spawn(move || serve(reader, &mut host, registry));
        let mut client = Client(BufReader::new(client));
        client.initialize();
        let result = run(&mut client);
        drop(client);
        host.join().unwrap().expect("fixture session drains");
        result
    })
}

fn register_fixture(
    registry: &mut Registry,
    name: &str,
    read_only: bool,
    act: impl Fn(u64) -> Result<(), ToolFailure> + Send + Sync + 'static,
) {
    registry
        .register(
            Tool::new(
                json!({
                    "name": name,
                    "inputSchema": {"type":"object"},
                    "annotations": {"readOnlyHint": read_only}
                }),
                |arguments| {
                    if arguments["sample"].is_u64() {
                        Ok(())
                    } else {
                        Err(ToolFailure::InvalidArguments)
                    }
                },
                move |arguments, _| {
                    let sample = arguments["sample"].as_u64().unwrap();
                    act(sample)?;
                    Ok(json!({"content":[{"type":"text","text":sample.to_string()}]}))
                },
            )
            .unwrap(),
        )
        .unwrap();
}

#[derive(Default)]
struct ReleaseState {
    permits: BTreeSet<u64>,
    all: bool,
}

#[derive(Default)]
struct Latch {
    state: Mutex<ReleaseState>,
    changed: Condvar,
}

impl Latch {
    fn wait(&self, id: u64) -> Result<(), ToolFailure> {
        let state = self.state.lock().unwrap();
        let (state, _) = self
            .changed
            .wait_timeout_while(state, TIMEOUT, |state| {
                !state.all && !state.permits.contains(&id)
            })
            .unwrap();
        if state.all || state.permits.contains(&id) {
            Ok(())
        } else {
            Err(ToolFailure::Backend)
        }
    }

    fn release(&self, ids: impl IntoIterator<Item = u64>) {
        self.state.lock().unwrap().permits.extend(ids);
        self.changed.notify_all();
    }
}

struct ReleaseOnDrop(Arc<Latch>);

impl Drop for ReleaseOnDrop {
    fn drop(&mut self) {
        self.0.state.lock().unwrap().all = true;
        self.0.changed.notify_all();
    }
}

#[test]
fn one_dispatch_session_runs_four_readers_but_keeps_effects_exclusive() {
    let gate = Arc::new(Gate::new(()));
    let mut registry = Registry::with_shared_gate(Some(Arc::clone(&gate)));
    let latch = Arc::new(Latch::default());
    let (tx, starts) = mpsc::channel();
    for (name, read_only) in [("fixture_read", true), ("fixture_effect", false)] {
        let latch = Arc::clone(&latch);
        let tx = tx.clone();
        register_fixture(&mut registry, name, read_only, move |id| {
            tx.send(id).map_err(|_| ToolFailure::Backend)?;
            latch.wait(id)
        });
    }

    session(&registry, |client| {
        // Release all worker threads before the test session joins if any
        // assertion fails. A failure must never leave a blocked fixture.
        let _guard = ReleaseOnDrop(Arc::clone(&latch));
        let reads = [10_u64, 11, 12, 13];
        assert_eq!(reads.len(), WORKERS);
        for id in reads {
            client.request(id, "fixture_read");
        }
        let started = (0..reads.len())
            .map(|_| {
                starts
                    .recv_timeout(TIMEOUT)
                    .expect("concurrent reader entry")
            })
            .collect::<BTreeSet<_>>();
        assert_eq!(started, BTreeSet::from(reads));
        // All four handlers have started and cannot advance yet. Thus this
        // verifies overlap and the real shared gate without timing thresholds.
        assert!(matches!(gate.try_write(), Err(TryLockError::WouldBlock)));
        client.request(20, "fixture_effect");
        client.request(30, "fixture_read");
        latch.release(reads);
        let replied = (0..reads.len())
            .map(|_| client.receive_sample())
            .collect::<BTreeSet<_>>();
        assert_eq!(replied, BTreeSet::from(reads));
        assert_eq!(starts.recv_timeout(TIMEOUT).unwrap(), 20);
        assert!(matches!(gate.try_read(), Err(TryLockError::WouldBlock)));
        latch.release([20]);
        assert_eq!(client.receive_sample(), 20);
        assert_eq!(starts.recv_timeout(TIMEOUT).unwrap(), 30);
        latch.release([30]);
        assert_eq!(client.receive_sample(), 30);
    });
}

fn measure_read_batch(window: usize) -> (Duration, usize) {
    const CALLS: usize = 8;
    const FIRST_ID: u64 = 10;
    let active = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));
    let mut registry = Registry::with_shared_gate(Some(Arc::new(Gate::new(()))));
    let n = Arc::clone(&active);
    let high = Arc::clone(&peak);
    register_fixture(&mut registry, "fixture_read", true, move |_| {
        let now = n.fetch_add(1, Ordering::SeqCst) + 1;
        high.fetch_max(now, Ordering::SeqCst);
        thread::sleep(Duration::from_millis(40));
        n.fetch_sub(1, Ordering::SeqCst);
        Ok(())
    });
    let elapsed = session(&registry, |client| {
        let started = Instant::now();
        let mut in_flight = BTreeSet::new();
        let mut sent = 0;
        let mut replies = 0;
        while replies < CALLS {
            while sent < CALLS && in_flight.len() < window {
                let id = FIRST_ID + sent as u64;
                assert!(in_flight.insert(id));
                client.request(id, "fixture_read");
                sent += 1;
            }
            let id = client.receive_sample();
            assert!(in_flight.remove(&id), "unexpected/duplicate reply ID");
            replies += 1;
        }
        assert!(in_flight.is_empty());
        started.elapsed()
    });
    assert_eq!(active.load(Ordering::SeqCst), 0);
    (elapsed, peak.load(Ordering::SeqCst))
}

#[test]
#[ignore = "opt-in synthetic measurement; no live tunnel or production tools"]
fn benchmark_dispatch_window_one_vs_four() {
    const SAMPLES: usize = 5;
    for window in [1, 4] {
        let mut elapsed_ms = Vec::new();
        let mut peaks = Vec::new();
        for _ in 0..SAMPLES {
            let (elapsed, peak) = measure_read_batch(window);
            elapsed_ms.push(elapsed.as_secs_f64() * 1000.0);
            peaks.push(peak);
        }
        elapsed_ms.sort_by(f64::total_cmp);
        println!(
            "synthetic dispatch window={window} calls=8 samples={SAMPLES} median_ms={:.2} max_active_by_sample={peaks:?}",
            elapsed_ms[SAMPLES / 2],
        );
    }
}
