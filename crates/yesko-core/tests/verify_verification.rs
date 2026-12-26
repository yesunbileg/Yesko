use yesko_core::verify::bench::*;

fn tasks() -> Vec<String> {
    (1..=20).map(|n| format!("fixture-{n}")).collect()
}
fn rows(profile: PairKind) -> Vec<Trace> {
    let mut result = Vec::new();
    for task in tasks() {
        for (old, name) in [(true, profile.baseline()), (false, profile.candidate())] {
            result.push(Trace {
                task: task.clone(),
                client: "codex".into(),
                model: "synthetic".into(),
                initial_state: "fixture".into(),
                profile: name.into(),
                success: true,
                tokens: Tokens::Components([if old { 100 } else { 50 }, 0, 0, 0, 0, 0]),
                round_trips: if old { 4 } else { 2 },
                wall_time_s: Some(if old { 2.0 } else { 1.0 }),
                no_tool: false,
            });
        }
    }
    if profile == PairKind::Gateway {
        for (name, n) in [("baseline", 100), ("gateway", 10)] {
            result.push(Trace {
                task: "Сайн уу".into(),
                client: "codex".into(),
                model: "synthetic".into(),
                initial_state: "fixture".into(),
                profile: name.into(),
                success: true,
                tokens: Tokens::Components([n, 0, 0, 0, 0, 0]),
                round_trips: 0,
                wall_time_s: Some(0.0),
                no_tool: true,
            });
        }
    }
    result
}
fn evidence(p95: f64) -> ReleaseEvidence {
    ReleaseEvidence {
        revision: "frozen-fixture".into(),
        live_passed: true,
        warm_p95_ms: p95,
        origin: EvidenceOrigin::Fixture,
    }
}
#[test]
fn fixtures_never_qualify_even_when_thresholds_pass() {
    let r = compare(
        PairKind::Gateway,
        &tasks(),
        &["codex"],
        &rows(PairKind::Gateway),
        "frozen-fixture",
        Some(&evidence(99.9)),
    )
    .unwrap();
    assert!(r[0].trace_gate_passed);
    assert!(r[0].startup_reduction.unwrap() >= 0.90);
    assert!(!r[0].qualified);
}
#[test]
fn evidence_revision_and_strict_p95() {
    let mut e = evidence(100.0);
    e.origin = EvidenceOrigin::Live;
    let traces = rows(PairKind::Gateway);
    let report = |e: &ReleaseEvidence| {
        compare(
            PairKind::Gateway,
            &tasks(),
            &["codex"],
            &traces,
            "frozen-fixture",
            Some(e),
        )
        .unwrap()
        .remove(0)
    };
    assert!(!report(&e).qualified);
    e.warm_p95_ms = 99.99;
    assert!(report(&e).qualified);
    e.revision = "other".into();
    assert!(!report(&e).qualified);
}
#[test]
fn rejects_missing_duplicate_mismatch_and_invalid_numeric_evidence() {
    let original = rows(PairKind::Gateway);
    let run = |r: &[Trace]| compare(PairKind::Gateway, &tasks(), &["codex"], r, "rev", None);
    let mut r = original.clone();
    r.pop();
    assert!(run(&r).is_err());
    let mut r = original.clone();
    r.retain(|t| !t.no_tool);
    assert!(run(&r).is_err());
    let mut r = original.clone();
    r.last_mut().unwrap().success = false;
    assert!(run(&r).is_err());
    let mut r = original.clone();
    r.push(r[0].clone());
    assert!(run(&r).is_err());
    let mut r = original.clone();
    r[1].initial_state = "different".into();
    assert!(run(&r).is_err());
    let mut r = original.clone();
    r[1].wall_time_s = Some(f64::NAN);
    assert!(run(&r).is_err());
    let mut r = original.clone();
    r[1].tokens = Tokens::ModelInput(50);
    assert!(run(&r).is_err());
    let mut r = original.clone();
    r.last_mut().unwrap().round_trips = 1;
    assert!(run(&r).is_err());
    assert!(compare(
        PairKind::Gateway,
        &tasks(),
        &["codex"],
        &original,
        "rev",
        Some(&evidence(f64::NAN))
    )
    .is_err());
}
#[test]
fn startup_reported_separately_and_success_regression_blocks() {
    let mut r = rows(PairKind::Gateway);
    r.last_mut().unwrap().tokens = Tokens::Components([20, 0, 0, 0, 0, 0]);
    let mut e = evidence(99.0);
    e.origin = EvidenceOrigin::Live;
    let run = |r: &[Trace]| {
        compare(
            PairKind::Gateway,
            &tasks(),
            &["codex"],
            r,
            "frozen-fixture",
            Some(&e),
        )
        .unwrap()
        .remove(0)
    };
    assert!(!run(&r).qualified);
    assert!(!run(&r).trace_gate_passed);
    assert_eq!(run(&r).startup_target_met, Some(false));
    assert!(run(&r).startup_reduction.unwrap() < 0.90);
    r.last_mut().unwrap().tokens = Tokens::Components([10, 0, 0, 0, 0, 0]);
    assert!(run(&r).qualified);
    r[1].success = false;
    assert!(!run(&r).trace_gate_passed);
}
#[test]
fn legacy_thresholds_only() {
    let r = compare(
        PairKind::Legacy,
        &tasks(),
        &["codex"],
        &rows(PairKind::Legacy),
        "rev",
        None,
    )
    .unwrap();
    assert_eq!(r[0].median_token_reduction, 0.5);
    assert!(r[0].trace_gate_passed);
    assert!(!r[0].qualified);
    assert!(r[0].startup_reduction.is_none());
}
#[test]
fn nearest_rank_and_warmup_exclusion() {
    let mut samples = vec![Sample {
        elapsed_ms: 900.0,
        backend_ms: 1.0,
    }];
    samples.extend((1..=20).map(|n| Sample {
        elapsed_ms: n as f64,
        backend_ms: 2.0,
    }));
    let r = summarize_warm(&samples, 1).unwrap();
    assert_eq!(r.samples, 20);
    assert_eq!(r.p50_ms, 10.5);
    assert_eq!(r.p95_ms, 19.0);
    assert_eq!(r.overhead_p95_ms, 17.0);
    assert!(summarize_warm(&samples, samples.len()).is_err());
    samples[1].elapsed_ms = f64::INFINITY;
    assert!(summarize_warm(&samples, 1).is_err());
}
#[test]
fn language_audit_fails_closed() {
    let rust = RuntimeFile {
        path: "src/main.rs".into(),
        role: FileRole::FirstPartyRuntime,
    };
    let python = RuntimeFile {
        path: "scripts/run.py".into(),
        role: FileRole::FirstPartyRuntime,
    };
    let unknown = RuntimeFile {
        path: "runner".into(),
        role: FileRole::FirstPartyRuntime,
    };
    let docs = RuntimeFile {
        path: "README.md".into(),
        role: FileRole::NonRuntime,
    };
    assert!(
        !audit_languages(std::slice::from_ref(&rust), false)
            .unwrap()
            .all_rust
    );
    assert!(
        audit_languages(&[rust.clone(), docs], true)
            .unwrap()
            .all_rust
    );
    let a = audit_languages(&[rust.clone(), python, unknown], true).unwrap();
    assert!(!a.all_rust);
    assert_eq!(a.rust_files, 1);
    assert_eq!(a.other_runtime.len(), 1);
    assert_eq!(a.unknown_runtime.len(), 1);
    assert!(audit_languages(&[rust.clone(), rust], true).is_err());
    assert!(!audit_languages(&[], true).unwrap().all_rust);
}
#[test]
fn clients_are_evaluated_separately() {
    let mut all = rows(PairKind::Gateway);
    let mut second = all.clone();
    for row in &mut second {
        row.client = "opencode".into();
        if row.profile == "gateway" && !row.no_tool {
            row.tokens = Tokens::Components([80, 0, 0, 0, 0, 0]);
        }
    }
    all.extend(second);
    let reports = compare(
        PairKind::Gateway,
        &tasks(),
        &["codex", "opencode"],
        &all,
        "rev",
        None,
    )
    .unwrap();
    assert!(reports[0].trace_gate_passed);
    assert!(!reports[1].trace_gate_passed);
    assert!(compare(
        PairKind::Gateway,
        &tasks(),
        &["codex", "codex"],
        &all,
        "rev",
        None
    )
    .is_err());
}
#[test]
fn utf8_schema_bytes_not_token_count() {
    assert_eq!(schema_bytes("Сайн уу"), 13);
}
