use yesko_integrations::chatgpt_lifecycle::*;

fn submit(book: &mut Lifecycle, scope: &str, agent: &str, id: &str) -> Result<Admission, Error> {
    book.submit(
        scope,
        agent,
        id,
        "synthetic-fingerprint",
        format!("job-{id}"),
    )
}

#[test]
fn scoped_idempotency_and_closed_agents() {
    let mut b = Lifecycle::default();
    b.spawn("scope-a", "agent-a").unwrap();
    assert_eq!(
        submit(&mut b, "scope-b", "agent-a", "r1"),
        Err(Error::NotFound)
    );
    assert_eq!(
        submit(&mut b, "scope-a", "agent-a", "r1").unwrap(),
        Admission::New("job-r1".into())
    );
    assert_eq!(
        submit(&mut b, "scope-a", "agent-a", "r1").unwrap(),
        Admission::Reused("job-r1".into())
    );
    assert_eq!(
        b.submit("scope-a", "agent-a", "r1", "different", "other".into()),
        Err(Error::RequestConflict)
    );
    assert_eq!(b.close("scope-a", "agent-a"), Err(Error::AgentBusy));
    b.cancel("scope-a", "job-r1").unwrap();
    b.close("scope-a", "agent-a").unwrap();
    assert_eq!(
        submit(&mut b, "scope-a", "agent-a", "r2"),
        Err(Error::AgentClosed)
    );
    b.resume("scope-a", "agent-a").unwrap();
    submit(&mut b, "scope-a", "agent-a", "r2").unwrap();
}

#[test]
fn attempted_restart_never_replays_and_blocks_fifo() {
    let mut b = Lifecycle::default();
    b.spawn("s", "a").unwrap();
    b.spawn("s", "b").unwrap();
    submit(&mut b, "s", "a", "1").unwrap();
    submit(&mut b, "s", "a", "2").unwrap();
    submit(&mut b, "s", "b", "3").unwrap();
    assert_eq!(b.ready("s", 0), vec!["job-1", "job-3"]);
    b.start("s", "job-1", 0, 10).unwrap();
    b.mark_attempted("s", "job-1").unwrap();
    b.recover(1);
    assert_eq!(b.job("s", "job-1").unwrap().state(), State::Unknown);
    assert_eq!(b.ready("s", 1), vec!["job-3"]);
    assert_eq!(
        submit(&mut b, "s", "a", "1").unwrap(),
        Admission::Reused("job-1".into())
    );
    assert_eq!(b.start("s", "job-1", 1, 10), Err(Error::InvalidTransition));
}

#[test]
fn completion_requires_stream_and_validated_report_in_either_order() {
    for report_first in [false, true] {
        let mut b = Lifecycle::default();
        b.spawn("s", "a").unwrap();
        submit(&mut b, "s", "a", "1").unwrap();
        b.start("s", "job-1", 0, 10).unwrap();
        assert_eq!(
            b.record_report("s", "job-1", ReportStatus::Ok),
            Err(Error::InvalidTransition)
        );
        b.mark_attempted("s", "job-1").unwrap();
        if report_first {
            b.record_report("s", "job-1", ReportStatus::Error).unwrap();
            assert_eq!(b.job("s", "job-1").unwrap().state(), State::Running);
            b.stream_done("s", "job-1").unwrap();
        } else {
            b.stream_done("s", "job-1").unwrap();
            assert_eq!(b.job("s", "job-1").unwrap().state(), State::Running);
            b.record_report("s", "job-1", ReportStatus::Error).unwrap();
        }
        let job = b.job("s", "job-1").unwrap();
        assert_eq!(job.state(), State::Completed);
        assert_eq!(job.task_status(), TaskStatus::ReportedError);
    }
}

#[test]
fn local_cancel_does_not_claim_remote_stop() {
    let mut b = Lifecycle::default();
    b.spawn("s", "a").unwrap();
    submit(&mut b, "s", "a", "1").unwrap();
    submit(&mut b, "s", "a", "2").unwrap();
    b.start("s", "job-1", 0, 10).unwrap();
    b.mark_attempted("s", "job-1").unwrap();
    assert_eq!(b.cancel("s", "job-1").unwrap(), RemoteStop::Unconfirmed);
    assert!(b.ready("s", 0).is_empty());
    assert_eq!(
        b.record_report("s", "job-1", ReportStatus::Ok),
        Err(Error::InvalidTransition)
    );
}

#[test]
fn retry_backoff_only_for_never_attempted_jobs() {
    let mut b = Lifecycle::default();
    b.spawn("s", "a").unwrap();
    submit(&mut b, "s", "a", "1").unwrap();
    for (start, next) in [(0, 1), (1, 3), (3, 7)] {
        b.start("s", "job-1", start, 10).unwrap();
        b.fail("s", "job-1", Failure::Transient, start).unwrap();
        assert!(b.ready("s", next - 1).is_empty());
        assert_eq!(b.ready("s", next), vec!["job-1"]);
    }
    b.start("s", "job-1", 7, 10).unwrap();
    b.fail("s", "job-1", Failure::Transient, 7).unwrap();
    assert_eq!(b.job("s", "job-1").unwrap().state(), State::Failed);
    assert_eq!(
        submit(&mut b, "s", "a", "1").unwrap(),
        Admission::Resumed("job-1".into())
    );
}

#[test]
fn restart_waits_for_report_only_after_confirmed_stream() {
    let mut b = Lifecycle::default();
    b.spawn("s", "a").unwrap();
    submit(&mut b, "s", "a", "1").unwrap();
    b.start("s", "job-1", 0, 10).unwrap();
    b.mark_attempted("s", "job-1").unwrap();
    b.stream_done("s", "job-1").unwrap();
    b.recover(2);
    assert_eq!(b.job("s", "job-1").unwrap().state(), State::Running);
    b.expire(10);
    assert_eq!(b.job("s", "job-1").unwrap().state(), State::Unknown);
    b.record_report("s", "job-1", ReportStatus::Ok).unwrap();
    assert_eq!(
        b.job("s", "job-1").unwrap().task_status(),
        TaskStatus::ReportedOkUnverified
    );
    assert_eq!(b.job("s", "job-1").unwrap().state(), State::Completed);
}
