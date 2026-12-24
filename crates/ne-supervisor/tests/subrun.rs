// SPDX-License-Identifier: Apache-2.0
//! Delegated workspace leases over local sockets, without a hypervisor.
#![allow(clippy::unwrap_used)]

use ne_supervisor::subrun::*;
use std::time::Duration;
use tokio::{
    net::UnixStream,
    sync::oneshot,
    time::{Instant, advance},
};

const LONG: Duration = Duration::from_secs(60);
const CAP: Duration = Duration::from_secs(15);

fn grant(i: usize) -> SubRunGrant {
    SubRunGrant {
        key: SubRunKey {
            task_id: "task".into(),
            run_epoch: 1,
            grant_id: format!("g{i}"),
        },
        tenant_id: "tenant".into(),
        root_grant_id: format!("root{}", i / 16),
    }
}

fn register(
    reg: &SubRunRegistry,
    g: SubRunGrant,
    id: usize,
    life: Duration,
) -> Result<SubRun, SubRunError> {
    reg.register(
        g,
        format!("w{id}"),
        life,
        UnixStream::pair().unwrap().0.into_split().1,
        async { Ok(()) },
    )
}

#[tokio::test(start_paused = true)]
async fn unique_key_and_workspace_and_capped_deadlines() {
    assert!(supports_grant_keyed_subruns());
    let reg = SubRunRegistry::default();
    assert_eq!(
        register(&reg, grant(0), 0, Duration::ZERO).err(),
        Some(SubRunError::Expired)
    );
    let run = register(&reg, grant(0), 0, LONG).unwrap();
    assert_eq!(run.deadline(), Ok(Instant::now() + CAP));
    assert_eq!(
        register(&reg, grant(0), 1, LONG).err(),
        Some(SubRunError::Duplicate)
    );
    assert_eq!(
        register(&reg, grant(1), 0, LONG).err(),
        Some(SubRunError::Duplicate)
    );
    let mut next = grant(0);
    next.key.run_epoch += 1;
    let short = Duration::from_secs(2);
    let other = register(&reg, next, 1, short).unwrap();
    assert_eq!(other.deadline(), Ok(Instant::now() + short));
    advance(short).await;
    assert_eq!(other.renew(LONG), Err(SubRunError::Expired));
    assert_eq!(run.renew(LONG), Ok(Instant::now() + CAP));
    assert_eq!(run.renew(short), Ok(Instant::now() + short));
    assert_eq!(run.renew(Duration::ZERO), Err(SubRunError::Expired));
    assert_eq!(run.renew(LONG), Err(SubRunError::Expired));
}

async fn blocked(expire: bool) {
    let reg = SubRunRegistry::default();
    let (host, guest) = UnixStream::pair().unwrap();
    let (finish, wait) = oneshot::channel();
    let (started, stopping) = oneshot::channel();
    let run = reg
        .register(
            grant(0),
            "ws".into(),
            LONG,
            host.into_split().1,
            async move {
                started.send(()).unwrap();
                wait.await.unwrap()
            },
        )
        .unwrap();
    run.write(b"x").await.unwrap();
    let mut buf = [0; 8192];
    guest.readable().await.unwrap();
    assert_eq!(guest.try_read(&mut buf).unwrap(), 1);
    assert_eq!(buf[0], b'x');
    let data = vec![1; 8 * 1024 * 1024];
    let first = run.write(&data);
    let second = run.write(b"queued");
    tokio::pin!(first, second);
    assert!(
        std::future::poll_fn(|cx| std::task::Poll::Ready(
            first.as_mut().poll(cx).is_pending() && second.as_mut().poll(cx).is_pending()
        ))
        .await
    );
    let reason = if expire {
        advance(CAP).await;
        SubRunError::Expired
    } else {
        reg.revoke_grants("tenant", &["g0"]);
        SubRunError::Revoked
    };
    stopping.await.unwrap();
    assert_eq!(run.state(), SubRunState::Terminating);
    assert_eq!(first.await, Err(reason));
    assert_eq!(second.await, Err(reason));
    assert_eq!(run.write(b"later").await, Err(reason));
    assert_eq!(run.renew(LONG), Err(reason));
    assert_eq!(
        register(&reg, grant(0), 1, LONG).err(),
        Some(if expire {
            SubRunError::Duplicate
        } else {
            SubRunError::Revoked
        })
    );
    finish.send(Ok(())).unwrap();
    let ack = run.teardown_ack().await.unwrap();
    assert_eq!(
        (
            &*ack.task_id,
            ack.run_epoch,
            &*ack.grant_id,
            &*ack.workspace_id
        ),
        ("task", 1, "g0", "ws")
    );
    assert!(ack.confirmed_at_unix > 0);
    assert_eq!(run.state(), SubRunState::TeardownConfirmed);
    if expire {
        register(&reg, grant(0), 0, LONG).unwrap();
    } else {
        assert_eq!(
            register(&reg, grant(0), 0, LONG).err(),
            Some(SubRunError::Revoked)
        );
    }
    assert_eq!(run.renew(LONG), Err(reason));
}

#[tokio::test(start_paused = true)]
async fn idle_expiry_rejects_blocked_and_queued_input() {
    blocked(true).await;
}
#[tokio::test(start_paused = true)]
async fn revoke_rejects_input_before_stop_completes() {
    blocked(false).await;
}

#[tokio::test(start_paused = true)]
async fn capacity_includes_failed_and_timed_out_stops() {
    let reg = SubRunRegistry::default();
    let mut runs = Vec::new();
    for i in 0..64 {
        runs.push(
            reg.register(
                grant(i),
                format!("w{i}"),
                LONG,
                UnixStream::pair().unwrap().0.into_split().1,
                async move {
                    match i {
                        0 => Err(()),
                        1 => std::future::pending().await,
                        _ => Ok(()),
                    }
                },
            )
            .unwrap(),
        );
        if i == 15 {
            let mut extra = grant(64);
            extra.root_grant_id = "root0".into();
            assert_eq!(
                register(&reg, extra, 64, LONG).err(),
                Some(SubRunError::Capacity)
            );
        }
    }
    let full = || {
        assert_eq!(
            register(&reg, grant(64), 64, LONG).err(),
            Some(SubRunError::Capacity)
        );
    };
    full();
    let mut independent = grant(65);
    independent.tenant_id = "other".into();
    register(&reg, independent, 65, LONG).unwrap();
    reg.revoke_grants("tenant", &["g0", "g1"]);
    full();
    for run in &runs[..2] {
        assert_eq!(run.teardown_ack().await, Err(SubRunError::StopFailed));
        assert_eq!(run.state(), SubRunState::Terminating);
        full();
    }
    reg.revoke_root("tenant", "root1");
    runs[16].teardown_ack().await.unwrap();
    register(&reg, grant(64), 64, LONG).unwrap();
    assert!(runs[32].deadline().is_ok());
}

#[tokio::test(start_paused = true)]
async fn extension_survives_previous_deadline_and_shortening_wakes_timer() {
    let reg = SubRunRegistry::default();
    let run = register(&reg, grant(0), 0, Duration::from_secs(2)).unwrap();
    tokio::task::yield_now().await;
    advance(Duration::from_secs(1)).await;
    run.renew(LONG).unwrap();
    advance(Duration::from_secs(1)).await;
    assert_eq!(run.state(), SubRunState::Active);
    let until = run.renew(Duration::from_millis(500)).unwrap();
    run.teardown_ack().await.unwrap();
    assert_eq!(Instant::now(), until);
    assert_eq!(run.write(b"expired").await, Err(SubRunError::Expired));
}

#[tokio::test(start_paused = true)]
async fn late_stop_confirms_and_returns_root_slot() {
    let reg = SubRunRegistry::default();
    let (finish, wait) = oneshot::channel();
    let run = reg
        .register(
            grant(0),
            "w0".into(),
            LONG,
            UnixStream::pair().unwrap().0.into_split().1,
            async move { wait.await.unwrap() },
        )
        .unwrap();
    for i in 1..16 {
        register(&reg, grant(i), i, LONG).unwrap();
    }
    run.revoke();
    let start = Instant::now();
    assert_eq!(run.teardown_ack().await, Err(SubRunError::StopFailed));
    assert!(start.elapsed() >= Duration::from_secs(10));
    let mut next = grant(16);
    next.root_grant_id = "root0".into();
    assert_eq!(
        register(&reg, next.clone(), 16, LONG).err(),
        Some(SubRunError::Capacity)
    );
    finish.send(Ok(())).unwrap();
    for _ in 0..10 {
        if run.state() == SubRunState::TeardownConfirmed {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(run.teardown_ack().await.unwrap().workspace_id, "w0");
    assert_eq!(
        register(&reg, grant(0), 0, LONG).err(),
        Some(SubRunError::Revoked)
    );
    register(&reg, next, 16, LONG).unwrap();
}

async fn pending(mut future: std::pin::Pin<&mut impl Future>) {
    assert!(
        std::future::poll_fn(|cx| std::task::Poll::Ready(future.as_mut().poll(cx).is_pending()))
            .await
    );
}

#[tokio::test(start_paused = true)]
async fn cancelled_frame_closes_run_and_limits_waiters() {
    let reg = SubRunRegistry::default();
    let (host, guest) = UnixStream::pair().unwrap();
    let run = reg
        .register(grant(0), "ws".into(), LONG, host.into_split().1, async {
            Ok(())
        })
        .unwrap();
    let bytes = vec![1; 8 * 1024 * 1024];
    let mut first = Box::pin(run.write(&bytes));
    pending(first.as_mut()).await;
    guest.readable().await.unwrap();
    assert_eq!(guest.try_read(&mut [0]).unwrap(), 1);
    let mut queued = Vec::new();
    for _ in 0..16 {
        let mut write = Box::pin(run.write(b"queued"));
        pending(write.as_mut()).await;
        queued.push(write);
    }
    assert_eq!(run.write(b"overflow").await, Err(SubRunError::Capacity));
    drop(first);
    for write in queued {
        assert_eq!(write.await, Err(SubRunError::Unavailable));
    }
    assert_eq!(run.write(b"later").await, Err(SubRunError::Unavailable));
    run.teardown_ack().await.unwrap();
}

#[tokio::test]
async fn rejects_invalid_ids_and_large_frames() {
    let reg = SubRunRegistry::default();
    for bad in [String::new(), "a".repeat(129)] {
        for index in 0..5 {
            let mut g = grant(0);
            let mut ws = "ws".to_owned();
            *[
                &mut g.key.task_id,
                &mut g.key.grant_id,
                &mut g.tenant_id,
                &mut g.root_grant_id,
                &mut ws,
            ][index] = bad.clone();
            assert!(
                reg.register(
                    g,
                    ws,
                    LONG,
                    UnixStream::pair().unwrap().0.into_split().1,
                    async { Ok(()) }
                )
                .is_err()
            );
        }
    }
    let run = register(&reg, grant(0), 0, LONG).unwrap();
    assert_eq!(
        run.write(&vec![0; 8 * 1024 * 1024 + 1]).await,
        Err(SubRunError::Capacity)
    );
}

#[tokio::test(start_paused = true)]
async fn revocation_precedes_admission_and_is_tenant_scoped() {
    let reg = SubRunRegistry::default();
    reg.revoke_grants("tenant", &["g20"]);
    reg.revoke_root("tenant", "root2");
    for i in [20, 32] {
        assert_eq!(
            register(&reg, grant(i), i, LONG).err(),
            Some(SubRunError::Revoked)
        );
    }
    let mut runs = Vec::new();
    for i in 0..16 {
        runs.push(register(&reg, grant(i), i, LONG).unwrap());
    }
    let mut other = grant(0);
    other.tenant_id = "other".into();
    let peer = register(&reg, other, 100, LONG).unwrap();
    reg.revoke_grants("tenant", &["g0"]);
    runs[0].teardown_ack().await.unwrap();
    assert_eq!(peer.state(), SubRunState::Active);
    reg.revoke_root("tenant", "root0");
    runs[1].teardown_ack().await.unwrap();
    assert_eq!(peer.state(), SubRunState::Active);
}

#[tokio::test(start_paused = true)]
async fn stalled_write_times_out_and_ends_run() {
    let reg = SubRunRegistry::default();
    let (host, _guest) = UnixStream::pair().unwrap();
    let run = reg
        .register(grant(0), "ws".into(), LONG, host.into_split().1, async {
            Ok(())
        })
        .unwrap();
    let start = Instant::now();
    assert_eq!(
        run.write(&vec![1; 8 * 1024 * 1024]).await,
        Err(SubRunError::Unavailable)
    );
    assert_eq!(start.elapsed(), Duration::from_secs(5));
    run.teardown_ack().await.unwrap();
}
