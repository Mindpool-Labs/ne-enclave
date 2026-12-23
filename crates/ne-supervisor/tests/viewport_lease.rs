// SPDX-License-Identifier: Apache-2.0

//! Exercise buffered viewport input against a real guest socket.
use ne_protocol::browser_workspace::{BrowserInputEventV2, ViewportRelayFrameV2};
use ne_protocol::supervisor::{SupervisorErrorKind, VsockChannelFrame};
use ne_supervisor::command::ActiveTakeoverLease;
use ne_supervisor::stream::{StreamLimits, VsockConnection, relay_viewport_v2_channel};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};
use tokio::net::UnixStream;
use tokio::sync::watch;

type Result = std::result::Result<(), Box<dyn std::error::Error + Send + Sync>>;

#[derive(Clone, Copy)]
enum Change {
    Valid,
    Revoke,
    Restore,
    Expire,
    Closed,
}

async fn buffered(change: Change) -> Result {
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let lease = ActiveTakeoverLease {
        unit_id: "unit".into(),
        takeover_request_id: "request".into(),
        jti: "token".into(),
        exp_unix: now
            + if matches!(change, Change::Expire) {
                2
            } else {
                60
            },
        human_intent_secret: "ab".repeat(16),
    };
    let (tx, rx) = watch::channel(Some(lease.clone()));
    let (host, guest) = UnixStream::pair()?;
    let (reader, writer) = host.into_split();
    let conn = VsockConnection {
        reader: BufReader::new(reader),
        writer,
        host_port: 1,
    };
    let mut queued = Vec::new();
    let mut expected = Vec::new();
    for (seq, event) in (1_u64..).zip([
        BrowserInputEventV2::PointerMove { x: 1, y: 2 },
        BrowserInputEventV2::PointerClick {
            x: 3,
            y: 4,
            button: 0,
        },
        BrowserInputEventV2::Scroll {
            delta_x: 0,
            delta_y: 2,
        },
        BrowserInputEventV2::KeyPress {
            key: "Enter".into(),
        },
        BrowserInputEventV2::TextInput {
            text: "test".into(),
        },
    ]) {
        let input = ViewportRelayFrameV2::Input {
            protocol_version: 2,
            seq,
            event,
        };
        let frame = VsockChannelFrame::data(&serde_json::to_vec(&input)?)?;
        serde_json::to_writer(&mut queued, &frame)?;
        if matches!(change, Change::Valid) {
            expected.push(input);
        }
        queued.push(b'\n');
    }
    // Gate reads until the guest has received TakeoverStarted.
    let (gate, wait) = tokio::io::duplex(1);
    let mut client = BufReader::new(wait.chain(queued.as_slice()));
    let mut output = Vec::new();
    let limits = StreamLimits::default();
    let relay =
        relay_viewport_v2_channel(conn, &mut client, &mut output, &limits, lease.clone(), rx);
    let observe = async move {
        let mut guest = BufReader::new(guest);
        let mut line = String::new();
        guest.read_line(&mut line).await?;
        assert!(matches!(
            serde_json::from_str::<ViewportRelayFrameV2>(&line)?,
            ViewportRelayFrameV2::TakeoverStarted { .. }
        ));
        let mut sender = Some(tx);
        match change {
            Change::Valid => {}
            Change::Revoke | Change::Restore => {
                if let Some(tx) = &sender {
                    tx.send_replace(None);
                    if matches!(change, Change::Restore) {
                        tx.send_replace(Some(lease));
                    }
                }
            }
            Change::Closed => drop(sender.take()),
            Change::Expire => tokio::time::sleep(Duration::from_secs(2)).await,
        }
        drop(gate);
        let mut rest = String::new();
        guest.read_to_string(&mut rest).await?;
        let frames = rest
            .lines()
            .map(serde_json::from_str::<ViewportRelayFrameV2>)
            .collect::<std::result::Result<Vec<_>, _>>()?;
        assert!(matches!(
            frames.last(),
            Some(ViewportRelayFrameV2::TakeoverEnded { .. })
        ));
        assert_eq!(
            frames.split_last().map(|(_, inputs)| inputs),
            Some(expected.as_slice())
        );
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
    };
    let (outcome, result) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(relay, observe)
    })
    .await?;
    result?;
    assert_eq!(
        outcome.error,
        (!matches!(change, Change::Valid)).then_some(SupervisorErrorKind::Unauthorized)
    );
    Ok(())
}

#[tokio::test]
async fn active_lease_delivers_buffered_input() -> Result {
    buffered(Change::Valid).await
}
#[tokio::test]
async fn revoked_lease_discards_buffered_input() -> Result {
    buffered(Change::Revoke).await
}
#[tokio::test]
async fn restored_lease_cannot_resume_old_session() -> Result {
    buffered(Change::Restore).await
}
#[tokio::test]
async fn expired_lease_discards_buffered_input() -> Result {
    buffered(Change::Expire).await
}
#[tokio::test]
async fn closed_registry_discards_buffered_input() -> Result {
    buffered(Change::Closed).await
}
