use std::time::{Duration, Instant};

use netem::{NetemConfig, Probability, RandomLoss};
use str0m::media::MediaKind;
use str0m::rtp::{RawPacket, RtpWrite, Ssrc};
use str0m::{Event, Rtc, RtcError};

mod common;
use common::{connect_l_r, init_crypto_default, progress};

fn reset_and_request_pli(reset_ssrc: Ssrc, feedback_ssrc: Ssrc) -> Result<bool, RtcError> {
    init_crypto_default();
    let mid = "vid".into();
    let (mut l, mut r) = connect_l_r();

    l.direct_api().declare_media(mid, MediaKind::Video);
    l.direct_api().declare_stream_tx(42.into(), None, mid, None);
    r.direct_api().declare_media(mid, MediaKind::Video);

    let max = l.last.max(r.last);
    l.last = max;
    r.last = max;

    assert!(
        l.direct_api()
            .reset_stream_tx(mid, None, reset_ssrc, None)
            .is_some()
    );

    l.events.clear();
    r.direct_api().send_pli_feedback(100.into(), feedback_ssrc);

    let deadline = l.last + Duration::from_secs(2);
    loop {
        if l.last > deadline {
            break;
        }
        progress(&mut l, &mut r)?;
        if l.events
            .iter()
            .any(|(_, event)| matches!(event, Event::KeyframeRequest(req) if req.mid == mid))
        {
            return Ok(true);
        }
    }

    Ok(false)
}

#[test]
fn pli_for_new_ssrc_after_reset_reaches_sender() -> Result<(), RtcError> {
    assert!(reset_and_request_pli(84.into(), 84.into())?);
    Ok(())
}

#[test]
fn pli_for_old_ssrc_after_reset_is_ignored() -> Result<(), RtcError> {
    assert!(!reset_and_request_pli(84.into(), 42.into())?);
    Ok(())
}

#[test]
fn nack_after_reset_is_answered_with_rtx() -> Result<(), RtcError> {
    init_crypto_default();
    let (mut l, mut r) = connect_l_r();

    let mid = "vid".into();
    let new_ssrc: Ssrc = 142.into();
    let new_rtx: Ssrc = 144.into();

    l.direct_api().declare_media(mid, MediaKind::Video);
    l.direct_api()
        .declare_stream_tx(42.into(), Some(44.into()), mid, None);
    assert!(
        l.direct_api()
            .reset_stream_tx(mid, None, new_ssrc, Some(new_rtx))
            .is_some()
    );

    r.direct_api().declare_media(mid, MediaKind::Video);
    r.direct_api()
        .expect_stream_rx(new_ssrc, Some(new_rtx), mid, None);

    let max = l.last.max(r.last);
    l.last = max;
    r.last = max;

    let pt = l.params_vp8().pt();

    for seq in 47_000..47_020 {
        let now = l.last;
        l.direct_api().stream_tx(&new_ssrc).unwrap().write_rtp(
            RtpWrite::new(pt, seq.into(), seq as u32 * 3000, now, [1, 2, 3, 4]).nackable(true),
        );
        progress(&mut l, &mut r)?;
    }

    r.set_netem(NetemConfig::new().loss(RandomLoss::new(Probability::new(1.0))));
    let now = l.last;
    l.direct_api().stream_tx(&new_ssrc).unwrap().write_rtp(
        RtpWrite::new(pt, 47_020.into(), 47_020 * 3000, now, [1, 2, 3, 4]).nackable(true),
    );
    progress(&mut l, &mut r)?;
    r.set_netem(NetemConfig::new().loss(RandomLoss::new(Probability::new(0.0))));
    for seq in 47_021..47_025 {
        let now = l.last;
        l.direct_api().stream_tx(&new_ssrc).unwrap().write_rtp(
            RtpWrite::new(pt, seq.into(), seq as u32 * 3000, now, [1, 2, 3, 4]).nackable(true),
        );
        progress(&mut l, &mut r)?;
    }

    let deadline = l.last + Duration::from_secs(2);
    loop {
        if l.last > deadline {
            break;
        }
        progress(&mut l, &mut r)?;
        let resent = l.events.iter().any(|(_, event)| {
            matches!(
                event.as_raw_packet(),
                Some(RawPacket::RtpTx(header, _)) if header.ssrc == new_rtx
            )
        });
        if resent {
            return Ok(());
        }
    }

    panic!("NACK for the new SSRC was not answered with RTX");
}

#[test]
fn reset_to_ssrc_in_use_is_refused() -> Result<(), RtcError> {
    init_crypto_default();
    let mut rtc: Rtc = Rtc::new(Instant::now());
    let mid_a = "a".into();
    let mid_b = "b".into();

    rtc.direct_api().declare_media(mid_a, MediaKind::Video);
    rtc.direct_api().declare_media(mid_b, MediaKind::Video);
    rtc.direct_api()
        .declare_stream_tx(42.into(), None, mid_a, None);
    rtc.direct_api()
        .declare_stream_tx(43.into(), None, mid_b, None);

    let refused = rtc
        .direct_api()
        .reset_stream_tx(mid_a, None, 43.into(), None)
        .is_none();
    assert!(refused, "reset to an SSRC in use must be refused");
    assert_eq!(
        rtc.direct_api()
            .stream_tx_by_mid(mid_a, None)
            .unwrap()
            .ssrc(),
        42.into()
    );
    assert_eq!(
        rtc.direct_api()
            .stream_tx_by_mid(mid_b, None)
            .unwrap()
            .ssrc(),
        43.into()
    );
    Ok(())
}
