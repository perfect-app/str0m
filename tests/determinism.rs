//! A seeded `Rtc` pair reproduces its transmits byte for byte.
//!
//! Two pairs built from the same rng seed in one process must transmit the
//! same bytes through ICE (STUN bindings), DTLS, SRTP and a handful of media
//! frames; a different seed must not. The seed only makes every draw
//! deterministic when the DTLS backend is rust-crypto (aws-lc-rs cannot be
//! seeded cheaply and ignores it).

use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use str0m::format::Codec;
use str0m::media::{Direction, MediaKind};
use str0m::{Candidate, Input, Output, Rtc, RtcConfig, RtcError};

mod common;
use common::init_crypto_default;
use str0m::crypto::dtls::DtlsCert;

/// Drive one step: feed `a` its timeout, drain its transmits into `b`, and
/// record every datagram in order.
fn step(
    a: &mut Rtc,
    b: &mut Rtc,
    now: Instant,
    captures: &mut Vec<Vec<u8>>,
) -> Result<(), RtcError> {
    a.handle_input(Input::Timeout(now))?;
    loop {
        match a.poll_output()? {
            Output::Transmit(t) => {
                let data = t.contents.to_vec();
                let receive = str0m::net::Receive {
                    proto: t.proto,
                    source: t.source,
                    destination: t.destination,
                    contents: data.as_slice().try_into()?,
                };
                b.handle_input(Input::Receive(now, receive))?;
                captures.push(data);
                a.recycle(t);
            }
            Output::Event(_) => {}
            Output::Timeout(_) => break,
        }
    }
    Ok(())
}

/// Build a seeded pair and run it through ICE, DTLS, SRTP and five audio
/// frames, returning every transmit in order. The certificate is a fixed input
/// (an identity the application persists), shared across both peers.
fn collect(seed: u64, start: Instant, cert: &DtlsCert) -> Result<Vec<Vec<u8>>, RtcError> {
    let mut l = RtcConfig::new()
        .set_rng_seed(seed)
        .set_dtls_cert(cert.clone())
        .build(start);
    let mut r = RtcConfig::new()
        .set_rng_seed(seed)
        .set_dtls_cert(cert.clone())
        .build(start);

    let host1 = Candidate::host((Ipv4Addr::new(1, 1, 1, 1), 1000).into(), "udp").unwrap();
    let host2 = Candidate::host((Ipv4Addr::new(2, 2, 2, 2), 2000).into(), "udp").unwrap();
    l.add_local_candidate(host1.clone());
    l.add_remote_candidate(host2.clone());
    r.add_local_candidate(host2);
    r.add_remote_candidate(host1);

    let finger_l = l.direct_api().local_dtls_fingerprint().clone();
    let finger_r = r.direct_api().local_dtls_fingerprint().clone();
    l.direct_api().set_remote_fingerprint(finger_r);
    r.direct_api().set_remote_fingerprint(finger_l);

    let creds_l = l.direct_api().local_ice_credentials();
    let creds_r = r.direct_api().local_ice_credentials();
    l.direct_api().set_remote_ice_credentials(creds_r);
    r.direct_api().set_remote_ice_credentials(creds_l);

    l.direct_api().set_ice_controlling(true);
    r.direct_api().set_ice_controlling(false);

    l.direct_api().start_dtls(true)?;
    r.direct_api().start_dtls(false)?;

    let mut change = l.sdp_api();
    let mid = change.add_media(MediaKind::Audio, Direction::SendRecv, None, None, None);
    let (offer, pending) = change.apply().unwrap();
    let answer = r.sdp_api().accept_offer(offer)?;
    l.sdp_api().accept_answer(pending, answer)?;

    let pt = l
        .codec_config()
        .find(|p| p.spec().codec == Codec::Opus)
        .cloned()
        .unwrap()
        .pt();
    let data = vec![7_u8; 80];

    let mut captures = Vec::new();
    let mut now = start;
    let mut connected = false;
    let mut writes = 0;

    // Run well past the 5 s audio RTCP interval so the Sender Report and
    // Receiver Report are exercised, not just the media datagrams. The reports
    // carry the reporter SSRC and the NTP time; both must reproduce from the
    // seed rather than the process hash order or the wall clock.
    for i in 0..400 {
        step(&mut l, &mut r, now, &mut captures)?;
        step(&mut r, &mut l, now, &mut captures)?;

        connected |= l.is_connected() || r.is_connected();

        if connected {
            let time = Duration::from_millis(i as u64 * 20).into();
            l.writer(mid).unwrap().write(pt, now, time, data.clone())?;
            writes += 1;
        }

        now += Duration::from_millis(20);
    }

    assert!(connected, "pair did not connect");
    assert!(writes >= 100, "media was not written");

    Ok(captures)
}

#[test]
#[cfg(feature = "rust-crypto")]
fn seeded_pairs_reproduce_transmits() -> Result<(), RtcError> {
    init_crypto_default();
    let start = Instant::now();
    let cert = str0m::crypto::from_feature_flags()
        .dtls_provider
        .generate_certificate()
        .expect("generate one shared certificate");

    let first = collect(42, start, &cert)?;
    assert!(!first.is_empty(), "expected transmits");

    let second = collect(42, start, &cert)?;
    assert_eq!(first, second, "same seed must reproduce every transmit");

    let other = collect(43, start, &cert)?;
    assert_ne!(first, other, "a different seed must differ");

    Ok(())
}

#[test]
#[cfg(feature = "rust-crypto")]
fn seeded_ice_restart_draws_new_credentials() {
    init_crypto_default();
    let start = Instant::now();
    let cert = str0m::crypto::from_feature_flags()
        .dtls_provider
        .generate_certificate()
        .expect("generate one shared certificate");

    let mut rtc = RtcConfig::new()
        .set_rng_seed(42)
        .set_dtls_cert(cert)
        .build(start);

    let initial = rtc.direct_api().local_ice_credentials();
    let first_restart = rtc.sdp_api().ice_restart(false);
    let second_restart = rtc.sdp_api().ice_restart(false);

    // The credentials in effect before a restart differ from both restarts,
    // and back-to-back restarts draw distinct credentials: the generator must
    // advance, not replay the seed's first draw on every call.
    assert_ne!(initial.ufrag, first_restart.ufrag);
    assert_ne!(initial.pass, first_restart.pass);
    assert_ne!(first_restart.ufrag, second_restart.ufrag);
    assert_ne!(first_restart.pass, second_restart.pass);
}
