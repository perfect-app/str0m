//! A DTLS receive error rejects the datagram but leaves the RTC alive.
//!
//! Inbound DTLS datagrams are attacker-forgeable over UDP. An unauthenticated
//! epoch-0 fatal alert before the handshake has completed must not end the
//! session. Sending, timeout and shutdown errors remain fatal.

use std::net::Ipv4Addr;
use std::time::Instant;

use str0m::config::DtlsVersion;
use str0m::net::{Protocol, Receive};
use str0m::{Input, Output, Reason, Rtc, RtcError};

mod common;
use common::init_crypto_default;

#[test]
fn rejected_client_hello_keeps_rtc_alive() {
    init_crypto_default();
    let now = Instant::now();
    let mut rtc = Rtc::builder()
        .set_dtls_version(DtlsVersion::Dtls12)
        .build(now);
    rtc.direct_api().start_dtls(false).unwrap();

    // A ClientHello offering only DTLS 1.0, which every backend rejects.
    let mut body = vec![0xfe, 0xff];
    body.extend_from_slice(&[0; 32]); // random
    body.extend_from_slice(&[0, 0]); // empty session ID and cookie
    body.extend_from_slice(&[0, 2, 0xc0, 0x2b]); // one cipher suite
    body.extend_from_slice(&[1, 0]); // null compression
    body.extend_from_slice(&[0, 0]); // no extensions
    let body_len = body.len() as u8;
    let mut handshake = vec![1, 0, 0, body_len, 0, 0, 0, 0, 0, 0, 0, body_len];
    handshake.extend_from_slice(&body);
    let mut packet = vec![22, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0];
    packet.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
    packet.extend_from_slice(&handshake);

    let error = receive(&mut rtc, now, &packet).unwrap_err();
    assert!(matches!(error, RtcError::Dtls(_)), "got {error:?}");
    assert!(
        rtc.is_alive(),
        "a DTLS receive error must not close the RTC"
    );

    let _ = receive(&mut rtc, now, &packet);
    assert!(rtc.is_alive(), "a repeated receive keeps the RTC alive");
}

#[test]
fn forged_plaintext_fatal_alert_keeps_rtc_alive() {
    init_crypto_default();
    let now = Instant::now();
    let mut rtc = Rtc::builder()
        .set_dtls_version(DtlsVersion::Dtls12)
        .build(now);
    rtc.direct_api().start_dtls(false).unwrap();

    // Epoch-0 fatal handshake_failure alert, valid DTLS 1.2 framing.
    let packet = [
        0x15, 0xfe, 0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x02, 0x28,
    ];

    let error = receive(&mut rtc, now, &packet).unwrap_err();
    assert!(matches!(error, RtcError::Dtls(_)), "got {error:?}");
    assert!(
        rtc.is_alive(),
        "a forged fatal alert must not close the RTC"
    );

    match rtc.poll_output().unwrap() {
        Output::Timeout(_) => {}
        output => panic!("live RTC produced unexpected output: {output:?}"),
    }
    assert_ne!(rtc.last_timeout_reason(), Reason::NotHappening);
}

fn receive(rtc: &mut Rtc, now: Instant, datagram: &[u8]) -> Result<(), RtcError> {
    let input = Input::Receive(
        now,
        Receive {
            proto: Protocol::Udp,
            source: (Ipv4Addr::LOCALHOST, 1234).into(),
            destination: (Ipv4Addr::LOCALHOST, 5678).into(),
            contents: datagram.try_into().unwrap(),
        },
    );
    rtc.handle_input(input)
}
