//! An entity taking calls: it answers Probe with its name, rings once
//! for each new call, and turns away rings sooner than its gaps.

use atdecc::aecp::{AecpMessageType, VendorUniquePdu};
use atdecc::call::{
    self, CALL_VERSION, CallFlags, CallMessage, CallMessageType, CallStatus, ProbeAnswer, Ring,
    RingFlags,
};
use atdecc::entity::{CallEvent, CallSettings, ClockQuality, EndpointModel, Entity};
use atdecc::{ClockIdentity, EntityId, EntityModelId, Instant, MacAddress};

const HOST_MAC: MacAddress = MacAddress([0x9c, 0x6b, 0x00, 0x30, 0x9a, 0x2b]);
const ENTITY: EntityId = EntityId(0x9c6b_00ff_0030_9a2b);
const CALLER_MAC: MacAddress = MacAddress([0x2c, 0xcf, 0x67, 0x00, 0x00, 0x01]);
const CALLER: EntityId = EntityId(0x2ccf_67ff_fe00_01fc);
const OTHER: EntityId = EntityId(0x2ccf_67ff_fe00_02fc);

fn entity() -> Entity {
    let model = EndpointModel {
        entity_id: ENTITY,
        entity_model_id: EntityModelId(0x8c1f_6436_c000_0002),
        entity_name: "desk".into(),
        group_name: String::new(),
        vendor_name: "Scramble Tools".into(),
        model_name: "Host endpoint".into(),
        firmware_version: "0.1.0".into(),
        serial_number: String::new(),
        mac: HOST_MAC,
        interface_name: "enp5s0".into(),
        clock_identity: ClockIdentity(0x9c6b_00ff_fe30_9a2b),
        clock_quality: ClockQuality::grandmaster_capable(248),
        sampling_rates: vec![48_000],
        current_sampling_rate: 48_000,
        outputs: vec![],
        inputs: vec![],
        clock_source: 0,
        clock_source_inputs: vec![],
        logo: None,
        vendor_logo: None,
    };
    let mut entity = Entity::new(model, &[]);
    entity.start(Instant::ZERO);
    while entity.poll_transmit().is_some() {}
    entity
}

/// Sends `message` from `controller` at `millis`, and gives the status
/// and payload of the one response.
fn send(
    entity: &mut Entity,
    millis: u64,
    controller: EntityId,
    message: &CallMessage<'_>,
) -> (u8, Vec<u8>) {
    let mut out = [0; 128];
    let length = call::encode_command(ENTITY, controller, 5, message, &mut out).unwrap();
    entity.handle_frame(Instant::from_millis(millis), CALLER_MAC, &out[..length]);
    let (to, frame) = entity.poll_transmit().expect("a response");
    assert_eq!(to, CALLER_MAC);
    assert!(entity.poll_transmit().is_none());
    let pdu = VendorUniquePdu::decode(&frame).unwrap();
    assert_eq!(
        pdu.header.message_type,
        AecpMessageType::VENDOR_UNIQUE_RESPONSE
    );
    assert_eq!(pdu.header.controller_entity_id, controller);
    assert_eq!(pdu.header.sequence_id, 5);
    assert_eq!(pdu.protocol_id, call::CALL_PROTOCOL_ID);
    (pdu.header.status, pdu.payload.to_vec())
}

fn ring(entity: &mut Entity, millis: u64, controller: EntityId, call_id: u64) -> CallStatus {
    ring_with(entity, millis, controller, call_id, &[])
}

/// A Ring whose fields are the name "Kitchen Pi" and then `flags`, the
/// octet a version 2 peer leaves out.
fn ring_with(
    entity: &mut Entity,
    millis: u64,
    controller: EntityId,
    call_id: u64,
    flags: &[u8],
) -> CallStatus {
    let mut fields = [0; Ring::MAX_LEN];
    let ring = Ring {
        name: "Kitchen Pi",
        flags: RingFlags::empty(),
    };
    let length = ring.encode(&mut fields).unwrap() - 1;
    fields[length..length + flags.len()].copy_from_slice(flags);
    let length = length + flags.len();
    let message = CallMessage {
        data: &fields[..length],
        ..CallMessage::new(CallMessageType::RING, call_id)
    };
    let (status, payload) = send(entity, millis, controller, &message);
    assert_eq!(&payload[..2], &[0, 2]);
    assert_eq!(&payload[4..12], &call_id.to_be_bytes());
    CallStatus(status)
}

fn settings(app_open: bool) -> Option<CallSettings> {
    Some(CallSettings {
        name: "Desk".into(),
        app_open,
        previews: false,
    })
}

#[test]
fn without_calls_it_answers_not_implemented() {
    let mut entity = entity();
    let message = CallMessage::new(CallMessageType::PROBE, 0);
    let (status, payload) = send(&mut entity, 0, CALLER, &message);
    assert_eq!(CallStatus(status), CallStatus::NOT_IMPLEMENTED);
    let mut echoed = vec![0, 1];
    echoed.extend_from_slice(&CALL_VERSION.to_be_bytes());
    echoed.extend_from_slice(&[0; 8]);
    assert_eq!(payload, echoed);
    assert!(entity.poll_call_event().is_none());
}

#[test]
fn a_probe_gets_its_name_and_whether_the_app_is_open() {
    let mut entity = entity();
    entity.set_call(settings(false));
    let probe = CallMessage::new(CallMessageType::PROBE, 0);
    let (status, payload) = send(&mut entity, 0, CALLER, &probe);
    assert_eq!(CallStatus(status), CallStatus::SUCCESS);
    assert_eq!(&payload[..4], &[0, 1, 0, 2]);
    let answer = ProbeAnswer::decode(&payload[12..]).unwrap();
    assert_eq!(answer.flags, CallFlags::TAKES_CALLS);
    assert_eq!(answer.name, "Desk");
    send(&mut entity, 10, OTHER, &probe);
    assert_eq!(entity.poll_call_event(), Some(CallEvent::Probed));
    assert_eq!(entity.poll_call_event(), None);

    entity.set_call(settings(true));
    let (_, payload) = send(&mut entity, 20, CALLER, &probe);
    let answer = ProbeAnswer::decode(&payload[12..]).unwrap();
    assert_eq!(
        answer.flags,
        CallFlags::TAKES_CALLS.union(CallFlags::APP_OPEN)
    );

    entity.set_call(None);
    let (status, _) = send(&mut entity, 30, CALLER, &probe);
    assert_eq!(CallStatus(status), CallStatus::NOT_IMPLEMENTED);
}

#[test]
fn an_app_with_previews_says_so_and_a_ring_s_flags_reach_it() {
    let mut entity = entity();
    entity.set_call(Some(CallSettings {
        previews: true,
        ..settings(true).unwrap()
    }));
    let probe = CallMessage::new(CallMessageType::PROBE, 0);
    let (_, payload) = send(&mut entity, 0, CALLER, &probe);
    let answer = ProbeAnswer::decode(&payload[12..]).unwrap();
    let all = CallFlags::TAKES_CALLS
        .union(CallFlags::APP_OPEN)
        .union(CallFlags::PREVIEW);
    assert_eq!(answer.flags, all);
    assert_eq!(entity.poll_call_event(), Some(CallEvent::Probed));
    let flags = RingFlags::PREVIEW_OK.union(RingFlags::AUDIO_ONLY);
    assert_eq!(
        ring_with(&mut entity, 10, CALLER, 1, &[flags.bits()]),
        CallStatus::SUCCESS
    );
    assert!(matches!(
        entity.poll_call_event(),
        Some(CallEvent::Ring { flags: got, .. }) if got == flags
    ));
    // Preview goes between the apps' controllers, so the entity has none.
    let preview = CallMessage::new(CallMessageType::PREVIEW, 1);
    let (status, _) = send(&mut entity, 20, CALLER, &preview);
    assert_eq!(CallStatus(status), CallStatus::NOT_IMPLEMENTED);
}

#[test]
fn a_call_rings_once_and_rings_too_soon_are_turned_away() {
    let mut entity = entity();
    entity.set_call(settings(false));
    assert_eq!(ring(&mut entity, 0, CALLER, 1), CallStatus::SUCCESS);
    assert_eq!(
        entity.poll_call_event(),
        Some(CallEvent::Ring {
            controller: CALLER,
            source: CALLER_MAC,
            call_id: 1,
            name: "Kitchen Pi".into(),
            flags: RingFlags::empty(),
        })
    );
    // Sent again, as when the response was lost: answered, not rung.
    assert_eq!(ring(&mut entity, 300, CALLER, 1), CallStatus::SUCCESS);
    assert_eq!(entity.poll_call_event(), None);
    // Anyone's new call within 1 s of the last.
    assert_eq!(ring(&mut entity, 900, OTHER, 7), CallStatus::NO_RESOURCES);
    // A new call from the same caller within 2 s of its last.
    assert_eq!(
        ring(&mut entity, 1_500, CALLER, 2),
        CallStatus::NO_RESOURCES
    );
    assert_eq!(entity.poll_call_event(), None);
    assert_eq!(ring(&mut entity, 1_600, OTHER, 7), CallStatus::SUCCESS);
    assert!(matches!(
        entity.poll_call_event(),
        Some(CallEvent::Ring {
            controller: OTHER,
            call_id: 7,
            ..
        })
    ));
    assert_eq!(ring(&mut entity, 2_700, CALLER, 2), CallStatus::SUCCESS);
    assert!(matches!(
        entity.poll_call_event(),
        Some(CallEvent::Ring {
            controller: CALLER,
            call_id: 2,
            ..
        })
    ));
    // Past 30 s a call is forgotten, so the same one rings again.
    assert_eq!(ring(&mut entity, 31_000, CALLER, 1), CallStatus::SUCCESS);
    assert!(entity.poll_call_event().is_some());
}

#[test]
fn bad_calls_and_other_messages_are_refused() {
    let mut entity = entity();
    entity.set_call(settings(false));
    let bad_name = [3, b'a', b'\n', b'b'];
    let message = CallMessage {
        data: &bad_name,
        ..CallMessage::new(CallMessageType::RING, 9)
    };
    let (status, _) = send(&mut entity, 0, CALLER, &message);
    assert_eq!(CallStatus(status), CallStatus::BAD_ARGUMENTS);
    let version_0 = CallMessage {
        version: 0,
        ..CallMessage::new(CallMessageType::PROBE, 0)
    };
    let (status, payload) = send(&mut entity, 0, CALLER, &version_0);
    assert_eq!(CallStatus(status), CallStatus::BAD_ARGUMENTS);
    assert_eq!(&payload[2..4], &[0, 0]);
    for message in [
        CallMessageType::RINGING,
        CallMessageType::HANG_UP,
        CallMessageType(99),
    ] {
        let (status, payload) = send(&mut entity, 0, CALLER, &CallMessage::new(message, 4));
        assert_eq!(CallStatus(status), CallStatus::NOT_IMPLEMENTED);
        assert_eq!(&payload[..2], &message.0.to_be_bytes());
        assert_eq!(&payload[2..4], &CALL_VERSION.to_be_bytes());
    }
    assert_eq!(entity.poll_call_event(), None);
}
