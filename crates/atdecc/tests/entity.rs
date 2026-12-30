//! A controller and two entities, a talker and a listener, on one
//! network in memory: the controller finds and reads both, binds the
//! listener to the talker, the listener probes the talker for its stream,
//! and unbinding undoes it.

use std::collections::VecDeque;
use std::time::Duration;

use atdecc::adp::{Adpdu, EntityCapabilities};
use atdecc::aecp::{AaMode, AaStatus, AaTlv, AddressAccessPdu, AecpHeader, AecpMessageType};
use atdecc::controller::{Config, Controller, Event, Outcome, Refusal};
use atdecc::descriptor::{
    AvbInterfaceDescriptor, DescriptorType, InterfaceFlags, MemoryObjectDescriptor,
    MemoryObjectType,
};
use atdecc::entity::{
    ClockQuality, EndpointModel, Entity, EntityEvent, LOGO_ADDRESS, MEMORY_SEGMENT,
    OutputReservation, StreamModel, VENDOR_LOGO_ADDRESS,
};
use atdecc::model::EnumerationState;
use atdecc::stream_format::StreamFormat;
use atdecc::{
    ADP_ACMP_MULTICAST, AcmpMessageType, AcmpStatus, Acmpdu, AemStatus, ClockIdentity, EntityId,
    EntityModelId, Instant, MacAddress, StreamId,
};

const CONTROLLER_MAC: MacAddress = MacAddress([0x02, 0, 0, 0, 0, 1]);
const HOST_MAC: MacAddress = MacAddress([0x9c, 0x6b, 0x00, 0x30, 0x9a, 0x2b]);
const TALKER: EntityId = EntityId(0x9c6b_00ff_0030_9a2b);
const LISTENER: EntityId = EntityId(0x9c6b_00ff_0130_9a2b);
const AAF_48K_8CH: StreamFormat = StreamFormat(0x0205_0220_0200_6000);
const STREAM: StreamId = StreamId(0x9c6b_0030_9a2b_0000);
const DESTINATION: MacAddress = MacAddress([0x91, 0xe0, 0xf0, 0x00, 0x12, 0x34]);

fn stream(name: &str) -> StreamModel {
    StreamModel {
        name: name.into(),
        formats: vec![AAF_48K_8CH],
        current_format: AAF_48K_8CH,
        channels: 8,
        unit: 0,
    }
}

fn model(entity_id: EntityId, name: &str, talker: bool) -> EndpointModel {
    EndpointModel {
        entity_id,
        entity_model_id: EntityModelId(0x8c1f_6436_c000_0002),
        entity_name: name.into(),
        group_name: String::new(),
        vendor_name: "Scramble Tools".into(),
        model_name: "Host endpoint".into(),
        firmware_version: "0.1.0".into(),
        serial_number: String::new(),
        mac: HOST_MAC,
        interface_name: "enp2s0".into(),
        clock_identity: ClockIdentity(0x9c6b_00ff_fe30_9a2b),
        clock_quality: ClockQuality::grandmaster_capable(248),
        sampling_rates: vec![48_000],
        current_sampling_rate: 48_000,
        outputs: if talker {
            vec![stream("Host out")]
        } else {
            vec![]
        },
        inputs: if talker {
            vec![]
        } else {
            vec![stream("Host in")]
        },
        clock_source: 0,
        clock_source_inputs: if talker { vec![] } else { vec![0] },
        logo: None,
        vendor_logo: None,
    }
}

struct Network {
    now: Instant,
    controller: Controller,
    talker: Entity,
    listener: Entity,
    entity_events: Vec<EntityEvent>,
    controller_events: Vec<Event>,
    /// Every frame the entities sent.
    sent: Vec<Vec<u8>>,
    /// A logo the talker's Address Access commands are answered from in
    /// place, as ESP32 endpoints answer them, in a response as long as the
    /// command, instead of by the talker.
    in_place: Option<Vec<u8>>,
    /// The status the listener's unbind answers carry in place of its
    /// own, as a listener outside Milan answers.
    unbind_status: Option<AcmpStatus>,
    /// How many of the talker's Address Access answers to lose, as a
    /// busy network loses them.
    lose_answers: usize,
}

impl Network {
    fn new() -> Self {
        let mut talker = Entity::new(model(TALKER, "Talker", true), &[(STREAM, DESTINATION)]);
        let mut listener = Entity::new(model(LISTENER, "Listener", false), &[]);
        talker.start(Instant::ZERO);
        listener.start(Instant::ZERO);
        Network {
            now: Instant::ZERO,
            controller: Controller::new(Config::new(EntityId(0x0200_00ff_fe00_0001))),
            talker,
            listener,
            entity_events: Vec::new(),
            controller_events: Vec::new(),
            sent: Vec::new(),
            in_place: None,
            unbind_status: None,
            lose_answers: 0,
        }
    }

    /// Runs everyone for `millis`, handing each frame to whoever it is for.
    fn run(&mut self, millis: u64) {
        let until = self.now + Duration::from_millis(millis);
        while self.now < until {
            self.now += Duration::from_millis(5);
            let now = self.now;
            self.controller.handle_timeout(now);
            self.talker.handle_timeout(now);
            self.listener.handle_timeout(now);
            // Frames in flight: their source, destination and octets.
            let mut frames: VecDeque<(MacAddress, MacAddress, Vec<u8>)> = VecDeque::new();
            loop {
                let mut out = [0; 1500];
                while let Ok(Some(transmit)) = self.controller.poll_transmit(&mut out) {
                    frames.push_back((
                        CONTROLLER_MAC,
                        transmit.destination,
                        out[..transmit.length].to_vec(),
                    ));
                }
                for entity in [&mut self.talker, &mut self.listener] {
                    while let Some((destination, bytes)) = entity.poll_transmit() {
                        self.sent.push(bytes.clone());
                        frames.push_back((HOST_MAC, destination, bytes));
                    }
                }
                if let Some(status) = self.unbind_status {
                    for (_, _, bytes) in &mut frames {
                        refuse_unbind(bytes, status);
                    }
                }
                let Some((source, destination, bytes)) = frames.pop_front() else {
                    break;
                };
                if source == HOST_MAC
                    && self.lose_answers > 0
                    && AddressAccessPdu::decode(&bytes).is_ok_and(|pdu| {
                        pdu.header.message_type == AecpMessageType::ADDRESS_ACCESS_RESPONSE
                    })
                {
                    self.lose_answers -= 1;
                    continue;
                }
                if destination == HOST_MAC
                    && let Some(answer) = self.answer_in_place(&bytes)
                {
                    frames.push_back((HOST_MAC, CONTROLLER_MAC, answer));
                    continue;
                }
                let multicast = destination == ADP_ACMP_MULTICAST;
                if multicast || destination == CONTROLLER_MAC {
                    let _ = self.controller.handle_frame(now, source, &bytes);
                }
                if multicast || destination == HOST_MAC {
                    self.talker.handle_frame(now, source, &bytes);
                    self.listener.handle_frame(now, source, &bytes);
                }
            }
            for entity in [&mut self.talker, &mut self.listener] {
                self.entity_events
                    .extend(std::iter::from_fn(|| entity.poll_event()));
            }
            self.controller_events
                .extend(std::iter::from_fn(|| self.controller.poll_event()));
        }
    }
}

/// Gives an unbind answer in `bytes` the status `status`.
fn refuse_unbind(bytes: &mut Vec<u8>, status: AcmpStatus) {
    let Ok(mut acmpdu) = Acmpdu::decode(bytes) else {
        return;
    };
    if acmpdu.message_type != AcmpMessageType::DISCONNECT_RX_RESPONSE {
        return;
    }
    acmpdu.status = status;
    let mut out = [0; 128];
    let length = acmpdu.encode(&mut out).unwrap();
    *bytes = out[..length].to_vec();
}

impl Network {
    /// The answer to an Address Access READ of the talker's logo, written
    /// over the command, as long as it: with the octets read only where
    /// the command had room for them.
    fn answer_in_place(&self, command: &[u8]) -> Option<Vec<u8>> {
        let logo = self.in_place.as_ref()?;
        let pdu = AddressAccessPdu::decode(command).ok()?;
        if pdu.header.message_type != AecpMessageType::ADDRESS_ACCESS_COMMAND
            || pdu.header.target_entity_id != TALKER
        {
            return None;
        }
        let mut answer = command.to_vec();
        answer[1] = (answer[1] & 0xf0) | AecpMessageType::ADDRESS_ACCESS_RESPONSE.0;
        // tlv_count, then the one TLV's mode and length, address and room.
        let word = u16::from_be_bytes([answer[24], answer[25]]);
        let length = usize::from(word & 0x0fff);
        let address = u64::from_be_bytes(answer[26..34].try_into().unwrap());
        let start = usize::try_from(address - LOGO_ADDRESS).unwrap();
        let room = answer.len().saturating_sub(34).min(length);
        answer[34..34 + room].copy_from_slice(&logo[start..start + room]);
        Some(answer)
    }
}

#[test]
fn a_controller_reads_both_entities() {
    let mut network = Network::new();
    network.controller.discover(None);
    network.run(3000);
    for (entity_id, name, stream) in [
        (
            TALKER,
            "Talker",
            (DescriptorType::STREAM_OUTPUT, "Host out"),
        ),
        (
            LISTENER,
            "Listener",
            (DescriptorType::STREAM_INPUT, "Host in"),
        ),
    ] {
        let model = network.controller.model(entity_id).expect("read");
        assert_eq!(model.state, EnumerationState::Complete, "{name}");
        assert_eq!(model.entity_name(), Some(name));
        assert_eq!(model.name_of(stream.0, 0), Some(stream.1));
        let milan = model.milan.expect("GET_MILAN_INFO answered");
        assert_eq!(milan.specification_version, Some([1, 3, 0, 0]));
        let info = model.stream_info(stream.0, 0).expect("GET_STREAM_INFO");
        assert_eq!(info.stream_format, AAF_48K_8CH);
    }
    let talker = network.controller.model(TALKER).unwrap();
    let output = talker
        .stream_info(DescriptorType::STREAM_OUTPUT, 0)
        .unwrap();
    assert_eq!(
        (output.stream_id, output.stream_dest_mac),
        (STREAM, DESTINATION)
    );
}

#[test]
fn binding_probes_the_talker_and_unbinding_undoes_it() {
    let mut network = Network::new();
    network.controller.discover(None);
    network.run(3000);
    let now = network.now;
    let bind = network.controller.connect(now, (TALKER, 0), (LISTENER, 0));
    network.run(1000);
    assert!(
        network
            .controller_events
            .contains(&Event::CommandFinished(bind, Outcome::Done)),
        "{:?}",
        network.controller_events
    );
    assert!(network.entity_events.iter().any(|event| matches!(
        event,
        EntityEvent::InputBound { index: 0, binding } if binding.talker == TALKER
    )));
    let settled = network.entity_events.iter().find_map(|event| match event {
        EntityEvent::InputSettled { index: 0, stream } => Some(*stream),
        _ => None,
    });
    let settled = settled.expect("the probe found the stream");
    assert_eq!(
        (settled.stream_id, settled.destination, settled.vlan_id),
        (STREAM, DESTINATION, atdecc::entity::SR_CLASS_VLAN)
    );
    let binding = network
        .controller
        .model(LISTENER)
        .and_then(|model| model.binding(0))
        .copied()
        .expect("the controller knows the binding");
    assert_eq!(binding.talker_stream(), Some((TALKER, 0)));

    let now = network.now;
    let unbind = network.controller.disconnect(now, (LISTENER, 0));
    network.run(1000);
    assert!(
        network
            .controller_events
            .contains(&Event::CommandFinished(unbind, Outcome::Done))
    );
    assert!(
        network
            .entity_events
            .contains(&EntityEvent::InputUnbound { index: 0 })
    );
    assert_eq!(network.listener.input_binding(0), None);
    // The listener lets go of the talker, as one outside Milan keeps the
    // connection the probe made until told.
    assert_eq!(network.disconnects(), [(TALKER, 0, LISTENER, 0)]);
}

/// AVB Core CORE-20: a probe answer gives the VLAN the talker declares its stream on.
#[test]
fn a_probe_answer_carries_the_streams_vlan() {
    let mut network = Network::new();
    network.talker.set_output_vlan(0, 7);
    network.controller.discover(None);
    network.run(3000);
    let now = network.now;
    network.controller.connect(now, (TALKER, 0), (LISTENER, 0));
    network.run(1000);
    let settled = network.entity_events.iter().find_map(|event| match event {
        EntityEvent::InputSettled { index: 0, stream } => Some(*stream),
        _ => None,
    });
    assert_eq!(settled.map(|stream| stream.vlan_id), Some(7));
}

/// AVB Core 3.2: GET_AVB_INFO has the SR classes' defaults until the
/// port takes others, which a registered controller hears.
#[test]
fn avb_info_tells_the_ports_sr_classes() {
    use atdecc::AemCommandType as Aem;
    use avb_mrp::msrp::Domain;
    let mut entity = Entity::new(model(TALKER, "Talker", true), &[(STREAM, DESTINATION)]);
    let now = Instant::from_nanos(1_000_000_000);
    let interface = [DescriptorType::AVB_INTERFACE.0.to_be_bytes(), [0, 0]].concat();
    aem(
        &mut entity,
        now,
        FIRST,
        Aem::REGISTER_UNSOLICITED_NOTIFICATION,
        &[],
    );
    let info = aem(&mut entity, now, FIRST, Aem::GET_AVB_INFO, &interface);
    assert_eq!(info.status, AemStatus::SUCCESS);
    assert_eq!(info.payload[18..], [0, 2, 1, 3, 0, 2, 0, 2, 0, 2]);

    let class_a = Domain {
        priority: 4,
        vlan_id: 5,
        ..Domain::CLASS_A
    };
    entity.set_sr_classes([class_a, Domain::CLASS_B]);
    entity.set_sr_classes([class_a, Domain::CLASS_B]);
    let told = answers_of(&mut entity, Aem::GET_AVB_INFO);
    assert_eq!(told.len(), 1, "told once");
    assert!(told[0].unsolicited);
    assert_eq!(told[0].payload[18..], [0, 2, 1, 4, 0, 5, 0, 2, 0, 2]);
}

/// Stopping and starting a stream are sent as AEM commands for the
/// stream named, and finish with the entity's answer: an output has
/// none to stop or start (AVB Core §5.4).
#[test]
fn streaming_commands_finish_with_the_answer() {
    let mut network = Network::new();
    network.controller.discover(None);
    network.run(3000);
    let now = network.now;
    let stop = network
        .controller
        .stop_streaming(now, TALKER, DescriptorType::STREAM_OUTPUT, 0);
    let start = network
        .controller
        .start_streaming(now, TALKER, DescriptorType::STREAM_OUTPUT, 0);
    network.run(1000);
    let refused = Outcome::Refused(Refusal::Aem(AemStatus::NOT_SUPPORTED));
    for command in [stop, start] {
        assert!(
            network
                .controller_events
                .contains(&Event::CommandFinished(command, refused)),
            "{:?}",
            network.controller_events
        );
    }
}

/// A listener that answers an unbind NOT_CONNECTED, as one outside Milan
/// does where its talker had let go of it, is asked how it stands, so the
/// controller no longer holds it bound.
#[test]
fn a_refused_unbind_reads_the_binding_again() {
    let mut network = Network::new();
    network.controller.discover(None);
    network.run(3000);
    let now = network.now;
    network.controller.connect(now, (TALKER, 0), (LISTENER, 0));
    network.run(1000);
    let bound = |network: &Network| {
        network
            .controller
            .model(LISTENER)
            .and_then(|model| model.binding(0))
            .and_then(|binding| binding.talker_stream())
    };
    assert_eq!(bound(&network), Some((TALKER, 0)));

    network.unbind_status = Some(AcmpStatus::NOT_CONNECTED);
    let now = network.now;
    let unbind = network.controller.disconnect(now, (LISTENER, 0));
    network.run(1000);
    let refused = Outcome::Refused(Refusal::Acmp(AcmpStatus::NOT_CONNECTED));
    assert!(
        network
            .controller_events
            .contains(&Event::CommandFinished(unbind, refused)),
        "{:?}",
        network.controller_events
    );
    assert_eq!(network.listener.input_binding(0), None);
    assert_eq!(bound(&network), None);
}

/// A listener leaving, or handing over to an entity that does not carry
/// an input on, lets go of the talker that input was bound to.
#[test]
fn a_listener_leaving_lets_go_of_its_talker() {
    let mut network = Network::new();
    network.controller.discover(None);
    network.run(3000);
    let now = network.now;
    network.controller.connect(now, (TALKER, 0), (LISTENER, 0));
    network.run(1000);
    assert!(network.disconnects().is_empty());

    // Carried on, the input keeps its talker.
    network.listener.release_inputs(&[0]);
    network.run(100);
    assert!(network.disconnects().is_empty());
    network.listener.release_inputs(&[]);
    network.run(100);
    assert_eq!(network.disconnects(), [(TALKER, 0, LISTENER, 0)]);

    network.sent.clear();
    network.listener.depart();
    network.run(100);
    assert_eq!(network.disconnects(), [(TALKER, 0, LISTENER, 0)]);
}

/// An input lets go of a talker its program knows to be Milan without
/// DISCONNECT_TX, unbound by a controller or leaving: a Milan talker
/// counts its listeners by MSRP, and one taking the command could drop a
/// listener the network still has. Not known as Milan, it is told.
#[test]
fn a_listener_tells_no_milan_talker_it_lets_go() {
    let mut network = Network::new();
    network.controller.discover(None);
    network.run(3000);
    let now = network.now;
    network.controller.connect(now, (TALKER, 0), (LISTENER, 0));
    network.run(1000);
    network.listener.set_milan_talker(TALKER, true);

    network.sent.clear();
    network.listener.release_inputs(&[]);
    network.run(100);
    assert!(network.disconnects().is_empty(), "leaving");

    let now = network.now;
    network.controller.disconnect(now, (LISTENER, 0));
    network.run(1000);
    assert_eq!(network.listener.input_binding(0), None);
    assert!(network.disconnects().is_empty(), "unbound by a controller");

    // No longer said to be Milan: bound and left again, it is told.
    network.listener.set_milan_talker(TALKER, false);
    let now = network.now;
    network.controller.connect(now, (TALKER, 0), (LISTENER, 0));
    network.run(1000);
    network.sent.clear();
    network.listener.depart();
    network.run(100);
    assert_eq!(network.disconnects(), [(TALKER, 0, LISTENER, 0)]);
}

impl Network {
    /// The DISCONNECT_TX commands the entities sent: talker and output,
    /// listener and input.
    fn disconnects(&self) -> Vec<(EntityId, u16, EntityId, u16)> {
        self.sent
            .iter()
            .filter_map(|bytes| atdecc::Acmpdu::decode(bytes).ok())
            .filter(|acmpdu| acmpdu.message_type == atdecc::AcmpMessageType::DISCONNECT_TX_COMMAND)
            .map(|acmpdu| {
                (
                    acmpdu.talker_entity_id,
                    acmpdu.talker_unique_id,
                    acmpdu.listener_entity_id,
                    acmpdu.listener_unique_id,
                )
            })
            .collect()
    }
}

#[test]
fn a_restored_binding_probes_the_talker_again() {
    let mut network = Network::new();
    network.controller.discover(None);
    network.run(3000);
    // The listener starts again bound as it was, without a controller.
    let mut listener = Entity::new(model(LISTENER, "Listener", false), &[]);
    listener.start(network.now);
    let binding = atdecc::entity::InputBinding {
        talker: TALKER,
        talker_unique_id: 0,
        controller: EntityId(0),
        flags: atdecc::AcmpFlags::empty(),
    };
    listener.restore_binding(network.now, 0, binding);
    network.listener = listener;
    network.run(1000);
    assert!(
        network
            .entity_events
            .contains(&EntityEvent::InputBound { index: 0, binding })
    );
    let settled = network.entity_events.iter().find_map(|event| match event {
        EntityEvent::InputSettled { index: 0, stream } => Some(*stream),
        _ => None,
    });
    assert_eq!(
        settled.map(|stream| (stream.stream_id, stream.destination)),
        Some((STREAM, DESTINATION))
    );
    assert_eq!(network.listener.input_binding(0), Some(binding));
    assert_eq!(network.listener.bound_stream(0), Some(STREAM));
}

/// A listener started again takes its stream from its talker's declaration, where the talker answers no probe.
#[test]
fn a_restored_binding_settles_on_its_declared_stream() {
    let mut now = Network::new().now;
    let mut listener = Entity::new(model(LISTENER, "Listener", false), &[]);
    listener.start(now);
    let binding = atdecc::entity::InputBinding {
        talker: TALKER,
        talker_unique_id: 0,
        controller: EntityId(0),
        flags: atdecc::AcmpFlags::empty(),
    };
    let declared = atdecc::entity::ProbedStream {
        stream_id: STREAM,
        destination: DESTINATION,
        vlan_id: 2,
    };
    listener.restore_bound_stream(0, STREAM);
    assert_eq!(listener.bound_stream(0), None, "not bound yet");
    listener.restore_binding(now, 0, binding);
    listener.restore_bound_stream(0, STREAM);
    assert_eq!(listener.bound_stream(0), Some(STREAM));
    // The talker has its turn to answer first.
    listener.handle_timeout(now);
    assert!(!listener.settle_input(0, declared));
    now += Duration::from_millis(250);
    listener.handle_timeout(now);
    assert_eq!(listener.awaited_stream(0), Some(STREAM));
    let other = atdecc::entity::ProbedStream {
        stream_id: atdecc::StreamId(STREAM.0 + 1),
        ..declared
    };
    assert!(!listener.settle_input(0, other));
    assert!(listener.settle_input(0, declared));
    assert_eq!(listener.input_stream(0), Some(declared));
    assert_eq!(listener.awaited_stream(0), None);
}

#[test]
fn a_talker_without_an_address_is_probed_again_until_it_has_one() {
    let mut network = Network::new();
    let mut talker = Entity::new(
        model(TALKER, "Talker", true),
        &[(STREAM, atdecc::entity::UNADDRESSED)],
    );
    talker.start(network.now);
    network.talker = talker;
    network.controller.discover(None);
    network.run(3000);
    let now = network.now;
    network.controller.connect(now, (TALKER, 0), (LISTENER, 0));
    network.run(1000);
    let settled = |network: &Network| {
        network.entity_events.iter().find_map(|event| match event {
            EntityEvent::InputSettled { index: 0, stream } => Some(*stream),
            _ => None,
        })
    };
    assert_eq!(settled(&network), None, "no address to settle on yet");
    // The address comes, and the next probe finds it.
    network.talker.set_output_destination(0, DESTINATION);
    network.run(5000);
    assert_eq!(
        settled(&network).map(|stream| stream.destination),
        Some(DESTINATION)
    );
}

/// A talker's stream given a new ID, as when it grew: controllers hear
/// of it, and a listener probing again settles on it.
#[test]
fn a_talker_streams_under_a_new_id() {
    const GROWN: StreamId = StreamId(0x9c6b_0030_9a2b_0001);
    let mut network = Network::new();
    network.controller.discover(None);
    network.run(3000);
    let now = network.now;
    network.controller.connect(now, (TALKER, 0), (LISTENER, 0));
    network.run(1000);
    network.talker.set_output_stream_id(0, GROWN);
    assert_eq!(
        network.talker.output_stream(0).map(|(id, _)| id),
        Some(GROWN)
    );
    network.run(1000);
    let read = network.controller.model(TALKER).unwrap();
    let info = read.stream_info(DescriptorType::STREAM_OUTPUT, 0).unwrap();
    assert_eq!(info.stream_id, GROWN);
    network.entity_events.clear();
    let now = network.now;
    network.listener.probe_again(now, 0);
    network.run(2000);
    assert!(network.entity_events.iter().any(|event| matches!(
        event,
        EntityEvent::InputSettled { index: 0, stream } if stream.stream_id == GROWN
    )));
}

/// An entity's AVB_INTERFACE counters, link up and down and grandmaster
/// changes, as it is given them, read by a controller.
#[test]
fn a_controller_reads_an_entitys_interface_counters() {
    let mut network = Network::new();
    let mut counters = [0; 32];
    counters[0] = 2;
    counters[1] = 1;
    counters[5] = 3;
    network
        .talker
        .set_counters(DescriptorType::AVB_INTERFACE, 0, counters);
    network.controller.discover(None);
    network.run(3000);
    let model = network.controller.model(TALKER).expect("read");
    let read = model
        .counters(DescriptorType::AVB_INTERFACE, 0)
        .expect("GET_COUNTERS answered");
    assert_eq!(read.valid, 0b10_0011);
    assert_eq!(&read.block[..6], &[2, 1, 0, 0, 0, 3]);
}

#[test]
fn a_controller_reads_an_entitys_avb_lite_status() {
    use atdecc::ClockIdentity as Clock;
    use atdecc::lite::{FallbackReason, LiteFlags, LiteStatus, PtpProfile};

    let mut network = Network::new();
    let status = LiteStatus {
        interface: 0,
        flags: LiteFlags::CAPABLE.union(LiteFlags::ACTIVE),
        fallback_reason: FallbackReason::PDELAY_UNANSWERED,
        ptp_profile: PtpProfile::AVB_LITE_PTP,
        ptp_domain: 0,
        media_vlan_id: 2,
        unicast_fanout_limit: 2,
        link_speed: 1000,
        committed_egress: 0,
        grandmaster: Clock(0),
        offset_from_grandmaster: 0,
    };
    network.talker.set_lite_status(status);
    network.controller.discover(None);
    network.run(3000);
    let model = network.controller.model(TALKER).expect("read");
    assert_eq!(model.lite_supported, Some(true));
    assert_eq!(model.lite_status(0), Some(&status));
    // The listener has no AVB Lite to report.
    let listener = network.controller.model(LISTENER).expect("read");
    assert_ne!(listener.lite_supported, Some(true));
    assert_eq!(listener.lite_status(0), None);
}

#[test]
fn a_controller_allows_escalation_with_set_lite_config() {
    use atdecc::ClockIdentity as Clock;
    use atdecc::aecp::VendorUniquePdu;
    use atdecc::lite::{
        FallbackReason, LiteConfigFlags, LiteFlags, LiteStatus, PtpProfile, encode_set_lite_config,
    };

    let mut network = Network::new();
    let status = LiteStatus {
        interface: 0,
        flags: LiteFlags::CAPABLE.union(LiteFlags::ACTIVE),
        fallback_reason: FallbackReason::ENDPOINT_TLV,
        ptp_profile: PtpProfile::AVB_LITE_PTP,
        ptp_domain: 0,
        media_vlan_id: 2,
        unicast_fanout_limit: 2,
        link_speed: 1000,
        committed_egress: 0,
        grandmaster: Clock(0),
        offset_from_grandmaster: 0,
    };
    network.talker.set_lite_status(status);
    let now = network.now;
    let controller = MacAddress([0x02, 0, 0, 0, 0, 1]);
    let set = |talker: &mut Entity, interface: u16, flags: u8| {
        let mut out = [0; 64];
        let length = encode_set_lite_config(
            TALKER,
            EntityId(0x0200_00ff_fe00_0001),
            9,
            interface,
            LiteConfigFlags(flags),
            &mut out,
        )
        .unwrap();
        talker.handle_frame(now, controller, &out[..length]);
        let (to, response) = talker.poll_transmit().expect("an answer");
        assert_eq!(to, controller);
        let response = VendorUniquePdu::decode(&response).unwrap();
        (response.header.status, response.payload.to_vec())
    };
    // Allowed: the status says so, and the daemon hears of it.
    let (status_code, payload) = set(&mut network.talker, 0, 0x01);
    assert_eq!(status_code, 0);
    assert_eq!(payload, [0x00, 0x01, 0x00, 0x00, 0x01, 0, 0, 0]);
    assert!(
        network
            .talker
            .lite_status()
            .unwrap()
            .flags
            .contains(LiteFlags::ESCALATION_ALLOWED)
    );
    assert_eq!(
        network.talker.poll_event(),
        Some(EntityEvent::LiteConfigChanged {
            escalation_allowed: true
        })
    );
    // A reserved bit, or an interface it does not have, changes nothing.
    assert_eq!(set(&mut network.talker, 0, 0x03).0, 7);
    assert_eq!(set(&mut network.talker, 1, 0x00).0, 2);
    assert!(
        network
            .talker
            .lite_status()
            .unwrap()
            .flags
            .contains(LiteFlags::ESCALATION_ALLOWED)
    );
    assert_eq!(network.talker.poll_event(), None);
}

#[test]
fn a_controller_sets_an_entitys_lite_config() {
    use atdecc::ClockIdentity as Clock;
    use atdecc::controller::Outcome;
    use atdecc::lite::{FallbackReason, LiteFlags, LiteStatus, PtpProfile};

    let mut network = Network::new();
    network.talker.set_lite_status(LiteStatus {
        interface: 0,
        flags: LiteFlags::CAPABLE.union(LiteFlags::ACTIVE),
        fallback_reason: FallbackReason::ENDPOINT_TLV,
        ptp_profile: PtpProfile::AVB_LITE_PTP,
        ptp_domain: 0,
        media_vlan_id: 2,
        unicast_fanout_limit: 2,
        link_speed: 1000,
        committed_egress: 0,
        grandmaster: Clock(0),
        offset_from_grandmaster: 0,
    });
    network.controller.discover(None);
    network.run(3000);
    let now = network.now;
    let command = network.controller.set_lite_config(now, TALKER, 0, true);
    network.run(1000);
    assert!(
        network.controller_events.iter().any(
            |event| matches!(event, Event::CommandFinished(id, Outcome::Done) if *id == command)
        )
    );
    let model = network.controller.model(TALKER).expect("read");
    assert!(
        model
            .lite_status(0)
            .unwrap()
            .flags
            .contains(LiteFlags::ESCALATION_ALLOWED)
    );
}

#[test]
fn an_entity_lists_the_profiles_it_follows() {
    use atdecc::aecp::VendorUniquePdu;
    use atdecc::profiles::{
        Profile, ProfileFlags, ProfileNumber, ProfilesResponse, encode_get_profiles,
    };

    let controller = MacAddress([0x02, 0, 0, 0, 0, 1]);
    let mut command = [0; 64];
    let length =
        encode_get_profiles(TALKER, EntityId(0x0200_00ff_fe00_0001), 9, &mut command).unwrap();
    let command = &command[..length];
    // Its payload is the last six octets: the command and the descriptor.
    let payload_at = length - 6;
    let ask = |talker: &mut Entity, command: &[u8]| {
        talker.handle_frame(Instant::ZERO, controller, command);
        let (to, response) = talker.poll_transmit().expect("an answer");
        assert_eq!(to, controller);
        response
    };

    // Told of none, it answers with an empty list.
    let mut talker = Entity::new(model(TALKER, "Talker", true), &[(STREAM, DESTINATION)]);
    let response = ask(&mut talker, command);
    let response = VendorUniquePdu::decode(&response).unwrap();
    assert_eq!(response.header.status, 0);
    assert_eq!(response.header.sequence_id, 9);
    assert_eq!(response.payload, [0, 0, 0, 0, 0, 0, 1, 4, 0, 0]);

    // Each profile once, in the order of their numbers.
    let profile = |number| Profile {
        number,
        version_major: 1,
        version_minor: 0,
        flags: ProfileFlags::TALKER.union(ProfileFlags::DRAFT),
    };
    let core = profile(ProfileNumber::AVB_CORE);
    let audio = profile(ProfileNumber::BASIC_AUDIO);
    talker.set_profiles(vec![audio, core, audio]);
    let response = ask(&mut talker, command);
    let response = VendorUniquePdu::decode(&response).unwrap();
    assert_eq!(
        response.payload,
        [0, 0, 0, 0, 0, 0, 1, 4, 2, 0, 1, 1, 0, 0x81, 4, 1, 0, 0x81]
    );
    let listed = ProfilesResponse::from_pdu(&response).unwrap();
    assert_eq!(listed.profiles().collect::<Vec<_>>(), [core, audio]);

    // Another descriptor, another command.
    for (at, value, status) in [(3, 5, 2), (5, 1, 2), (1, 1, 1)] {
        let mut other = command.to_vec();
        other[payload_at + at] = value;
        let response = ask(&mut talker, &other);
        let response = VendorUniquePdu::decode(&response).unwrap();
        assert_eq!(response.header.status, status);
        assert_eq!(response.payload, &other[payload_at..]);
    }
}

#[test]
fn the_sampling_rate_and_stream_formats_move_together() {
    use atdecc::descriptor::SamplingRate;

    // AAF, 8 channels of 32-bit, at 96 kHz: 12 samples a frame.
    const AAF_96K_8CH: StreamFormat = StreamFormat(0x0207_0220_0200_c000);
    let mut network = Network::new();
    let mut model = model(TALKER, "Talker", true);
    model.sampling_rates = vec![48_000, 96_000];
    model.outputs[0].formats = vec![AAF_48K_8CH, AAF_96K_8CH];
    let mut talker = Entity::new(model, &[(STREAM, DESTINATION)]);
    talker.start(network.now);
    network.talker = talker;
    network.controller.discover(None);
    network.run(3000);

    // The rate goes to 96 kHz, and the stream with it.
    let now = network.now;
    network.controller.set_sampling_rate(
        now,
        TALKER,
        DescriptorType::AUDIO_UNIT,
        0,
        SamplingRate(96_000),
    );
    network.run(1000);
    assert_eq!(network.talker.model().current_sampling_rate, 96_000);
    assert_eq!(
        network.talker.model().outputs[0].current_format,
        AAF_96K_8CH
    );
    assert!(
        network
            .entity_events
            .contains(&EntityEvent::StreamFormatChanged {
                descriptor_type: DescriptorType::STREAM_OUTPUT,
                index: 0,
                format: AAF_96K_8CH,
            })
    );

    // A stream format at 48 kHz brings the rate back.
    let now = network.now;
    network.controller.set_stream_format(
        now,
        TALKER,
        DescriptorType::STREAM_OUTPUT,
        0,
        AAF_48K_8CH,
    );
    network.run(1000);
    assert_eq!(network.talker.model().current_sampling_rate, 48_000);
    assert!(
        network
            .entity_events
            .contains(&EntityEvent::SamplingRateChanged(48_000))
    );
    // The controller hears both, unsolicited or in answers.
    let read = network.controller.model(TALKER).unwrap();
    assert_eq!(
        read.audio_units()
            .next()
            .map(|unit| unit.current_sampling_rate.0),
        Some(48_000)
    );
    assert_eq!(
        read.streams(false)
            .next()
            .map(|stream| stream.current_format),
        Some(AAF_48K_8CH)
    );
}

/// A streaming output keeps its format and max transit time, as Milan has
/// it (5.4.2.7, 5.4.2.30), and takes either once no listener is ready.
#[test]
fn a_streaming_output_keeps_its_format() {
    // AAF, 8 channels of 32-bit at 48 kHz, class B.
    const CLASS_B_48K_8CH: StreamFormat = StreamFormat(0x0205_0220_0200_c000);
    let mut network = Network::new();
    let mut model = model(TALKER, "Talker", true);
    model.outputs[0].formats = vec![AAF_48K_8CH, CLASS_B_48K_8CH];
    let mut talker = Entity::new(model, &[(STREAM, DESTINATION)]);
    talker.start(network.now);
    network.talker = talker;
    network.controller.discover(None);
    network.run(3000);
    let streaming = OutputReservation {
        ready_listeners: 1,
        registering: true,
    };
    network.talker.set_output_reservation(0, streaming);
    let set = |network: &mut Network, format: StreamFormat| {
        let now = network.now;
        network
            .controller
            .set_stream_format(now, TALKER, DescriptorType::STREAM_OUTPUT, 0, format);
        network.run(1000);
        network.talker.model().outputs[0].current_format
    };
    assert_eq!(set(&mut network, CLASS_B_48K_8CH), AAF_48K_8CH, "streaming");
    let now = network.now;
    network
        .controller
        .set_max_transit_time(now, TALKER, 0, 5_000_000);
    network.run(1000);
    assert_eq!(network.talker.max_transit_time(0), Some(2_000_000));
    network.talker.set_output_reservation(
        0,
        OutputReservation {
            ready_listeners: 0,
            ..streaming
        },
    );
    assert_eq!(set(&mut network, CLASS_B_48K_8CH), CLASS_B_48K_8CH);
}

/// A bound input keeps its format, as Milan has it (5.4.2.7).
#[test]
fn a_bound_input_keeps_its_format() {
    const AAF_48K_2CH: StreamFormat = StreamFormat(0x0205_0220_0080_6000);
    let mut network = Network::new();
    let mut model = model(LISTENER, "Listener", false);
    model.inputs[0].formats = vec![AAF_48K_8CH, AAF_48K_2CH];
    let mut listener = Entity::new(model, &[]);
    listener.start(network.now);
    network.listener = listener;
    network.controller.discover(None);
    network.run(3000);
    let now = network.now;
    network.controller.connect(now, (TALKER, 0), (LISTENER, 0));
    network.run(1000);
    let now = network.now;
    network.controller.set_stream_format(
        now,
        LISTENER,
        DescriptorType::STREAM_INPUT,
        0,
        AAF_48K_2CH,
    );
    network.run(1000);
    assert_eq!(
        network.listener.model().inputs[0].current_format,
        AAF_48K_8CH
    );
}

/// A stream offering an up-to format takes that format adapted to fewer
/// or exactly its channels, as controllers set it to a talker's, keeps it
/// adapted as the rate moves, and refuses what no format admits.
#[test]
fn an_up_to_format_takes_its_adaptations() {
    use atdecc::descriptor::SamplingRate;

    // AM824, non-blocking, up to 8 channels, at 48 and 96 kHz.
    const UP_TO_48K: StreamFormat = StreamFormat(0x00a0_0208_6000_0800);
    const UP_TO_96K: StreamFormat = StreamFormat(0x00a0_0408_6000_0800);
    const EXACT_48K: StreamFormat = StreamFormat(0x00a0_0208_4000_0800);
    const EXACT_96K: StreamFormat = StreamFormat(0x00a0_0408_4000_0800);
    let mut network = Network::new();
    let mut model = model(TALKER, "Talker", true);
    model.sampling_rates = vec![48_000, 96_000];
    model.outputs[0].formats = vec![UP_TO_48K, UP_TO_96K];
    model.outputs[0].current_format = UP_TO_48K;
    let mut talker = Entity::new(model, &[(STREAM, DESTINATION)]);
    talker.start(network.now);
    network.talker = talker;
    network.controller.discover(None);
    network.run(3000);

    let now = network.now;
    network
        .controller
        .set_stream_format(now, TALKER, DescriptorType::STREAM_OUTPUT, 0, EXACT_48K);
    network.run(1000);
    assert_eq!(network.talker.model().outputs[0].current_format, EXACT_48K);
    assert!(
        network
            .entity_events
            .contains(&EntityEvent::StreamFormatChanged {
                descriptor_type: DescriptorType::STREAM_OUTPUT,
                index: 0,
                format: EXACT_48K,
            })
    );
    let read = network.controller.model(TALKER).unwrap();
    let current = read
        .streams(false)
        .next()
        .map(|stream| stream.current_format);
    assert_eq!(current, Some(EXACT_48K));
    assert_eq!(EXACT_48K.channels(), Some(8));

    // A new rate keeps it adapted.
    let now = network.now;
    network.controller.set_sampling_rate(
        now,
        TALKER,
        DescriptorType::AUDIO_UNIT,
        0,
        SamplingRate(96_000),
    );
    network.run(1000);
    assert_eq!(network.talker.model().outputs[0].current_format, EXACT_96K);

    // More channels than the format offers stay refused.
    let now = network.now;
    network.controller.set_stream_format(
        now,
        TALKER,
        DescriptorType::STREAM_OUTPUT,
        0,
        StreamFormat(0x00a0_0410_4000_1000),
    );
    network.run(1000);
    assert_eq!(network.talker.model().outputs[0].current_format, EXACT_96K);
}

/// A stream whose channels take more than a frame at the new rate moves
/// to its packing of the most channels that fit there.
#[test]
fn a_new_rate_too_fast_for_a_streams_channels_takes_fewer() {
    use atdecc::descriptor::SamplingRate;

    // AAF of 32-bit at 48 kHz, 16 channels; at 192 kHz, 24 samples a
    // frame, 8 and 2 channels.
    const AAF_48K_16CH: StreamFormat = StreamFormat(0x0205_0220_0400_6000);
    const AAF_192K_8CH: StreamFormat = StreamFormat(0x0209_0220_0201_8000);
    const AAF_192K_2CH: StreamFormat = StreamFormat(0x0209_0220_0081_8000);
    let mut network = Network::new();
    let mut model = model(TALKER, "Talker", true);
    model.sampling_rates = vec![48_000, 192_000];
    model.outputs[0].formats = vec![AAF_48K_16CH, AAF_192K_2CH, AAF_192K_8CH];
    model.outputs[0].current_format = AAF_48K_16CH;
    let mut talker = Entity::new(model, &[(STREAM, DESTINATION)]);
    talker.start(network.now);
    network.talker = talker;
    network.controller.discover(None);
    network.run(3000);

    let now = network.now;
    network.controller.set_sampling_rate(
        now,
        TALKER,
        DescriptorType::AUDIO_UNIT,
        0,
        SamplingRate(192_000),
    );
    network.run(1000);
    assert_eq!(network.talker.model().current_sampling_rate, 192_000);
    assert_eq!(
        network.talker.model().outputs[0].current_format,
        AAF_192K_8CH
    );
}

/// A media clock output, CRF, has no stream port, clusters or map: the
/// audio output after it has the one port, mapped to its own stream, and
/// a new rate moves the audio alone.
#[test]
fn a_media_clock_stream_has_no_port_and_keeps_its_rate() {
    use atdecc::adp::TalkerCapabilities;
    use atdecc::descriptor::SamplingRate;

    const CRF_48K: StreamFormat = StreamFormat(0x0410_6001_0000_bb80);
    const AAF_96K_8CH: StreamFormat = StreamFormat(0x0207_0220_0200_c000);
    let mut network = Network::new();
    let mut model = model(TALKER, "Talker", true);
    model.sampling_rates = vec![48_000, 96_000];
    model.outputs[0].formats = vec![AAF_48K_8CH, AAF_96K_8CH];
    model.outputs.insert(
        0,
        StreamModel {
            name: "Media Clock Out 1".into(),
            formats: vec![CRF_48K],
            current_format: CRF_48K,
            channels: 0,
            unit: 0,
        },
    );
    let clock_stream = StreamId(0x9c6b_0030_9a2b_0001);
    let mut talker = Entity::new(model, &[(clock_stream, DESTINATION), (STREAM, DESTINATION)]);
    talker.start(network.now);
    network.talker = talker;
    network.controller.discover(None);
    network.run(3000);

    let read = network.controller.model(TALKER).expect("read");
    assert_eq!(read.state, EnumerationState::Complete);
    assert_eq!(read.streams(false).count(), 2);
    // It advertises both kinds it sends.
    let advertised = network.controller.entity(TALKER).expect("discovered");
    assert_eq!(
        advertised.adp.talker_capabilities,
        TalkerCapabilities::IMPLEMENTED
            | TalkerCapabilities::AUDIO_SOURCE
            | TalkerCapabilities::MEDIA_CLOCK_SOURCE
    );
    let ports: Vec<_> = read.stream_ports(false).collect();
    assert_eq!(ports.len(), 1, "the audio output's alone");
    let streams: Vec<u16> = read
        .static_mappings(&ports[0])
        .map(|mapping| mapping.stream_index)
        .collect();
    assert_eq!(streams, [1; 8]);

    let now = network.now;
    network.controller.set_sampling_rate(
        now,
        TALKER,
        DescriptorType::AUDIO_UNIT,
        0,
        SamplingRate(96_000),
    );
    network.run(1000);
    let outputs = &network.talker.model().outputs;
    assert_eq!(
        (outputs[0].current_format, outputs[1].current_format),
        (CRF_48K, AAF_96K_8CH)
    );
}

/// A listener whose media clock input is a clock source: the controller
/// reads it as one, after the internal clock, flagged on its input alone,
/// and picking it tells the entity.
#[test]
fn a_media_clock_input_is_a_clock_source() {
    use atdecc::adp::ListenerCapabilities;
    use atdecc::descriptor::{ClockSourceType, StreamFlags};

    const CRF_48K: StreamFormat = StreamFormat(0x0410_6001_0000_bb80);
    let mut network = Network::new();
    let mut model = model(LISTENER, "Listener", false);
    model.inputs.push(StreamModel {
        name: "Media Clock In 1".into(),
        formats: vec![CRF_48K],
        current_format: CRF_48K,
        channels: 0,
        unit: 0,
    });
    model.clock_source_inputs = vec![1];
    let mut listener = Entity::new(model, &[]);
    listener.start(network.now);
    network.listener = listener;
    network.controller.discover(None);
    network.run(3000);

    let advertised = network.controller.entity(LISTENER).expect("discovered");
    assert_eq!(
        advertised.adp.listener_capabilities,
        ListenerCapabilities::IMPLEMENTED
            | ListenerCapabilities::AUDIO_SINK
            | ListenerCapabilities::MEDIA_CLOCK_SINK
    );
    let read = network.controller.model(LISTENER).expect("read");
    let sources: Vec<(String, ClockSourceType, DescriptorType, u16)> = read
        .clock_sources()
        .map(|source| {
            (
                source.object_name.to_owned(),
                source.clock_source_type,
                source.location_type,
                source.location_index,
            )
        })
        .collect();
    assert_eq!(sources.len(), 2);
    assert_eq!(sources[0].1, ClockSourceType::INTERNAL);
    assert_eq!(
        sources[1],
        (
            "Media Clock In 1".to_owned(),
            ClockSourceType::INPUT_STREAM,
            DescriptorType::STREAM_INPUT,
            1
        )
    );
    let synced: Vec<bool> = read
        .streams(true)
        .map(|stream| stream.stream_flags.contains(StreamFlags::CLOCK_SYNC_SOURCE))
        .collect();
    assert_eq!(synced, [false, true]);

    let now = network.now;
    network.controller.set_clock_source(now, LISTENER, 0, 1);
    network.run(500);
    assert!(
        network
            .entity_events
            .contains(&EntityEvent::ClockSourceChanged(1))
    );
    assert_eq!(network.listener.model().clock_source, 1);
}

/// A listener with a video input beside its audio one: it says it takes
/// both kinds, the video input has no audio port, and a controller reads
/// the compressed video formats it offers.
#[test]
fn a_video_input_takes_video_and_has_no_audio_port() {
    use atdecc::adp::ListenerCapabilities;

    const H264: StreamFormat = StreamFormat(0x0302_0100_0000_0000);
    const MJPEG_640_480: StreamFormat = StreamFormat(0x0302_0080_0001_503c);
    let mut network = Network::new();
    let mut model = model(LISTENER, "Listener", false);
    model.inputs.push(StreamModel {
        name: "Video".into(),
        formats: vec![H264, MJPEG_640_480],
        current_format: H264,
        channels: 0,
        unit: 0,
    });
    let mut listener = Entity::new(model, &[]);
    listener.start(network.now);
    network.listener = listener;
    network.controller.discover(None);
    network.run(3000);

    let advertised = network.controller.entity(LISTENER).expect("discovered");
    assert_eq!(
        advertised.adp.listener_capabilities,
        ListenerCapabilities::IMPLEMENTED
            | ListenerCapabilities::AUDIO_SINK
            | ListenerCapabilities::VIDEO_SINK
    );
    let read = network.controller.model(LISTENER).expect("read");
    assert_eq!(read.state, EnumerationState::Complete);
    let ports: Vec<_> = read.stream_ports(true).collect();
    assert_eq!(ports.len(), 1, "the audio input's alone");
    let video = read.streams(true).nth(1).expect("the video input");
    assert_eq!(video.object_name, "Video");
    assert_eq!(video.current_format, H264);
    assert_eq!(video.formats().collect::<Vec<_>>(), [H264, MJPEG_640_480]);
}

/// Sends `entity` an AEM command from the first controller and takes its answer: status and payload.
fn ask(
    entity: &mut Entity,
    command_type: atdecc::aecp::AemCommandType,
    payload: &[u8],
) -> (AemStatus, Vec<u8>) {
    let command = atdecc::aecp::AemPdu {
        header: AecpHeader {
            message_type: AecpMessageType::AEM_COMMAND,
            status: 0,
            target_entity_id: TALKER,
            controller_entity_id: EntityId(0x0200_00ff_fe00_0001),
            sequence_id: 7,
        },
        unsolicited: false,
        controller_request: false,
        command_type,
        payload,
    };
    let mut out = [0; 1500];
    let length = command.encode(&mut out).unwrap();
    entity.handle_frame(Instant::ZERO, CONTROLLER_MAC, &out[..length]);
    let (_, bytes) = entity.poll_transmit().expect("an answer");
    let response = atdecc::aecp::AemPdu::decode(&bytes).unwrap();
    (response.status(), response.payload.to_vec())
}

/// A video output carrying MJPEG and H.264 has a VIDEO_UNIT, a stream port after the audio one, a cluster for each codec, and GET_VIDEO_MAP naming the one in use.
#[test]
fn a_video_output_is_described_by_its_clusters() {
    use atdecc::aecp::AemCommandType;
    use atdecc::entity::{VideoCluster, VideoClusterFormat};

    const H264: StreamFormat = StreamFormat(0x0302_0100_0000_0000);
    const MJPEG_720P: StreamFormat = StreamFormat(0x0302_0080_0001_a05a);
    let mut model = model(TALKER, "Talker", true);
    model.outputs.push(StreamModel {
        name: "Camera".into(),
        formats: vec![MJPEG_720P, H264],
        current_format: MJPEG_720P,
        channels: 0,
        unit: 0,
    });
    let mut talker = Entity::new(
        model,
        &[
            (StreamId(1), MacAddress([0x91, 0xe0, 0xf0, 0, 0, 1])),
            (StreamId(2), MacAddress([0x91, 0xe0, 0xf0, 0, 0, 2])),
        ],
    );
    let mjpeg = VideoCluster::new(
        VideoClusterFormat::MJPEG,
        vec![(1280, 720)],
        vec![30],
        40_000_000,
    );
    let h264 = VideoCluster::new(
        VideoClusterFormat::H264,
        vec![(1920, 1080), (1280, 720)],
        vec![30],
        60_000_000,
    );
    talker.set_video_clusters(false, 1, vec![mjpeg, h264]);
    let read = |talker: &mut Entity, kind: DescriptorType, index: u16| {
        let mut payload = vec![0, 0, 0, 0];
        payload.extend_from_slice(&kind.0.to_be_bytes());
        payload.extend_from_slice(&index.to_be_bytes());
        let (status, answer) = ask(talker, AemCommandType::READ_DESCRIPTOR, &payload);
        (
            status,
            answer.get(4..).map(<[u8]>::to_vec).unwrap_or_default(),
        )
    };
    let u16_at = |octets: &[u8], at: usize| u16::from_be_bytes([octets[at], octets[at + 1]]);
    let (status, configuration) = read(&mut talker, DescriptorType::CONFIGURATION, 0);
    assert_eq!(status, AemStatus::SUCCESS);
    assert_eq!(
        (
            u16_at(&configuration, 74 + 4),
            u16_at(&configuration, 76 + 4)
        ),
        (DescriptorType::VIDEO_UNIT.0, 1)
    );
    let (_, unit) = read(&mut talker, DescriptorType::VIDEO_UNIT, 0);
    // No input ports; one output port, after the audio output's.
    assert_eq!(
        (u16_at(&unit, 72), u16_at(&unit, 76), u16_at(&unit, 78)),
        (0, 1, 1)
    );
    let (status, port) = read(&mut talker, DescriptorType::STREAM_PORT_OUTPUT, 1);
    assert_eq!(status, AemStatus::SUCCESS);
    // Two clusters from 0, no map.
    assert_eq!(
        (u16_at(&port, 12), u16_at(&port, 14), u16_at(&port, 16)),
        (2, 0, 0)
    );
    let (status, cluster) = read(&mut talker, DescriptorType::VIDEO_CLUSTER, 1);
    assert_eq!(status, AemStatus::SUCCESS);
    assert_eq!(cluster[84], 0x05);
    assert_eq!(
        read(&mut talker, DescriptorType::VIDEO_CLUSTER, 2).0,
        AemStatus::NO_SUCH_DESCRIPTOR
    );
    assert_eq!(
        read(&mut talker, DescriptorType::VIDEO_MAP, 0).0,
        AemStatus::NO_SUCH_DESCRIPTOR
    );

    let cluster_1 = [0x00, 0x15, 0, 1];
    let (status, rate) = ask(&mut talker, AemCommandType::GET_SAMPLING_RATE, &cluster_1);
    assert_eq!(
        (status, &rate[4..8]),
        (AemStatus::SUCCESS, &30u32.to_be_bytes()[..])
    );
    // A SET without its rate is refused, not read past its end.
    for length in 4..8 {
        let mut set = cluster_1.to_vec();
        set.resize(length, 0);
        let (status, rate) = ask(&mut talker, AemCommandType::SET_SAMPLING_RATE, &set);
        assert_eq!(
            (status, &rate[4..8]),
            (AemStatus::BAD_ARGUMENTS, &30u32.to_be_bytes()[..])
        );
    }
    let (status, format) = ask(&mut talker, AemCommandType::GET_VIDEO_FORMAT, &cluster_1);
    assert_eq!(status, AemStatus::SUCCESS);
    assert_eq!(
        &format[4..],
        &[0, 0, 0, 0, 1, 1, 0x01, 0x03, 0x07, 0x80, 0x04, 0x38]
    );
    // H.264 at 720p, as a controller sets it.
    let mut set = cluster_1.to_vec();
    set.extend_from_slice(&[0, 0, 0, 0, 1, 1, 0x01, 0x03, 0x05, 0x00, 0x02, 0xd0]);
    let (status, format) = ask(&mut talker, AemCommandType::SET_VIDEO_FORMAT, &set);
    assert_eq!(
        (status, &format[12..]),
        (AemStatus::SUCCESS, &[0x05, 0x00, 0x02, 0xd0][..])
    );
    let change = talker.take_video_change().expect("the change");
    assert_eq!(
        (change.stream, change.format, change.size),
        (1, VideoClusterFormat::H264, (1280, 720))
    );
    assert_eq!(talker.video_clusters(false, 1)[1].current_size, (1280, 720));
    // A size it does not offer.
    set[12..].copy_from_slice(&[0x02, 0x80, 0x01, 0xe0]);
    assert_eq!(
        ask(&mut talker, AemCommandType::SET_VIDEO_FORMAT, &set).0,
        AemStatus::BAD_ARGUMENTS
    );
    // The map names MJPEG's cluster, the current format's.
    let (status, map) = ask(
        &mut talker,
        AemCommandType::GET_VIDEO_MAP,
        &[0x00, 0x0f, 0, 1, 0, 0, 0, 0],
    );
    assert_eq!(status, AemStatus::SUCCESS);
    assert_eq!(&map[6..], &[0, 1, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    // The audio output's port is still the audio one.
    assert_eq!(
        ask(
            &mut talker,
            AemCommandType::GET_VIDEO_MAP,
            &[0x00, 0x0f, 0, 0, 0, 0, 0, 0]
        )
        .0,
        AemStatus::NO_SUCH_DESCRIPTOR
    );
}

fn camera() -> Network {
    use atdecc::entity::{VideoCluster, VideoClusterFormat};

    const H264: StreamFormat = StreamFormat(0x0302_0100_0000_0000);
    const MJPEG_720P: StreamFormat = StreamFormat(0x0302_0080_0001_a05a);
    let mut model = model(TALKER, "Camera", true);
    model.outputs.push(StreamModel {
        name: "Video".into(),
        formats: vec![H264, MJPEG_720P],
        current_format: H264,
        channels: 0,
        unit: 0,
    });
    let streams = [
        (STREAM, DESTINATION),
        (StreamId(2), MacAddress([0x91, 0xe0, 0xf0, 0, 0, 2])),
    ];
    let mut talker = Entity::new(model, &streams);
    let cluster = |format, sizes| VideoCluster::new(format, sizes, vec![30], 40_000_000);
    talker.set_video_clusters(
        false,
        1,
        vec![
            cluster(VideoClusterFormat::MJPEG, vec![(1280, 720)]),
            cluster(VideoClusterFormat::H264, vec![(1920, 1080), (1280, 720)]),
        ],
    );
    talker.start(Instant::ZERO);
    Network {
        talker,
        ..Network::new()
    }
}

#[test]
fn a_controller_sets_an_h264_picture_size() {
    let mut network = camera();
    network.run(3000);
    let model = network.controller.model(TALKER).unwrap();
    assert_eq!(
        (model.state, model.failed_reads),
        (EnumerationState::Complete, 0)
    );
    let audio: Vec<u16> = model.stream_ports(false).map(|port| port.index).collect();
    let video: Vec<u16> = model
        .video_stream_ports(false)
        .map(|port| port.index)
        .collect();
    assert_eq!((audio, video), (vec![0], vec![1]));
    assert!(model.h264_cluster(false, 0).is_none());
    let cluster = model.h264_cluster(false, 1).unwrap();
    assert_eq!(cluster.current_frame_size, (1920, 1080));
    let sizes: Vec<(u16, u16)> = cluster.frame_sizes().collect();
    assert_eq!(sizes, [(1920, 1080), (1280, 720)]);
    let index = cluster.index;

    let set = |network: &mut Network, cluster, size| {
        let now = network.now;
        let command = network
            .controller
            .set_frame_size(now, TALKER, cluster, size);
        network.run(100);
        let outcome = network
            .controller_events
            .iter()
            .find_map(|event| match event {
                Event::CommandFinished(finished, outcome) if *finished == command => Some(*outcome),
                _ => None,
            });
        let shown = network
            .controller
            .model(TALKER)
            .and_then(|model| model.h264_cluster(false, 1))
            .map(|cluster| cluster.current_frame_size);
        (outcome, shown)
    };
    assert_eq!(
        set(&mut network, index, (1280, 720)),
        (Some(Outcome::Done), Some((1280, 720)))
    );
    let change = network.talker.take_video_change().unwrap();
    assert_eq!((change.stream, change.size), (1, (1280, 720)));
    assert_eq!(
        set(&mut network, index, (640, 480)),
        (
            Some(Outcome::Refused(Refusal::Aem(AemStatus::BAD_ARGUMENTS))),
            Some((1280, 720))
        )
    );
    assert_eq!(
        set(&mut network, 9, (1280, 720)).0,
        Some(Outcome::NotPossible)
    );
}

#[test]
fn a_model_kept_without_its_video_clusters_is_read_in_full() {
    let mut network = camera();
    network.run(3000);
    let full = network.controller.static_model(TALKER).unwrap();
    let mut without = full.clone();
    without
        .descriptors
        .retain(|(descriptor_type, _, _)| *descriptor_type != DescriptorType::VIDEO_UNIT);
    for (kept, from_cache) in [(full, true), (without, false)] {
        let mut network = camera();
        network.controller.remember_model(kept);
        network.run(3000);
        let model = network.controller.model(TALKER).unwrap();
        assert_eq!(model.from_cache, from_cache);
        assert!(model.h264_cluster(false, 1).is_some());
    }
}

/// A video output's max transit time is class B's 50 ms unless set, as it starts, when a controller asks for the default, and when restored as the default (Basic Video §4).
#[test]
fn a_video_outputs_default_transit_is_50_ms() {
    use atdecc::aecp::AemCommandType;

    const MJPEG_720P: StreamFormat = StreamFormat(0x0302_0080_0001_a05a);
    let mut model = model(TALKER, "Talker", true);
    model.outputs.push(StreamModel {
        name: "Camera".into(),
        formats: vec![MJPEG_720P],
        current_format: MJPEG_720P,
        channels: 0,
        unit: 0,
    });
    let mut talker = Entity::new(
        model,
        &[
            (StreamId(1), MacAddress([0x91, 0xe0, 0xf0, 0, 0, 1])),
            (StreamId(2), MacAddress([0x91, 0xe0, 0xf0, 0, 0, 2])),
        ],
    );
    talker.start(Instant::ZERO);
    while talker.poll_transmit().is_some() {}
    assert_eq!(talker.max_transit_time(1), Some(50_000_000));
    assert!(talker.max_transit_time_is_default(1));
    assert_eq!(
        talker.max_transit_time(0),
        Some(2_000_000),
        "the audio output's"
    );
    let set = |nanoseconds: u64| {
        let mut payload = vec![0x00, 0x06, 0, 1];
        payload.extend_from_slice(&nanoseconds.to_be_bytes());
        payload
    };
    let (status, _) = ask(
        &mut talker,
        AemCommandType::SET_MAX_TRANSIT_TIME,
        &set(20_000_000),
    );
    assert_eq!(status, AemStatus::SUCCESS);
    assert!(!talker.max_transit_time_is_default(1));
    let (status, answer) = ask(&mut talker, AemCommandType::SET_MAX_TRANSIT_TIME, &set(0));
    assert_eq!(
        (status, &answer[4..12]),
        (AemStatus::SUCCESS, &50_000_000u64.to_be_bytes()[..])
    );
    talker.restore_max_transit_time(1, 20_000_000);
    talker.restore_max_transit_time(1, 0);
    assert_eq!(talker.max_transit_time(1), Some(50_000_000));
}

/// A talker whose streams change takes over from itself: the controller
/// reads its new model without it ever going offline or restarting.
#[test]
fn a_talker_taking_over_from_itself_is_read_again_in_place() {
    let mut network = Network::new();
    network.controller.discover(None);
    network.run(3000);
    assert_eq!(
        network
            .controller
            .model(TALKER)
            .unwrap()
            .streams(false)
            .count(),
        1
    );
    network.controller_events.clear();

    let mut model = model(TALKER, "Talker", true);
    model.entity_model_id = EntityModelId(0x8c1f_6436_c0f3_59f0);
    model.outputs.push(stream("Host out 2"));
    let second = StreamId(0x9c6b_0030_9a2b_0001);
    let mut talker = Entity::new(model, &[(STREAM, DESTINATION), (second, DESTINATION)]);
    talker.take_over(network.now, &network.talker);
    talker.start(network.now);
    network.talker = talker;
    network.run(2000);

    let events = &network.controller_events;
    assert!(
        !events
            .iter()
            .any(|event| matches!(event, Event::EntityOffline(..) | Event::EntityRestarted(_))),
        "{events:?}"
    );
    assert!(events.contains(&Event::EntityChanged(TALKER)), "{events:?}");
    let read = network.controller.model(TALKER).unwrap();
    assert_eq!(read.state, EnumerationState::Complete);
    assert_eq!(read.streams(false).count(), 2);
}

/// An entity's input bound to its own output probes its own talker and
/// finds its stream, when its frames come back to it, as the daemon hands
/// them.
#[test]
fn an_input_bound_to_its_own_output_settles() {
    let mut network = Network::new();
    let mut model = model(TALKER, "Talker", true);
    model.inputs.push(stream("Host in"));
    model.clock_source_inputs = vec![0];
    let mut talker = Entity::new(model, &[(STREAM, DESTINATION)]);
    talker.start(network.now);
    network.talker = talker;
    network.controller.discover(None);
    network.run(3000);
    let now = network.now;
    let bind = network.controller.connect(now, (TALKER, 0), (TALKER, 0));
    network.run(1000);
    assert!(
        network
            .controller_events
            .contains(&Event::CommandFinished(bind, Outcome::Done)),
        "{:?}",
        network.controller_events
    );
    let settled = network.entity_events.iter().find_map(|event| match event {
        EntityEvent::InputSettled { index: 0, stream } => Some(*stream),
        _ => None,
    });
    assert_eq!(
        settled.map(|stream| (stream.stream_id, stream.destination)),
        Some((STREAM, DESTINATION))
    );
}

/// A listener hearing its own probe, as entities that hear their own
/// frames do, leaves it to the talker it names to answer.
#[test]
fn a_listener_does_not_answer_its_own_probe() {
    use atdecc::acmp::{AcmpMessageType, Acmpdu};

    let mut listener = Entity::new(model(LISTENER, "Listener", false), &[]);
    let now = Instant::ZERO;
    listener.start(now);
    let bind = Acmpdu::command(
        AcmpMessageType::BIND_RX_COMMAND,
        EntityId(0x0200_00ff_fe00_0001),
        (TALKER, 0),
        (LISTENER, 0),
        1,
    );
    let mut out = [0; 128];
    let length = bind.encode(&mut out).unwrap();
    listener.handle_frame(now, CONTROLLER_MAC, &out[..length]);
    listener.handle_timeout(now);
    let probe = std::iter::from_fn(|| listener.poll_transmit())
        .filter_map(|(_, bytes)| Acmpdu::decode(&bytes).ok())
        .find(|acmpdu| acmpdu.message_type == AcmpMessageType::PROBE_TX_COMMAND)
        .expect("the probe");
    let length = probe.encode(&mut out).unwrap();
    listener.handle_frame(now, HOST_MAC, &out[..length]);
    let answers: Vec<Acmpdu> = std::iter::from_fn(|| listener.poll_transmit())
        .filter_map(|(_, bytes)| Acmpdu::decode(&bytes).ok())
        .collect();
    assert!(answers.is_empty(), "{answers:?}");
}

/// A listener's input port has dynamic mappings, one to one at first: a
/// controller reads them, moves a channel to another cluster, and is
/// refused one that maps a cluster twice.
#[test]
fn a_listener_maps_its_inputs_dynamically() {
    use atdecc::aem::AudioMapping;

    let mut network = Network::new();
    network.controller.discover(None);
    network.run(3000);
    let port = (DescriptorType::STREAM_PORT_INPUT, 0);
    let read = |network: &Network| -> Vec<(u16, u16)> {
        network
            .controller
            .model(LISTENER)
            .and_then(|model| model.dynamic_mappings(port.0, port.1))
            .map(|mappings| {
                mappings
                    .map(|mapping| (mapping.stream_channel, mapping.cluster_offset))
                    .collect()
            })
            .unwrap_or_default()
    };
    assert_eq!(
        read(&network),
        (0..8).map(|channel| (channel, channel)).collect::<Vec<_>>()
    );
    let mapping = |stream_channel, cluster_offset| AudioMapping {
        stream_index: 0,
        stream_channel,
        cluster_offset,
        cluster_channel: 0,
    };
    // Channel 0 to cluster 7, which first lets go of channel 7.
    let now = network.now;
    network
        .controller
        .remove_audio_mappings(now, LISTENER, port, &[mapping(7, 7)]);
    network.run(500);
    let now = network.now;
    let added = network
        .controller
        .add_audio_mappings(now, LISTENER, port, &[mapping(0, 7)]);
    network.run(500);
    assert!(
        network
            .controller_events
            .contains(&Event::CommandFinished(added, Outcome::Done))
    );
    let mut expected: Vec<(u16, u16)> = (0..7).map(|channel| (channel, channel)).collect();
    expected.push((0, 7));
    expected.sort_by_key(|&(channel, cluster)| (channel, cluster));
    let mut got = read(&network);
    got.sort_by_key(|&(channel, cluster)| (channel, cluster));
    assert_eq!(got, expected);
    assert_eq!(
        network
            .entity_events
            .iter()
            .filter(|event| matches!(event, EntityEvent::MappingsChanged { index: 0 }))
            .count(),
        2
    );
    assert_eq!(network.listener.input_mappings(0).map(<[_]>::len), Some(8));
    // Cluster 1 takes channel 1 already.
    let now = network.now;
    let refused = network
        .controller
        .add_audio_mappings(now, LISTENER, port, &[mapping(2, 1)]);
    network.run(500);
    assert!(network.controller_events.iter().any(|event| matches!(
        event,
        Event::CommandFinished(command, Outcome::Refused(_)) if *command == refused
    )));
}

/// A listener whose streams changed carries an input that runs on into
/// the entity taking over: its binding and the stream its probe found,
/// so it listens on without probing again.
#[test]
fn a_kept_input_carries_its_binding_and_stream() {
    let mut network = Network::new();
    network.controller.discover(None);
    network.run(3000);
    let now = network.now;
    network.controller.connect(now, (TALKER, 0), (LISTENER, 0));
    network.run(1000);
    let found = network.listener.input_stream(0).expect("settled");

    let mut model = model(LISTENER, "Listener", false);
    model.entity_model_id = EntityModelId(0x8c1f_6436_c0f3_59f0);
    model.inputs.push(stream("Host in 2"));
    let mut listener = Entity::new(model, &[]);
    listener.take_over(network.now, &network.listener);
    listener.carry_streams(&network.listener, &[], &[0]);
    assert_eq!(listener.input_stream(0), Some(found));
    assert_eq!(
        listener.input_binding(0).map(|binding| binding.talker),
        Some(TALKER)
    );
    assert_eq!(listener.input_binding(1), None);
}

/// A stream output's SR class follows its format: class B's own, a frame
/// each 250 µs, sends it in class B, as its stream info says, and its
/// max transit time follows from one class's default to the other's,
/// telling the controller; one a controller set stays.
#[test]
fn an_outputs_class_follows_its_format() {
    use atdecc::aem::StreamInfoFlags;
    use atdecc::descriptor::StreamFlags;

    // AAF, 8 channels of 32-bit at 48 kHz: 12 samples a frame, class B's.
    const CLASS_B_48K_8CH: StreamFormat = StreamFormat(0x0205_0220_0200_c000);
    let mut network = Network::new();
    let mut model = model(TALKER, "Talker", true);
    model.outputs[0].formats = vec![CLASS_B_48K_8CH, AAF_48K_8CH];
    model.outputs[0].current_format = CLASS_B_48K_8CH;
    let mut talker = Entity::new(model, &[(STREAM, DESTINATION)]);
    talker.start(network.now);
    network.talker = talker;
    network.controller.discover(None);
    network.run(3000);
    let read = network.controller.model(TALKER).unwrap();
    let output = read.streams(false).next().unwrap();
    assert_eq!(
        output.stream_flags,
        StreamFlags::CLASS_A | StreamFlags::CLASS_B
    );
    let info = read.stream_info(DescriptorType::STREAM_OUTPUT, 0).unwrap();
    assert!(info.flags.contains(StreamInfoFlags::CLASS_B));
    assert_eq!(network.talker.max_transit_time(0), Some(12_000_000));

    // Class A's format takes it to class A, and class A's default.
    let now = network.now;
    network.controller.set_stream_format(
        now,
        TALKER,
        DescriptorType::STREAM_OUTPUT,
        0,
        AAF_48K_8CH,
    );
    network.run(1000);
    assert!(!network.talker.model().outputs[0].class_b());
    assert_eq!(network.talker.max_transit_time(0), Some(2_000_000));
    assert!(network.talker.max_transit_time_is_default(0));
    assert!(
        network
            .entity_events
            .contains(&EntityEvent::MaxTransitTimeChanged {
                index: 0,
                nanoseconds: 2_000_000,
            })
    );
    let read = network.controller.model(TALKER).unwrap();
    assert_eq!(read.max_transit_time(0), Some(2_000_000));

    // A max transit time a controller set stays through the next change.
    let now = network.now;
    network
        .controller
        .set_max_transit_time(now, TALKER, 0, 5_000_000);
    network.run(1000);
    let now = network.now;
    network.controller.set_stream_format(
        now,
        TALKER,
        DescriptorType::STREAM_OUTPUT,
        0,
        CLASS_B_48K_8CH,
    );
    network.run(1000);
    assert!(network.talker.model().outputs[0].class_b());
    assert_eq!(network.talker.max_transit_time(0), Some(5_000_000));
}

/// Asks `entity` for its memory with one Address Access TLV: the status,
/// and the octets the response's TLV carries.
fn address_access(entity: &mut Entity, tlv: AaTlv<'_>) -> (AaStatus, Vec<u8>) {
    let mut tlvs = [0; 600];
    let length = tlv.encode(&mut tlvs).unwrap();
    let command = AddressAccessPdu {
        header: AecpHeader {
            message_type: AecpMessageType::ADDRESS_ACCESS_COMMAND,
            status: 0,
            target_entity_id: TALKER,
            controller_entity_id: EntityId(0x0200_00ff_fe00_0001),
            sequence_id: 3,
        },
        tlv_count: 1,
        tlvs: &tlvs[..length],
    };
    let mut out = [0; 1500];
    let length = command.encode(&mut out).unwrap();
    entity.handle_frame(Instant::ZERO, CONTROLLER_MAC, &out[..length]);
    let (destination, bytes) = entity.poll_transmit().expect("an answer");
    assert_eq!(destination, CONTROLLER_MAC);
    assert!(entity.poll_transmit().is_none());
    let response = AddressAccessPdu::decode(&bytes).unwrap();
    assert_eq!(
        response.header.message_type,
        AecpMessageType::ADDRESS_ACCESS_RESPONSE
    );
    assert_eq!(response.header.sequence_id, 3);
    // Every response's TLVs read as a response's, a refusal's too.
    let tlvs: Vec<AaTlv<'_>> = response.tlvs().map(Result::unwrap).collect();
    (
        response.status(),
        tlvs.first()
            .map(|tlv| tlv.data.to_vec())
            .unwrap_or_default(),
    )
}

#[test]
fn an_entity_gives_its_logos_through_address_access() {
    let logo: Vec<u8> = (0..1000).map(|at| at as u8).collect();
    let vendor_logo: Vec<u8> = (0..300).map(|at| (at * 7) as u8).collect();
    let mut entity = Entity::new(
        EndpointModel {
            logo: Some(logo.clone()),
            vendor_logo: Some(vendor_logo.clone()),
            ..model(TALKER, "Talker", true)
        },
        &[(STREAM, DESTINATION)],
    );
    entity.start(Instant::ZERO);
    let adp = loop {
        if let Some(adp) = std::iter::from_fn(|| entity.poll_transmit())
            .find_map(|(_, bytes)| Adpdu::decode(&bytes).ok())
        {
            break adp;
        }
        let at = entity.poll_timeout().expect("it advertises");
        entity.handle_timeout(at);
    };
    assert!(
        adp.entity_capabilities
            .contains(EntityCapabilities::ADDRESS_ACCESS_SUPPORTED)
    );
    while entity.poll_transmit().is_some() {}
    let read = |address: u64, length: u16| AaTlv {
        mode: AaMode::READ,
        length,
        address,
        data: &[],
    };
    assert_eq!(
        address_access(&mut entity, read(LOGO_ADDRESS + 500, 400)),
        (AaStatus::SUCCESS, logo[500..900].to_vec())
    );
    // The most one response carries, to the logo's end.
    assert_eq!(
        address_access(&mut entity, read(LOGO_ADDRESS + 498, MEMORY_SEGMENT)),
        (AaStatus::SUCCESS, logo[498..].to_vec())
    );
    assert_eq!(
        address_access(&mut entity, read(LOGO_ADDRESS + 900, 200)).0,
        AaStatus::ADDRESS_TOO_HIGH
    );
    // The vendor logo, at its own address, and nothing between the two.
    assert_eq!(
        address_access(&mut entity, read(VENDOR_LOGO_ADDRESS + 100, 200)),
        (AaStatus::SUCCESS, vendor_logo[100..].to_vec())
    );
    assert_eq!(
        address_access(&mut entity, read(LOGO_ADDRESS + 1000, 1)).0,
        AaStatus::ADDRESS_TOO_HIGH
    );
    assert_eq!(
        address_access(&mut entity, read(LOGO_ADDRESS - 1, 10)).0,
        AaStatus::ADDRESS_TOO_LOW
    );
    assert_eq!(
        address_access(&mut entity, read(LOGO_ADDRESS, MEMORY_SEGMENT + 1)).0,
        AaStatus::TLV_INVALID
    );
    let write = AaTlv {
        mode: AaMode::WRITE,
        length: 2,
        address: LOGO_ADDRESS,
        data: &[1, 2],
    };
    assert_eq!(address_access(&mut entity, write).0, AaStatus::UNSUPPORTED);
    assert_eq!(
        logo,
        entity.model().logo.clone().unwrap(),
        "nothing written"
    );

    // Without a logo there is no memory to read.
    let mut plain = Entity::new(model(TALKER, "Talker", true), &[(STREAM, DESTINATION)]);
    plain.start(Instant::ZERO);
    while plain.poll_transmit().is_some() {}
    assert_eq!(
        address_access(&mut plain, read(LOGO_ADDRESS, 10)).0,
        AaStatus::NOT_IMPLEMENTED
    );
}

#[test]
fn a_controller_reads_the_logos() {
    let mut network = Network::new();
    // More than one read holds, and less.
    let logo: Vec<u8> = (0..1200).map(|at| (at % 251) as u8).collect();
    let vendor_logo = vec![0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
    network.talker = Entity::new(
        EndpointModel {
            logo: Some(logo.clone()),
            vendor_logo: Some(vendor_logo.clone()),
            ..model(TALKER, "Talker", true)
        },
        &[(STREAM, DESTINATION)],
    );
    network.talker.start(Instant::ZERO);
    network.controller.discover(None);
    network.run(3000);
    let model = network.controller.model(TALKER).expect("read");
    assert_eq!(model.state, EnumerationState::Complete);
    let descriptor = model
        .descriptor(DescriptorType::MEMORY_OBJECT, 0)
        .expect("its MEMORY_OBJECT");
    assert_eq!(descriptor.len(), 108);
    let field = |at: usize| u64::from_be_bytes(descriptor[at..at + 8].try_into().unwrap());
    // memory_object_type, then the descriptor it is for.
    assert_eq!(descriptor[70..76], [0x00, 0x0a, 0x00, 0x00, 0x00, 0x00]);
    assert_eq!(field(76), LOGO_ADDRESS);
    assert_eq!(field(84), logo.len() as u64);
    assert_eq!(field(92), logo.len() as u64);
    assert_eq!(field(100), u64::from(MEMORY_SEGMENT));
    let vendor = model
        .descriptor(DescriptorType::MEMORY_OBJECT, 1)
        .and_then(|bytes| MemoryObjectDescriptor::decode(bytes).ok())
        .expect("the vendor logo's");
    assert_eq!(
        vendor.memory_object_type,
        MemoryObjectType::PNG_MANUFACTURER
    );
    assert_eq!(vendor.start_address, VENDOR_LOGO_ADDRESS);
    // Both read through Address Access.
    assert_eq!(model.image(MemoryObjectType::PNG_ENTITY), Some(&logo[..]));
    assert_eq!(
        model.image(MemoryObjectType::PNG_MANUFACTURER),
        Some(&vendor_logo[..])
    );
    // The listener, without one, has none.
    let listener = network.controller.model(LISTENER).unwrap();
    assert!(
        listener
            .descriptor(DescriptorType::MEMORY_OBJECT, 0)
            .is_none()
    );
    assert_eq!(listener.image(MemoryObjectType::PNG_ENTITY), None);
}

/// An entity that answers a READ in place, as ESP32 endpoints do, gives
/// its logo too, as the controller's READs have room for it.
#[test]
fn a_logo_answered_in_place_is_read() {
    let mut network = Network::new();
    let logo: Vec<u8> = (0..1000).map(|at| (at % 241) as u8).collect();
    network.talker = Entity::new(
        EndpointModel {
            logo: Some(logo.clone()),
            ..model(TALKER, "Talker", true)
        },
        &[(STREAM, DESTINATION)],
    );
    network.talker.start(Instant::ZERO);
    network.in_place = Some(logo.clone());
    network.controller.discover(None);
    network.run(3000);
    let model = network.controller.model(TALKER).expect("read");
    assert_eq!(model.image(MemoryObjectType::PNG_ENTITY), Some(&logo[..]));
}

#[test]
fn a_vendor_logo_alone_is_the_first_memory_object() {
    let mut network = Network::new();
    let vendor_logo = vec![1, 2, 3];
    network.talker = Entity::new(
        EndpointModel {
            vendor_logo: Some(vendor_logo.clone()),
            ..model(TALKER, "Talker", true)
        },
        &[(STREAM, DESTINATION)],
    );
    network.talker.start(Instant::ZERO);
    network.controller.discover(None);
    network.run(3000);
    let model = network.controller.model(TALKER).expect("read");
    let objects: Vec<MemoryObjectDescriptor<'_>> = model.memory_objects().collect();
    assert_eq!(objects.len(), 1);
    assert_eq!(objects[0].index, 0);
    assert_eq!(
        objects[0].memory_object_type,
        MemoryObjectType::PNG_MANUFACTURER
    );
    assert_eq!(objects[0].maximum_segment_length, Some(502));
    assert_eq!(
        model.image(MemoryObjectType::PNG_MANUFACTURER),
        Some(&vendor_logo[..])
    );
    assert_eq!(model.image(MemoryObjectType::PNG_ENTITY), None);
}

#[test]
fn an_entity_advertises_again_as_its_link_comes_up() {
    let mut entity = Entity::new(model(TALKER, "Talker", true), &[(STREAM, DESTINATION)]);
    let advertisements = |entity: &mut Entity| {
        std::iter::from_fn(|| entity.poll_transmit())
            .filter(|(_, bytes)| Adpdu::decode(bytes).is_ok())
            .count()
    };
    let mut now = Instant::ZERO;
    entity.link_up(now);
    assert_eq!(entity.poll_timeout(), None, "nothing before it starts");
    entity.start(now);
    // Its first advertisement goes out as the link goes down, to no one.
    now += Duration::from_millis(500);
    entity.handle_timeout(now);
    assert_eq!(advertisements(&mut entity), 1);
    // Up again a few seconds later: it advertises within the moment
    // ENTITY_DISCOVER gives, not 10 s after the first.
    now += Duration::from_secs(4);
    entity.link_up(now);
    now += Duration::from_millis(500);
    entity.handle_timeout(now);
    assert_eq!(advertisements(&mut entity), 1);
}

/// The AVB_INTERFACE says whether the entity's PTP Instance can be
/// grandmaster, and with what priority, as Milan asks of a talker.
#[test]
fn the_interface_tells_its_grandmaster_capability() {
    let mut network = Network::new();
    network.listener = Entity::new(
        EndpointModel {
            clock_quality: ClockQuality::NOT_GRANDMASTER_CAPABLE,
            ..model(LISTENER, "Listener", false)
        },
        &[],
    );
    network.listener.start(Instant::ZERO);
    network.controller.discover(None);
    network.run(3000);
    let interface = |entity_id| {
        let model = network.controller.model(entity_id).expect("read");
        model
            .descriptor(DescriptorType::AVB_INTERFACE, 0)
            .expect("its AVB_INTERFACE")
            .to_vec()
    };
    let talker = interface(TALKER);
    let talker = AvbInterfaceDescriptor::decode(&talker).unwrap();
    assert!(
        talker
            .interface_flags
            .contains(InterfaceFlags::GPTP_GRANDMASTER_SUPPORTED)
    );
    assert_eq!(
        (talker.priority1, talker.clock_class, talker.priority2),
        (248, 248, 248)
    );
    assert_eq!(talker.offset_scaled_log_variance, 0x436a);
    let listener = interface(LISTENER);
    let listener = AvbInterfaceDescriptor::decode(&listener).unwrap();
    assert!(
        !listener
            .interface_flags
            .contains(InterfaceFlags::GPTP_GRANDMASTER_SUPPORTED)
    );
    assert_eq!((listener.priority1, listener.clock_class), (255, 255));
}

/// Two controllers, each with its address, for the lock's tests.
const FIRST: (EntityId, MacAddress) = (EntityId(0x0200_00ff_fe00_0001), CONTROLLER_MAC);
const SECOND: (EntityId, MacAddress) = (
    EntityId(0x0200_00ff_fe00_0002),
    MacAddress([0x02, 0, 0, 0, 0, 2]),
);

/// An AEM response an entity sent, and to whom.
#[derive(Debug)]
struct Answer {
    destination: MacAddress,
    controller: EntityId,
    unsolicited: bool,
    command_type: atdecc::AemCommandType,
    status: AemStatus,
    payload: Vec<u8>,
}

/// The AEM responses `entity` has sent since asked last.
fn aem_answers(entity: &mut Entity) -> Vec<Answer> {
    std::iter::from_fn(|| entity.poll_transmit())
        .filter_map(|(destination, bytes)| {
            let pdu = atdecc::AemPdu::decode(&bytes).ok()?;
            Some(Answer {
                destination,
                controller: pdu.header.controller_entity_id,
                unsolicited: pdu.unsolicited,
                command_type: pdu.command_type,
                status: pdu.status(),
                payload: pdu.payload.to_vec(),
            })
        })
        .collect()
}

/// Sends `entity` an AEM command from `controller`: its answer.
fn aem(
    entity: &mut Entity,
    now: Instant,
    (controller, mac): (EntityId, MacAddress),
    command_type: atdecc::AemCommandType,
    payload: &[u8],
) -> Answer {
    let command = atdecc::AemPdu {
        header: AecpHeader {
            message_type: AecpMessageType::AEM_COMMAND,
            status: 0,
            target_entity_id: entity.model().entity_id,
            controller_entity_id: controller,
            sequence_id: 9,
        },
        unsolicited: false,
        controller_request: false,
        command_type,
        payload,
    };
    let mut out = [0; 1500];
    let length = command.encode(&mut out).unwrap();
    entity.handle_frame(now, mac, &out[..length]);
    let mut answers = aem_answers(entity);
    let at = answers
        .iter()
        .position(|answer| !answer.unsolicited && answer.destination == mac)
        .expect("an answer");
    answers.swap_remove(at)
}

/// LOCK_ENTITY's payload, locking `descriptor` 0, or unlocking it.
fn lock_entity(descriptor: DescriptorType, unlock: bool) -> [u8; 16] {
    let mut payload = [0; 16];
    payload[3] = u8::from(unlock);
    payload[12..14].copy_from_slice(&descriptor.0.to_be_bytes());
    payload
}

/// The controller an answer to LOCK_ENTITY says holds the lock.
fn locked_id(answer: &Answer) -> EntityId {
    EntityId(u64::from_be_bytes(
        answer.payload[4..12].try_into().unwrap(),
    ))
}

/// A Milan entity locks only as a whole, and is never acquired: LOCK_ENTITY
/// does what acquiring would (Milan 1.3, 5.4.2.1 and 5.4.2.2).
#[test]
fn an_entity_locks_as_a_whole_and_is_never_acquired() {
    use atdecc::AemCommandType as Aem;

    let mut listener = Entity::new(model(LISTENER, "Listener", false), &[]);
    listener.start(Instant::ZERO);
    let now = Instant::ZERO;
    let acquire = aem(&mut listener, now, FIRST, Aem::ACQUIRE_ENTITY, &[0; 16]);
    assert_eq!(acquire.status, AemStatus::NOT_SUPPORTED);
    let input = lock_entity(DescriptorType::STREAM_INPUT, false);
    let lock = aem(&mut listener, now, FIRST, Aem::LOCK_ENTITY, &input);
    assert_eq!(lock.status, AemStatus::NOT_SUPPORTED);
    // Nothing locked: another controller's query finds it free.
    let query = lock_entity(DescriptorType::ENTITY, true);
    let free = aem(&mut listener, now, SECOND, Aem::LOCK_ENTITY, &query);
    assert_eq!(free.status, AemStatus::SUCCESS);
    assert_eq!(locked_id(&free), EntityId(0));

    let entity = lock_entity(DescriptorType::ENTITY, false);
    let lock = aem(&mut listener, now, FIRST, Aem::LOCK_ENTITY, &entity);
    assert_eq!(lock.status, AemStatus::SUCCESS);
    assert_eq!(locked_id(&lock), FIRST.0);
    let held = aem(&mut listener, now, SECOND, Aem::LOCK_ENTITY, &query);
    assert_eq!(held.status, AemStatus::ENTITY_LOCKED);
    assert_eq!(locked_id(&held), FIRST.0);
}

/// Sends `entity` an ACMP command for its input 0 from `controller`: the
/// status of its answer.
fn bind_command(
    entity: &mut Entity,
    now: Instant,
    message_type: AcmpMessageType,
    (controller, mac): (EntityId, MacAddress),
) -> AcmpStatus {
    let command = Acmpdu::command(message_type, controller, (TALKER, 0), (LISTENER, 0), 4);
    let mut out = [0; 128];
    let length = command.encode(&mut out).unwrap();
    entity.handle_frame(now, mac, &out[..length]);
    std::iter::from_fn(|| entity.poll_transmit())
        .find_map(|(_, bytes)| {
            Acmpdu::decode(&bytes)
                .ok()
                .filter(|response| command.is_answered_by(response))
        })
        .expect("an answer")
        .status
}

/// A locked listener binds and unbinds its inputs for the controller
/// holding the lock alone (Milan 1.3, 5.5.2.4 and 5.5.2.5).
#[test]
fn a_locked_listener_binds_for_its_holder_alone() {
    use atdecc::AemCommandType as Aem;

    let mut listener = Entity::new(model(LISTENER, "Listener", false), &[]);
    listener.start(Instant::ZERO);
    let now = Instant::ZERO;
    let bound = |listener: &mut Entity| {
        std::iter::from_fn(|| listener.poll_event())
            .filter_map(|event| match event {
                EntityEvent::InputBound { index: 0, binding } => Some(Some(binding.controller)),
                EntityEvent::InputUnbound { index: 0 } => Some(None),
                _ => None,
            })
            .collect::<Vec<_>>()
    };
    let entity = lock_entity(DescriptorType::ENTITY, false);
    let lock = aem(&mut listener, now, FIRST, Aem::LOCK_ENTITY, &entity);
    assert_eq!(lock.status, AemStatus::SUCCESS);

    let bind = AcmpMessageType::BIND_RX_COMMAND;
    let unbind = AcmpMessageType::UNBIND_RX_COMMAND;
    let refused = AcmpStatus::CONTROLLER_NOT_AUTHORIZED;
    assert_eq!(bind_command(&mut listener, now, bind, SECOND), refused);
    assert!(bound(&mut listener).is_empty());
    assert_eq!(
        bind_command(&mut listener, now, bind, FIRST),
        AcmpStatus::SUCCESS
    );
    assert_eq!(bound(&mut listener), [Some(FIRST.0)]);
    assert_eq!(bind_command(&mut listener, now, unbind, SECOND), refused);
    assert!(bound(&mut listener).is_empty());
    // Its state is anyone's to read, answered to whoever asks.
    assert_eq!(
        bind_command(
            &mut listener,
            now,
            AcmpMessageType::GET_RX_STATE_COMMAND,
            SECOND
        ),
        AcmpStatus::SUCCESS
    );

    let unlock = lock_entity(DescriptorType::ENTITY, true);
    let unlocked = aem(&mut listener, now, FIRST, Aem::LOCK_ENTITY, &unlock);
    assert_eq!(unlocked.status, AemStatus::SUCCESS);
    assert_eq!(
        bind_command(&mut listener, now, unbind, SECOND),
        AcmpStatus::SUCCESS
    );
    assert_eq!(bound(&mut listener), [None]);
}

/// A lock not renewed for a minute lets go, and the entity tells the
/// controllers registered for notifications, and only them (Milan 1.3,
/// 5.4.2.2 and Table 5.21).
#[test]
fn an_entity_unlocking_itself_tells_its_registered_controllers() {
    use atdecc::AemCommandType as Aem;

    let mut listener = Entity::new(model(LISTENER, "Listener", false), &[]);
    listener.start(Instant::ZERO);
    let start = Instant::ZERO;
    let register = Aem::REGISTER_UNSOLICITED_NOTIFICATION;
    let registered = aem(&mut listener, start, SECOND, register, &[0; 4]);
    assert_eq!(registered.status, AemStatus::SUCCESS);
    let entity = lock_entity(DescriptorType::ENTITY, false);
    let lock = aem(&mut listener, start, FIRST, Aem::LOCK_ENTITY, &entity);
    assert_eq!(lock.status, AemStatus::SUCCESS);
    let locks = |answers: Vec<Answer>| {
        answers
            .into_iter()
            .filter(|answer| answer.command_type == Aem::LOCK_ENTITY)
            .count()
    };
    // Renewed half a minute in, it holds a minute from then; SECOND keeps
    // talking, as a registered controller answers CONTROLLER_AVAILABLE.
    let renewed = start + Duration::from_secs(30);
    let lock = aem(&mut listener, renewed, FIRST, Aem::LOCK_ENTITY, &entity);
    assert_eq!(lock.status, AemStatus::SUCCESS);
    for at in [30, 60] {
        let now = start + Duration::from_secs(at);
        aem(&mut listener, now, SECOND, Aem::ENTITY_AVAILABLE, &[]);
    }
    listener.handle_timeout(start + Duration::from_secs(60));
    assert_eq!(locks(aem_answers(&mut listener)), 0);
    let unlocking = renewed + Duration::from_secs(60);
    listener.handle_timeout(unlocking);

    let notified: Vec<Answer> = aem_answers(&mut listener)
        .into_iter()
        .filter(|answer| answer.command_type == Aem::LOCK_ENTITY)
        .collect();
    assert_eq!(notified.len(), 1, "{notified:?}");
    let notice = &notified[0];
    assert!(notice.unsolicited);
    assert_eq!(
        (notice.destination, notice.controller),
        (SECOND.1, SECOND.0)
    );
    assert_eq!(notice.status, AemStatus::SUCCESS);
    assert_eq!(notice.payload, lock_entity(DescriptorType::ENTITY, true));
    // It is free.
    let query = lock_entity(DescriptorType::ENTITY, true);
    let free = aem(&mut listener, unlocking, SECOND, Aem::LOCK_ENTITY, &query);
    assert_eq!(locked_id(&free), EntityId(0));
}

/// A talker's output reads as connected while it advertises and a listener
/// is ready for it, and only then (Milan 1.3, Table 5.9).
#[test]
fn an_output_is_connected_while_a_listener_is_ready() {
    use atdecc::AemCommandType as Aem;
    use atdecc::aem::{StreamInfo, StreamInfoFlags};

    let mut talker = Entity::new(model(TALKER, "Talker", true), &[(STREAM, DESTINATION)]);
    talker.start(Instant::ZERO);
    let connected = |talker: &mut Entity, ready_listeners: u16, registering: bool| {
        let reservation = OutputReservation {
            ready_listeners,
            registering,
        };
        talker.set_output_reservation(0, reservation);
        let mut output = [0; 4];
        output[..2].copy_from_slice(&DescriptorType::STREAM_OUTPUT.0.to_be_bytes());
        let answer = aem(talker, Instant::ZERO, FIRST, Aem::GET_STREAM_INFO, &output);
        assert_eq!(answer.status, AemStatus::SUCCESS);
        let info = StreamInfo::decode(&answer.payload).unwrap();
        info.flags.contains(StreamInfoFlags::CONNECTED)
    };
    assert!(!connected(&mut talker, 0, false));
    assert!(!connected(&mut talker, 0, true));
    assert!(!connected(&mut talker, 1, false));
    assert!(connected(&mut talker, 1, true));
    assert!(connected(&mut talker, 2, true));
    assert!(!connected(&mut talker, 0, true));
}

#[test]
fn an_entity_gives_its_log_through_address_access() {
    use atdecc::log::{LOG_ADDRESS, LogHeader};
    let mut entity = Entity::new(model(TALKER, "Talker", true), &[(STREAM, DESTINATION)]);
    entity.keep_log(Instant::ZERO, 256, 7);
    entity.start(Instant::ZERO);
    let adp = loop {
        if let Some(adp) = std::iter::from_fn(|| entity.poll_transmit())
            .find_map(|(_, bytes)| Adpdu::decode(&bytes).ok())
        {
            break adp;
        }
        let at = entity.poll_timeout().expect("it advertises");
        entity.handle_timeout(at);
    };
    assert!(
        adp.entity_capabilities
            .contains(EntityCapabilities::ADDRESS_ACCESS_SUPPORTED)
    );
    while entity.poll_transmit().is_some() {}
    entity.log(b"I (1) app: one\n");
    entity.log_dropped_line();
    let read = |address: u64, length: u16| AaTlv {
        mode: AaMode::READ,
        length,
        address,
        data: &[],
    };
    let (status, header) = address_access(&mut entity, read(LOG_ADDRESS, 128));
    assert_eq!(status, AaStatus::SUCCESS);
    let header = LogHeader::decode(&header).expect("a header");
    assert_eq!(
        (header.total, header.drop, header.boot, header.ring),
        (15, 1, 7, 256)
    );
    assert_eq!(
        address_access(&mut entity, read(LOG_ADDRESS + 128, 15)),
        (AaStatus::SUCCESS, b"I (1) app: one\n".to_vec())
    );
    assert_eq!(
        address_access(&mut entity, read(LOG_ADDRESS + 128 + 200, 100)).0,
        AaStatus::ADDRESS_TOO_HIGH
    );
}

#[test]
fn a_controller_follows_an_entitys_log() {
    use atdecc::log::{LogPiece, LogTail};
    let mut network = Network::new();
    network.talker = Entity::new(model(TALKER, "Talker", true), &[(STREAM, DESTINATION)]);
    network.talker.keep_log(Instant::ZERO, 512, 1);
    network
        .talker
        .log(b"I (0) boot: first line\nI (1) boot: second line\n");
    network.talker.start(Instant::ZERO);
    network.controller.discover(None);
    network.run(3000);
    let model = network.controller.model(TALKER).expect("read");
    let log = model
        .memory_objects()
        .find(|object| object.memory_object_type == MemoryObjectType::LOG_OBJECT)
        .expect("its LOG_OBJECT");
    assert_eq!(log.start_address, atdecc::log::LOG_ADDRESS);
    assert_eq!(log.maximum_length, 128 + 512);
    network.controller_events.clear();

    let mut tail = LogTail::new(log.start_address, network.now);
    let mut read = Vec::new();
    let mut commands = 0;
    let mut out = None;
    let mut written = 0;
    for step in 0..2000 {
        // Lines every 50 ms for the first three seconds, more than the
        // ring holds in all, then a quiet stretch.
        if step % 10 == 0 && step < 600 {
            let line = format!("I ({step}) app: line {written}\n");
            network.talker.log(line.as_bytes());
            written += 1;
        }
        if out.is_none()
            && let Some(reads) = tail.poll_read(network.now)
        {
            out = Some(network.controller.read_memory(network.now, TALKER, &reads));
            commands += 1;
        }
        network.run(5);
        for event in network.controller_events.drain(..) {
            let Event::CommandFinished(command, outcome) = event else {
                continue;
            };
            if Some(command) != out {
                continue;
            }
            out = None;
            assert_eq!(outcome, Outcome::Done);
            let answer = network.controller.take_memory_read(command).unwrap();
            assert_eq!(answer.status, AaStatus::SUCCESS);
            let tlvs: Vec<(u64, &[u8])> = answer.tlvs.iter().map(|(a, o)| (*a, &o[..])).collect();
            let mut pieces = Vec::new();
            tail.handle_read(network.now, &tlvs, &mut pieces);
            for piece in pieces {
                match piece {
                    LogPiece::Text { octets, .. } => read.extend_from_slice(&octets),
                    LogPiece::Boot(header) => assert_eq!(header.boot, 1),
                    other => panic!("nothing lost here: {other:?}"),
                }
            }
        }
    }
    let read = String::from_utf8(read).unwrap();
    let mut expected = String::from("I (0) boot: first line\nI (1) boot: second line\n");
    for line in 0..written {
        expected.push_str(&format!("I ({}) app: line {line}\n", line * 10));
    }
    assert_eq!(read, expected);
    assert!(tail.caught_up());
    // About one read per 250 ms throughout, the header alone once the
    // lines stopped.
    assert!((30..=50).contains(&commands), "{commands} reads");
}

/// Runs the network until the controller's `command` finishes.
fn finish(network: &mut Network, command: atdecc::controller::CommandId) -> Outcome {
    for _ in 0..400 {
        network.run(5);
        let found = network
            .controller_events
            .iter()
            .find_map(|event| match event {
                Event::CommandFinished(finished, outcome) if *finished == command => Some(*outcome),
                _ => None,
            });
        if let Some(outcome) = found {
            network.controller_events.clear();
            return outcome;
        }
    }
    panic!("{command:?} never finished");
}

#[test]
fn a_controller_reads_and_erases_a_crash_dump() {
    use atdecc::descriptor::MemoryObjectOperation;
    use atdecc::entity::CRASH_DUMP_ADDRESS;
    let dump: Vec<u8> = (0..1300).map(|at| (at % 253) as u8).collect();
    let mut network = Network::new();
    network.talker = Entity::new(model(TALKER, "Talker", true), &[(STREAM, DESTINATION)]);
    network.talker.keep_log(Instant::ZERO, 256, 1);
    network.talker.keep_crash_dump(4096, dump.clone());
    network.talker.start(Instant::ZERO);
    network.controller.discover(None);
    network.run(3000);
    network.controller_events.clear();
    let model = network.controller.model(TALKER).expect("read");
    let objects: Vec<_> = model
        .memory_objects()
        .map(|object| {
            (
                object.index,
                object.memory_object_type,
                object.start_address,
            )
        })
        .collect();
    assert_eq!(
        objects,
        [
            (0, MemoryObjectType::LOG_OBJECT, atdecc::log::LOG_ADDRESS),
            (1, MemoryObjectType::CRASH_DUMP, CRASH_DUMP_ADDRESS)
        ]
    );
    let crash = model.memory_objects().nth(1).unwrap();
    assert_eq!((crash.length, crash.maximum_length), (1300, 4096));

    // Read whole, as much as one response carries at a time.
    let mut read = Vec::new();
    while read.len() < dump.len() {
        let length = (dump.len() - read.len()).min(usize::from(MEMORY_SEGMENT)) as u16;
        let address = CRASH_DUMP_ADDRESS + read.len() as u64;
        let command = network
            .controller
            .read_memory(network.now, TALKER, &[(address, length)]);
        assert_eq!(finish(&mut network, command), Outcome::Done);
        let answer = network.controller.take_memory_read(command).unwrap();
        assert_eq!(answer.status, AaStatus::SUCCESS);
        read.extend_from_slice(&answer.tlvs[0].1);
    }
    assert_eq!(read, dump);
    // Past its end, nothing.
    let command =
        network
            .controller
            .read_memory(network.now, TALKER, &[(CRASH_DUMP_ADDRESS + 1290, 20)]);
    finish(&mut network, command);
    let answer = network.controller.take_memory_read(command).unwrap();
    assert_eq!(answer.status, AaStatus::ADDRESS_TOO_HIGH);

    // The log has no operations; the crash dump erases.
    let command = network.controller.start_operation(
        network.now,
        TALKER,
        DescriptorType::MEMORY_OBJECT,
        0,
        MemoryObjectOperation::ERASE.0,
        &[],
    );
    assert_eq!(
        finish(&mut network, command),
        Outcome::Refused(Refusal::Aem(AemStatus::NO_SUCH_DESCRIPTOR))
    );
    let command = network.controller.start_operation(
        network.now,
        TALKER,
        DescriptorType::MEMORY_OBJECT,
        1,
        MemoryObjectOperation::ERASE.0,
        &[],
    );
    assert_eq!(finish(&mut network, command), Outcome::Done);
    assert_eq!(network.controller.take_operation_id(command), Some(1));
    assert_eq!(network.talker.crash_dump(), Some(&[][..]));
    let command =
        network
            .controller
            .read_descriptor(network.now, TALKER, DescriptorType::MEMORY_OBJECT, 1);
    assert_eq!(finish(&mut network, command), Outcome::Done);
    let crash = network
        .controller
        .model(TALKER)
        .unwrap()
        .memory_objects()
        .nth(1)
        .unwrap()
        .length;
    assert_eq!(crash, 0);
}

#[test]
fn a_controller_uploads_firmware_as_annex_d_has_it() {
    use atdecc::descriptor::MemoryObjectOperation;
    use atdecc::entity::{FIRMWARE_ADDRESS, StoredFirmware};
    let image: Vec<u8> = (0..1300).map(|at| (at * 7 % 251) as u8).collect();
    let mut network = Network::new();
    network.talker = Entity::new(model(TALKER, "Talker", true), &[(STREAM, DESTINATION)]);
    network.talker.keep_firmware(4096);
    network.talker.set_streams_running(true);
    network.talker.start(Instant::ZERO);
    network.controller.discover(None);
    network.run(3000);
    network.controller_events.clear();
    let object = network
        .controller
        .model(TALKER)
        .unwrap()
        .memory_objects()
        .find(|object| object.memory_object_type == MemoryObjectType::FIRMWARE_IMAGE)
        .expect("its FIRMWARE_IMAGE");
    assert_eq!(
        (object.start_address, object.maximum_length, object.length),
        (FIRMWARE_ADDRESS, 4096, 0)
    );
    let index = object.index;
    let operation = |network: &mut Network, operation: MemoryObjectOperation, values: &[u8]| {
        let command = network.controller.start_operation(
            network.now,
            TALKER,
            DescriptorType::MEMORY_OBJECT,
            index,
            operation.0,
            values,
        );
        let outcome = finish(network, command);
        (outcome, network.controller.take_operation_id(command))
    };
    let length = (image.len() as u64).to_be_bytes();

    // Its streams run: refused, until the controller locks it.
    assert_eq!(
        operation(&mut network, MemoryObjectOperation::UPLOAD, &length).0,
        Outcome::Refused(Refusal::Aem(AemStatus::STREAM_IS_RUNNING))
    );
    let lock = network.controller.lock_entity(network.now, TALKER, false);
    assert_eq!(finish(&mut network, lock), Outcome::Done);
    let (outcome, upload) = operation(&mut network, MemoryObjectOperation::UPLOAD, &length);
    assert_eq!(outcome, Outcome::Done);
    let upload = upload.unwrap();
    assert!(network.talker.uploading());

    // The octets in order, the second part twice, as after a lost answer.
    let write = |network: &mut Network, offset: usize, length: usize| {
        let command = network.controller.write_memory(
            network.now,
            TALKER,
            FIRMWARE_ADDRESS + offset as u64,
            &image[offset..offset + length],
        );
        assert_eq!(finish(network, command), Outcome::Done);
        network.controller.take_memory_read(command).unwrap().status
    };
    assert_eq!(write(&mut network, 0, 502), AaStatus::SUCCESS);
    assert_eq!(write(&mut network, 502, 502), AaStatus::SUCCESS);
    assert_eq!(write(&mut network, 502, 502), AaStatus::SUCCESS);
    assert_eq!(write(&mut network, 1100, 200), AaStatus::ADDRESS_INVALID);
    assert_eq!(write(&mut network, 1004, 296), AaStatus::SUCCESS);

    let (outcome, store) = operation(&mut network, MemoryObjectOperation::STORE_AND_REBOOT, &[]);
    assert_eq!(outcome, Outcome::Done);
    let store = store.unwrap();
    assert_eq!(
        network.talker.take_stored_firmware(),
        Some(StoredFirmware {
            image: image.clone(),
            reboot: true
        })
    );
    network.talker.finish_firmware(true);
    network.run(50);
    let statuses: Vec<(u16, u16)> =
        std::iter::from_fn(|| network.controller.poll_operation_status())
            .map(|status| (status.operation_id, status.percent_complete))
            .collect();
    assert_eq!(statuses, [(store, 1000), (upload, 1000)]);

    // An upload aborted goes; a store that fails its check says 0.
    let (_, upload) = operation(&mut network, MemoryObjectOperation::UPLOAD, &length);
    assert_eq!(write(&mut network, 0, 502), AaStatus::SUCCESS);
    let abort = network.controller.abort_operation(
        network.now,
        TALKER,
        DescriptorType::MEMORY_OBJECT,
        index,
        upload.unwrap(),
    );
    assert_eq!(finish(&mut network, abort), Outcome::Done);
    assert!(!network.talker.uploading());
    assert_eq!(write(&mut network, 502, 502), AaStatus::ADDRESS_INVALID);
    let (_, upload) = operation(&mut network, MemoryObjectOperation::UPLOAD, &length);
    for (offset, length) in [(0, 502), (502, 502), (1004, 296)] {
        assert_eq!(write(&mut network, offset, length), AaStatus::SUCCESS);
    }
    let (_, store) = operation(&mut network, MemoryObjectOperation::STORE, &[]);
    assert!(!network.talker.take_stored_firmware().unwrap().reboot);
    network.talker.finish_firmware(false);
    network.run(50);
    let statuses: Vec<(u16, u16)> =
        std::iter::from_fn(|| network.controller.poll_operation_status())
            .map(|status| (status.operation_id, status.percent_complete))
            .collect();
    assert_eq!(statuses, [(store.unwrap(), 0), (upload.unwrap(), 0)]);
}

/// Runs the network for `millis`, handing `upload` the commands finished,
/// the OPERATION_STATUS reports and the entities gone, as a caller does.
fn drive(network: &mut Network, upload: &mut atdecc::upload::Upload, millis: u64) {
    for _ in 0..millis / 5 {
        network.run(5);
        let now = network.now;
        for event in std::mem::take(&mut network.controller_events) {
            match event {
                Event::CommandFinished(command, outcome) => {
                    upload.handle_finished(&mut network.controller, now, command, outcome);
                }
                Event::EntityOffline(entity_id, _) | Event::EntityRestarted(entity_id) => {
                    upload.handle_gone(&mut network.controller, now, entity_id);
                }
                _ => {}
            }
        }
        while let Some(status) = network.controller.poll_operation_status() {
            upload.handle_status(&mut network.controller, now, &status);
        }
        if upload.poll_timeout().is_some_and(|due| due <= now) {
            upload.handle_timeout(&mut network.controller, now);
        }
    }
}

/// A talker that keeps firmware of up to 4096 octets, its streams running,
/// read by the controller, and its FIRMWARE_IMAGE memory object.
fn firmware_talker() -> (Network, atdecc::model::EntityModel) {
    let mut network = Network::new();
    network.talker = Entity::new(model(TALKER, "Talker", true), &[(STREAM, DESTINATION)]);
    network.talker.keep_firmware(4096);
    network.talker.set_streams_running(true);
    network.talker.start(Instant::ZERO);
    network.controller.discover(None);
    network.run(3000);
    network.controller_events.clear();
    let read = network.controller.model(TALKER).unwrap().clone();
    (network, read)
}

fn firmware_object(read: &atdecc::model::EntityModel) -> MemoryObjectDescriptor<'_> {
    read.memory_objects()
        .find(|object| object.memory_object_type == MemoryObjectType::FIRMWARE_IMAGE)
        .expect("its FIRMWARE_IMAGE")
}

/// Drives `upload` until the talker has the image to check.
fn until_stored(
    network: &mut Network,
    upload: &mut atdecc::upload::Upload,
) -> atdecc::entity::StoredFirmware {
    for _ in 0..2000 {
        drive(network, upload, 5);
        if let Some(stored) = network.talker.take_stored_firmware() {
            return stored;
        }
        assert!(!upload.is_over(), "{:?}", upload.stage());
    }
    panic!("never stored: {:?}", upload.stage());
}

#[test]
fn an_upload_locks_writes_in_order_and_stores() {
    use atdecc::upload::{Stage, Upload};
    let image: Vec<u8> = (0..2900).map(|at| (at * 13 % 251) as u8).collect();
    let (mut network, read) = firmware_talker();
    let object = firmware_object(&read);
    let now = network.now;
    let mut upload = Upload::start(
        &mut network.controller,
        now,
        TALKER,
        &object,
        image.clone(),
        false,
    );
    assert_eq!(upload.stage(), Stage::Locking);
    // Two answers lost on the way: their WRITEs go again.
    drive(&mut network, &mut upload, 30);
    network.lose_answers = 2;
    let stored = until_stored(&mut network, &mut upload);
    assert_eq!(stored.image, image);
    assert!(!stored.reboot);
    assert!(matches!(upload.stage(), Stage::Storing { .. }));
    network.talker.finish_firmware(true);
    drive(&mut network, &mut upload, 100);
    assert_eq!(upload.stage(), Stage::Done);
    assert!(!network.talker.uploading());

    assert!(let_go(&mut network, object.index));
}

/// Whether the talker's lock was let go: unlocked, its running streams
/// refuse an upload.
fn let_go(network: &mut Network, index: u16) -> bool {
    let again = network.controller.start_operation(
        network.now,
        TALKER,
        DescriptorType::MEMORY_OBJECT,
        index,
        atdecc::descriptor::MemoryObjectOperation::UPLOAD.0,
        &64u64.to_be_bytes(),
    );
    finish(network, again) == Outcome::Refused(Refusal::Aem(AemStatus::STREAM_IS_RUNNING))
}

#[test]
fn an_upload_to_restart_on_is_done_when_stored() {
    use atdecc::upload::{Stage, Upload};
    let image: Vec<u8> = (0..700).map(|at| at as u8).collect();
    let (mut network, read) = firmware_talker();
    let object = firmware_object(&read);
    let now = network.now;
    let mut upload = Upload::start(
        &mut network.controller,
        now,
        TALKER,
        &object,
        image.clone(),
        true,
    );
    let stored = until_stored(&mut network, &mut upload);
    assert!(stored.reboot);
    // Gone to restart before saying how storing went: done all the same.
    drive(&mut network, &mut upload, 50);
    assert!(matches!(upload.stage(), Stage::Storing { .. }));
    let now = network.now;
    assert!(upload.handle_gone(&mut network.controller, now, TALKER));
    assert_eq!(upload.stage(), Stage::Done);
}

#[test]
fn an_image_that_fails_its_check_fails_the_upload() {
    use atdecc::upload::{Failure, Stage, Upload};
    let image = vec![0xe9; 1200];
    let (mut network, read) = firmware_talker();
    let object = firmware_object(&read);
    let now = network.now;
    let mut upload = Upload::start(&mut network.controller, now, TALKER, &object, image, true);
    until_stored(&mut network, &mut upload);
    network.talker.finish_firmware(false);
    drive(&mut network, &mut upload, 100);
    assert_eq!(upload.stage(), Stage::Failed(Failure::Rejected));
    // Not restarting after all, it lets the lock go.
    assert!(let_go(&mut network, object.index));
}

#[test]
fn an_upload_stops_when_asked() {
    use atdecc::upload::{Stage, Upload};
    let image: Vec<u8> = (0..4000).map(|at| (at % 256) as u8).collect();
    let (mut network, read) = firmware_talker();
    let object = firmware_object(&read);
    let now = network.now;
    let mut upload = Upload::start(&mut network.controller, now, TALKER, &object, image, false);
    for _ in 0..400 {
        drive(&mut network, &mut upload, 5);
        if matches!(upload.stage(), Stage::Writing { sent, .. } if sent > 0) {
            break;
        }
    }
    assert!(network.talker.uploading());
    let now = network.now;
    assert!(upload.abort(&mut network.controller, now));
    assert_eq!(upload.stage(), Stage::Aborting);
    drive(&mut network, &mut upload, 100);
    assert_eq!(upload.stage(), Stage::Aborted);
    assert!(!network.talker.uploading());
    assert_eq!(network.talker.take_stored_firmware(), None);
    assert!(let_go(&mut network, object.index));
}

#[test]
fn an_image_too_long_for_the_object_is_not_sent() {
    use atdecc::upload::{Failure, Stage, Upload};
    let (mut network, read) = firmware_talker();
    let object = firmware_object(&read);
    let now = network.now;
    let mut upload = Upload::start(
        &mut network.controller,
        now,
        TALKER,
        &object,
        vec![0; 4097],
        false,
    );
    assert_eq!(upload.stage(), Stage::Failed(Failure::DoesNotFit));
    drive(&mut network, &mut upload, 100);
    assert!(!network.talker.uploading());
    assert!(let_go(&mut network, object.index));
}

/// AAF at 48 kHz, 2 channels of 32-bit, 6 samples a frame.
const AAF_48K_2CH: StreamFormat = StreamFormat(0x0205_0220_0080_6000);

/// A mapping as ADD_AUDIO_MAPPINGS and REMOVE_AUDIO_MAPPINGS carry it, on stream port input 0.
fn mapping(stream_channel: u16, cluster_offset: u16) -> Vec<u8> {
    let mut payload = vec![0x00, 0x0e, 0, 0, 0, 1, 0, 0];
    for field in [0, stream_channel, cluster_offset, 0] {
        payload.extend_from_slice(&field.to_be_bytes());
    }
    payload
}

/// GET_SAMPLING_RATE and GET_CLOCK_SOURCE carry the descriptor alone (1722.1-2021, 7.4.22 and 7.4.23), and every answer has what is current.
#[test]
fn a_standard_get_sampling_rate_and_clock_source_are_answered() {
    use atdecc::aecp::AemCommandType;

    let mut entity = Entity::new(model(TALKER, "Talker", true), &[(STREAM, DESTINATION)]);
    entity.start(Instant::ZERO);
    let (status, rate) = ask(
        &mut entity,
        AemCommandType::GET_SAMPLING_RATE,
        &[0, 2, 0, 0],
    );
    assert_eq!(
        (status, rate),
        (AemStatus::SUCCESS, vec![0, 2, 0, 0, 0, 0, 0xbb, 0x80])
    );
    let (status, rate) = ask(
        &mut entity,
        AemCommandType::SET_SAMPLING_RATE,
        &[0, 2, 0, 0, 0, 0, 0xac, 0x44],
    );
    assert_eq!(status, AemStatus::BAD_ARGUMENTS, "44.1 kHz isn't listed");
    assert_eq!(&rate[4..], &48_000u32.to_be_bytes(), "the current rate");
    let (status, _) = ask(
        &mut entity,
        AemCommandType::GET_SAMPLING_RATE,
        &[0, 2, 0, 1],
    );
    assert_eq!(status, AemStatus::NO_SUCH_DESCRIPTOR, "one audio unit");
    let (status, source) = ask(
        &mut entity,
        AemCommandType::GET_CLOCK_SOURCE,
        &[0, 0x24, 0, 0],
    );
    assert_eq!((status, source.len()), (AemStatus::SUCCESS, 8));
}

/// A rate change would move a bound input from under its talker, so it waits (Basic Audio §5).
#[test]
fn the_rate_stays_while_a_stream_runs() {
    use atdecc::aecp::AemCommandType;

    const AAF_96K_8CH: StreamFormat = StreamFormat(0x0207_0220_0200_c000);
    let mut model = model(TALKER, "Listener", false);
    model.sampling_rates = vec![48_000, 96_000];
    model.inputs[0].formats = vec![AAF_48K_8CH, AAF_96K_8CH];
    let mut entity = Entity::new(model, &[]);
    entity.start(Instant::ZERO);
    entity.restore_binding(
        Instant::ZERO,
        0,
        atdecc::entity::InputBinding {
            talker: LISTENER,
            talker_unique_id: 0,
            controller: EntityId(0x0200_00ff_fe00_0001),
            flags: atdecc::AcmpFlags::empty(),
        },
    );
    while entity.poll_transmit().is_some() {}
    let (status, rate) = ask(
        &mut entity,
        AemCommandType::SET_SAMPLING_RATE,
        &[0, 2, 0, 0, 0, 1, 0x77, 0x00],
    );
    assert_eq!(status, AemStatus::STREAM_IS_RUNNING);
    assert_eq!(&rate[4..], &48_000u32.to_be_bytes());
    assert_eq!(entity.model().inputs[0].current_format, AAF_48K_8CH);
}

/// An input's mappings name the channels its current format carries, whatever its clusters (Basic Audio §5).
#[test]
fn mappings_keep_to_the_channels_the_format_carries() {
    use atdecc::aecp::AemCommandType;

    // Eight clusters, the stream in two channels: channel 5 isn't carried.
    let mut model = model(TALKER, "Listener", false);
    model.inputs[0].formats = vec![AAF_48K_8CH, AAF_48K_2CH];
    model.inputs[0].current_format = AAF_48K_2CH;
    let mut entity = Entity::new(model, &[]);
    entity.start(Instant::ZERO);
    while entity.poll_transmit().is_some() {}
    let (status, _) = ask(
        &mut entity,
        AemCommandType::REMOVE_AUDIO_MAPPINGS,
        &mapping(5, 5),
    );
    assert_eq!(status, AemStatus::SUCCESS, "one it doesn't carry may go");
    let (status, _) = ask(
        &mut entity,
        AemCommandType::ADD_AUDIO_MAPPINGS,
        &mapping(5, 5),
    );
    assert_eq!(status, AemStatus::BAD_ARGUMENTS);
    // Two clusters, the stream in eight channels: channel 5 is.
    let mut model = model_of_two_clusters();
    model.inputs[0].current_format = AAF_48K_8CH;
    let mut entity = Entity::new(model, &[]);
    entity.start(Instant::ZERO);
    while entity.poll_transmit().is_some() {}
    let (status, _) = ask(
        &mut entity,
        AemCommandType::REMOVE_AUDIO_MAPPINGS,
        &mapping(1, 1),
    );
    assert_eq!(status, AemStatus::SUCCESS);
    let (status, _) = ask(
        &mut entity,
        AemCommandType::ADD_AUDIO_MAPPINGS,
        &mapping(5, 1),
    );
    assert_eq!(status, AemStatus::SUCCESS);
}

fn model_of_two_clusters() -> EndpointModel {
    let mut model = model(TALKER, "Listener", false);
    model.inputs[0].channels = 2;
    model
}

/// Each audio cluster states its stream's path latency, an output's as the unit's own signal.
#[test]
fn audio_clusters_state_their_latency() {
    use atdecc::aecp::AemCommandType;

    let mut entity = Entity::new(model(TALKER, "Talker", true), &[(STREAM, DESTINATION)]);
    entity.start(Instant::ZERO);
    entity.set_audio_latency(false, 0, 2_500_000);
    let (status, cluster) = ask(
        &mut entity,
        AemCommandType::READ_DESCRIPTOR,
        &[0, 0, 0, 0, 0x00, 0x14, 0, 0],
    );
    assert_eq!(status, AemStatus::SUCCESS);
    let u16_at = |at: usize| u16::from_be_bytes([cluster[4 + at], cluster[5 + at]]);
    let u32_at = |at: usize| u32::from_be_bytes(cluster[4 + at..8 + at].try_into().unwrap());
    assert_eq!(u16_at(70), 0x0002, "signal_type: AUDIO_UNIT");
    assert_eq!((u32_at(76), u32_at(80)), (2_500_000, 2_500_000));
}

/// The answers `entity` sent of `command_type`, unsolicited or not.
fn answers_of(entity: &mut Entity, command_type: atdecc::AemCommandType) -> Vec<Answer> {
    aem_answers(entity)
        .into_iter()
        .filter(|answer| answer.command_type == command_type)
        .collect()
}

/// The AEM frames `entity` sent: to where, their header and command, and whether unsolicited.
fn aem_frames(entity: &mut Entity) -> Vec<(MacAddress, AecpHeader, atdecc::AemCommandType, bool)> {
    std::iter::from_fn(|| entity.poll_transmit())
        .filter_map(|(destination, bytes)| {
            let pdu = atdecc::AemPdu::decode(&bytes).ok()?;
            Some((destination, pdu.header, pdu.command_type, pdu.unsolicited))
        })
        .collect()
}

/// Sends `entity` an AEM command, leaving all it sends to be read.
fn send_aem(
    entity: &mut Entity,
    now: Instant,
    (controller, mac): (EntityId, MacAddress),
    command_type: atdecc::AemCommandType,
    payload: &[u8],
) {
    let command = atdecc::AemPdu {
        header: AecpHeader {
            message_type: AecpMessageType::AEM_COMMAND,
            status: 0,
            target_entity_id: entity.model().entity_id,
            controller_entity_id: controller,
            sequence_id: 9,
        },
        unsolicited: false,
        controller_request: false,
        command_type,
        payload,
    };
    let mut out = [0; 1500];
    let length = command.encode(&mut out).unwrap();
    entity.handle_frame(now, mac, &out[..length]);
}

/// A registered controller that says nothing for 30 s is asked whether it
/// is there, twice, and dropped if it does not answer; one that answers
/// stays (AVB Core §5.3).
#[test]
fn a_silent_controller_is_asked_and_dropped_unless_it_answers() {
    use atdecc::AemCommandType as Aem;

    let mut talker = Entity::new(model(TALKER, "Talker", true), &[(STREAM, DESTINATION)]);
    talker.start(Instant::ZERO);
    let start = Instant::ZERO;
    let register = Aem::REGISTER_UNSOLICITED_NOTIFICATION;
    for controller in [FIRST, SECOND] {
        aem(&mut talker, start, controller, register, &[0; 4]);
    }
    let quiet = start + Duration::from_secs(30);
    assert!(talker.poll_timeout().is_some_and(|at| at <= quiet));
    talker.handle_timeout(quiet);
    let asked: Vec<(MacAddress, AecpHeader)> = aem_frames(&mut talker)
        .into_iter()
        .filter(|(_, header, command, _)| {
            *command == Aem::CONTROLLER_AVAILABLE
                && header.message_type == AecpMessageType::AEM_COMMAND
        })
        .map(|(destination, header, _, _)| (destination, header))
        .collect();
    assert_eq!(asked.len(), 2, "{asked:?}");
    for (destination, header) in &asked {
        assert_eq!(header.controller_entity_id, TALKER);
        let expected = if header.target_entity_id == FIRST.0 {
            FIRST.1
        } else {
            SECOND.1
        };
        assert_eq!(*destination, expected);
    }
    // FIRST answers; SECOND never does, and is asked once more.
    let (_, header) = asked
        .iter()
        .find(|(_, header)| header.target_entity_id == FIRST.0)
        .unwrap();
    let answer = atdecc::AemPdu {
        header: AecpHeader {
            message_type: AecpMessageType::AEM_RESPONSE,
            ..*header
        },
        unsolicited: false,
        controller_request: false,
        command_type: Aem::CONTROLLER_AVAILABLE,
        payload: &[],
    };
    let mut out = [0; 64];
    let length = answer.encode(&mut out).unwrap();
    talker.handle_frame(quiet, FIRST.1, &out[..length]);
    let again = quiet + Duration::from_millis(250);
    talker.handle_timeout(again);
    let asked: Vec<EntityId> = aem_frames(&mut talker)
        .into_iter()
        .filter(|(_, _, command, _)| *command == Aem::CONTROLLER_AVAILABLE)
        .map(|(_, header, _, _)| header.target_entity_id)
        .collect();
    assert_eq!(asked, [SECOND.0]);
    talker.handle_timeout(again + Duration::from_millis(250));
    // Only FIRST hears a change now.
    talker.set_output_reservation(
        0,
        OutputReservation {
            ready_listeners: 1,
            registering: true,
        },
    );
    let told: Vec<EntityId> = answers_of(&mut talker, Aem::GET_STREAM_INFO)
        .into_iter()
        .filter(|answer| answer.unsolicited)
        .map(|answer| answer.controller)
        .collect();
    assert_eq!(told, [FIRST.0]);
}

/// The real controller answers CONTROLLER_AVAILABLE, so it stays
/// registered however long it is quiet.
#[test]
fn a_controller_that_answers_stays_registered() {
    let mut network = Network::new();
    network.controller.discover(None);
    network.run(3000);
    network.entity_events.clear();
    network.run(95_000);
    let now = network.now;
    network.talker.set_output_reservation(
        0,
        OutputReservation {
            ready_listeners: 1,
            registering: true,
        },
    );
    let told = answers_of(&mut network.talker, atdecc::AemCommandType::GET_STREAM_INFO);
    assert!(
        told.iter().any(|answer| answer.unsolicited),
        "still registered at {now:?}"
    );
}

/// Each registered controller's notifications count their own sequence
/// IDs, and a controller's own change is not told back to it (AVB Core
/// §5.3).
#[test]
fn each_controller_hears_its_own_sequence() {
    use atdecc::AemCommandType as Aem;

    let mut talker = Entity::new(model(TALKER, "Talker", true), &[(STREAM, DESTINATION)]);
    talker.start(Instant::ZERO);
    let now = Instant::ZERO;
    let register = Aem::REGISTER_UNSOLICITED_NOTIFICATION;
    aem(&mut talker, now, FIRST, register, &[0; 4]);
    let name = |text: &str| {
        let mut payload = vec![0; 8 + 64];
        payload[..2].copy_from_slice(&DescriptorType::ENTITY.0.to_be_bytes());
        payload[8..8 + text.len()].copy_from_slice(text.as_bytes());
        payload
    };
    // FIRST's change before SECOND registers, then two of SECOND's and one of FIRST's.
    send_aem(&mut talker, now, FIRST, Aem::SET_NAME, &name("One"));
    aem(&mut talker, now, SECOND, register, &[0; 4]);
    for text in ["Two", "Three"] {
        send_aem(&mut talker, now, SECOND, Aem::SET_NAME, &name(text));
    }
    send_aem(&mut talker, now, FIRST, Aem::SET_NAME, &name("Four"));
    let frames = aem_frames(&mut talker);
    let sequences = |controller: EntityId| -> Vec<u16> {
        frames
            .iter()
            .filter(|(_, header, command, unsolicited)| {
                *unsolicited
                    && *command == Aem::SET_NAME
                    && header.controller_entity_id == controller
            })
            .map(|(_, header, _, _)| header.sequence_id)
            .collect()
    };
    assert_eq!(sequences(FIRST.0), [1, 2]);
    assert_eq!(sequences(SECOND.0), [1]);
}

/// Reading notifies no one, a change only once it changes something, and
/// locking and unlocking are told to the others (AVB Core §5.3).
#[test]
fn only_changes_are_notified() {
    use atdecc::AemCommandType as Aem;

    let mut talker = Entity::new(model(TALKER, "Talker", true), &[(STREAM, DESTINATION)]);
    talker.start(Instant::ZERO);
    let now = Instant::ZERO;
    let register = Aem::REGISTER_UNSOLICITED_NOTIFICATION;
    for controller in [FIRST, SECOND] {
        aem(&mut talker, now, controller, register, &[0; 4]);
    }
    let unsolicited = |talker: &mut Entity| {
        aem_answers(talker)
            .into_iter()
            .filter(|answer| answer.unsolicited)
            .map(|answer| (answer.controller, answer.command_type))
            .collect::<Vec<_>>()
    };
    let name = [0, 0, 0, 0, 0, 0, 0, 0];
    send_aem(&mut talker, now, FIRST, Aem::GET_NAME, &name);
    let rate = [0x00, 0x02, 0, 0];
    send_aem(&mut talker, now, FIRST, Aem::GET_SAMPLING_RATE, &rate);
    let source = [0x00, 0x24, 0, 0];
    send_aem(&mut talker, now, FIRST, Aem::GET_CLOCK_SOURCE, &source);
    assert_eq!(unsolicited(&mut talker), []);
    // The rate it has already.
    let same = [0x00, 0x02, 0, 0, 0, 0, 0xbb, 0x80];
    send_aem(&mut talker, now, FIRST, Aem::SET_SAMPLING_RATE, &same);
    assert_eq!(unsolicited(&mut talker), []);
    let lock = lock_entity(DescriptorType::ENTITY, false);
    send_aem(&mut talker, now, FIRST, Aem::LOCK_ENTITY, &lock);
    assert_eq!(unsolicited(&mut talker), [(SECOND.0, Aem::LOCK_ENTITY)]);
    // Renewing changes nothing; unlocking does.
    send_aem(&mut talker, now, FIRST, Aem::LOCK_ENTITY, &lock);
    assert_eq!(unsolicited(&mut talker), []);
    let unlock = lock_entity(DescriptorType::ENTITY, true);
    send_aem(&mut talker, now, FIRST, Aem::LOCK_ENTITY, &unlock);
    assert_eq!(unsolicited(&mut talker), [(SECOND.0, Aem::LOCK_ENTITY)]);
}

/// The entity has one configuration, 0: GET_CONFIGURATION names it and
/// SET_CONFIGURATION takes nothing else, nor anything while a stream runs
/// (AVB Core §5.4).
#[test]
fn an_entity_keeps_its_one_configuration() {
    use atdecc::AemCommandType as Aem;

    let mut listener = Entity::new(model(LISTENER, "Listener", false), &[]);
    listener.start(Instant::ZERO);
    let now = Instant::ZERO;
    let get = aem(&mut listener, now, FIRST, Aem::GET_CONFIGURATION, &[]);
    assert_eq!(
        (get.status, get.payload.as_slice()),
        (AemStatus::SUCCESS, &[0u8; 4][..])
    );
    let set = |listener: &mut Entity, configuration: u8| {
        aem(
            listener,
            now,
            FIRST,
            Aem::SET_CONFIGURATION,
            &[0, 0, 0, configuration],
        )
        .status
    };
    assert_eq!(set(&mut listener, 0), AemStatus::SUCCESS);
    assert_eq!(set(&mut listener, 1), AemStatus::BAD_ARGUMENTS);
    bind(&mut listener, now);
    assert_eq!(set(&mut listener, 0), AemStatus::STREAM_IS_RUNNING);
}

/// Binds `listener`'s input 0 to the talker's output 0, for FIRST.
fn bind(listener: &mut Entity, now: Instant) {
    let status = bind_command(listener, now, AcmpMessageType::BIND_RX_COMMAND, FIRST);
    assert_eq!(status, AcmpStatus::SUCCESS);
    while listener.poll_transmit().is_some() {}
}

/// STOP_STREAMING holds a bound input's stream, STREAMING_WAIT set, and
/// START_STREAMING lets it go on; the program and the other controllers
/// hear each, and an output has neither (AVB Core §5.4).
#[test]
fn a_bound_input_stops_and_starts() {
    use atdecc::AemCommandType as Aem;

    let mut listener = Entity::new(model(LISTENER, "Listener", false), &[]);
    listener.start(Instant::ZERO);
    let now = Instant::ZERO;
    aem(
        &mut listener,
        now,
        SECOND,
        Aem::REGISTER_UNSOLICITED_NOTIFICATION,
        &[0; 4],
    );
    let input = [0x00, 0x05, 0, 0];
    // Unbound, it has nothing to stop.
    let stop = aem(&mut listener, now, FIRST, Aem::STOP_STREAMING, &input);
    assert_eq!(stop.status, AemStatus::SUCCESS);
    bind(&mut listener, now);
    while listener.poll_event().is_some() {}
    let waiting = |listener: &mut Entity| {
        let info = aem(
            listener,
            now,
            FIRST,
            Aem::GET_STREAM_INFO,
            &[0x00, 0x05, 0, 0],
        );
        u32::from_be_bytes(info.payload[4..8].try_into().unwrap()) & 0x8 != 0
    };
    assert!(!waiting(&mut listener));
    send_aem(&mut listener, now, FIRST, Aem::STOP_STREAMING, &input);
    assert_eq!(
        listener.poll_event(),
        Some(EntityEvent::InputStreaming {
            index: 0,
            streaming: false
        })
    );
    let answers = aem_answers(&mut listener);
    let stopped = answers.iter().find(|answer| !answer.unsolicited).unwrap();
    assert_eq!(
        (stopped.command_type, stopped.status),
        (Aem::STOP_STREAMING, AemStatus::SUCCESS)
    );
    let told: Vec<EntityId> = answers
        .iter()
        .filter(|answer| answer.unsolicited && answer.command_type == Aem::GET_STREAM_INFO)
        .map(|answer| answer.controller)
        .collect();
    assert_eq!(told, [SECOND.0]);
    assert!(waiting(&mut listener));
    let start = aem(&mut listener, now, FIRST, Aem::START_STREAMING, &input);
    assert_eq!(start.status, AemStatus::SUCCESS);
    assert!(!waiting(&mut listener));
    let missing = aem(
        &mut listener,
        now,
        FIRST,
        Aem::START_STREAMING,
        &[0x00, 0x05, 0, 1],
    );
    assert_eq!(missing.status, AemStatus::NO_SUCH_DESCRIPTOR);
}

/// GET_DYNAMIC_INFO answers each GET it carries as that GET would, in
/// order, as the controller encodes and reads them.
#[test]
fn dynamic_info_answers_each_get() {
    use atdecc::AemCommandType as Aem;
    use atdecc::aem::{DynamicQuery, dynamic_infos, encode_get_dynamic_info};

    let mut talker = Entity::new(model(TALKER, "Talker", true), &[(STREAM, DESTINATION)]);
    talker.start(Instant::ZERO);
    let queries = [
        DynamicQuery::Name {
            descriptor_type: DescriptorType::ENTITY,
            index: 0,
            name_index: 0,
        },
        DynamicQuery::StreamFormat {
            descriptor_type: DescriptorType::STREAM_OUTPUT,
            index: 0,
        },
        DynamicQuery::SamplingRate {
            descriptor_type: DescriptorType::AUDIO_UNIT,
            index: 0,
        },
        DynamicQuery::ClockSource { domain: 0 },
        DynamicQuery::StreamFormat {
            descriptor_type: DescriptorType::STREAM_OUTPUT,
            index: 9,
        },
    ];
    let addressing = atdecc::aem::Addressing {
        target: TALKER,
        controller: FIRST.0,
        sequence_id: 4,
    };
    let mut out = [0; 1500];
    let length = encode_get_dynamic_info(addressing, 0, &queries, &mut out).unwrap();
    talker.handle_frame(Instant::ZERO, FIRST.1, &out[..length]);
    let answer = answers_of(&mut talker, Aem::GET_DYNAMIC_INFO).remove(0);
    assert_eq!(answer.status, AemStatus::SUCCESS);
    let infos: Vec<_> = dynamic_infos(&answer.payload).collect();
    assert_eq!(infos.len(), 5);
    assert_eq!(&infos[0].data[8..14], b"Talker");
    assert_eq!(infos[1].data[4..12], AAF_48K_8CH.0.to_be_bytes());
    assert_eq!(infos[2].data[4..8], 48_000u32.to_be_bytes());
    assert_eq!(infos[3].command_type, Aem::GET_CLOCK_SOURCE);
    assert_eq!(infos[3].data[4..6], [0, 0]);
    assert_eq!(infos[4].status, AemStatus::NO_SUCH_DESCRIPTOR);
    assert!(
        infos[..4]
            .iter()
            .all(|info| info.status == AemStatus::SUCCESS)
    );
}

/// Every name its descriptors have is read and set, kept over the
/// descriptor's, and listed for the program to keep (AVB Core §5.1, §5.4).
#[test]
fn every_name_is_read_and_set() {
    use atdecc::AemCommandType as Aem;

    let mut talker = Entity::new(model(TALKER, "Talker", true), &[(STREAM, DESTINATION)]);
    talker.start(Instant::ZERO);
    let now = Instant::ZERO;
    let name = |descriptor: DescriptorType, index: u16, name_index: u16, text: &str| {
        let mut payload = vec![0; 8 + 64];
        payload[..2].copy_from_slice(&descriptor.0.to_be_bytes());
        payload[2..4].copy_from_slice(&index.to_be_bytes());
        payload[4..6].copy_from_slice(&name_index.to_be_bytes());
        payload[8..8 + text.len()].copy_from_slice(text.as_bytes());
        payload
    };
    let read = |talker: &mut Entity, descriptor: DescriptorType, index: u16, name_index: u16| {
        let answer = aem(
            talker,
            now,
            FIRST,
            Aem::GET_NAME,
            &name(descriptor, index, name_index, "")[..8],
        );
        let text = answer.payload.get(8..).map(|field| {
            String::from_utf8_lossy(field)
                .trim_end_matches('\0')
                .to_string()
        });
        (answer.status, text)
    };
    assert_eq!(
        read(&mut talker, DescriptorType::AUDIO_UNIT, 0, 0),
        (AemStatus::SUCCESS, Some("Audio".into()))
    );
    assert_eq!(
        read(&mut talker, DescriptorType::CLOCK_DOMAIN, 0, 0),
        (AemStatus::SUCCESS, Some("Clock Domain".into()))
    );
    assert_eq!(
        read(&mut talker, DescriptorType::AUDIO_UNIT, 0, 1).0,
        AemStatus::BAD_ARGUMENTS
    );
    assert_eq!(
        read(&mut talker, DescriptorType::AUDIO_UNIT, 1, 0).0,
        AemStatus::NO_SUCH_DESCRIPTOR
    );
    assert_eq!(
        read(&mut talker, DescriptorType::STREAM_PORT_OUTPUT, 0, 0).0,
        AemStatus::NOT_SUPPORTED
    );
    let set = aem(
        &mut talker,
        now,
        FIRST,
        Aem::SET_NAME,
        &name(DescriptorType::CLOCK_DOMAIN, 0, 0, "House clock"),
    );
    assert_eq!(set.status, AemStatus::SUCCESS);
    assert_eq!(talker.poll_event(), Some(EntityEvent::NameChanged));
    assert_eq!(
        read(&mut talker, DescriptorType::CLOCK_DOMAIN, 0, 0),
        (AemStatus::SUCCESS, Some("House clock".into()))
    );
    let (status, descriptor) = ask(
        &mut talker,
        Aem::READ_DESCRIPTOR,
        &[0, 0, 0, 0, 0x00, 0x24, 0, 0],
    );
    assert_eq!(status, AemStatus::SUCCESS);
    assert_eq!(&descriptor[8..19], b"House clock");
    let kept: Vec<(DescriptorType, u16, String)> = talker
        .descriptor_names()
        .map(|(descriptor, index, name)| (descriptor, index, name.to_string()))
        .collect();
    assert_eq!(
        kept,
        [(DescriptorType::CLOCK_DOMAIN, 0, "House clock".to_string())]
    );
    // A new entity takes it back.
    let mut again = Entity::new(model(TALKER, "Talker", true), &[(STREAM, DESTINATION)]);
    again.restore_name(DescriptorType::CLOCK_DOMAIN, 0, "House clock");
    assert_eq!(
        read(&mut again, DescriptorType::CLOCK_DOMAIN, 0, 0),
        (AemStatus::SUCCESS, Some("House clock".into()))
    );
}

/// A stream input states a buffer_length of at least 2 126 000 ns, or what
/// the program says it buffers (AVB Core §5.1).
#[test]
fn an_input_states_its_buffer_length() {
    use atdecc::AemCommandType as Aem;

    let mut listener = Entity::new(model(LISTENER, "Listener", false), &[]);
    let buffer_length = |listener: &mut Entity| {
        let answer = aem(
            listener,
            Instant::ZERO,
            FIRST,
            Aem::READ_DESCRIPTOR,
            &[0, 0, 0, 0, 0x00, 0x05, 0, 0],
        );
        u32::from_be_bytes(answer.payload[4 + 128..4 + 132].try_into().unwrap())
    };
    assert_eq!(buffer_length(&mut listener), 2_126_000);
    listener.set_buffer_length(0, 60_000_000);
    assert_eq!(buffer_length(&mut listener), 60_000_000);
    listener.set_buffer_length(0, 1_000);
    assert_eq!(buffer_length(&mut listener), 2_126_000);
}

/// An entity says it supports the SR classes its streams' formats go in,
/// class A only where one does (AVB Core §5.1).
#[test]
fn an_entity_states_the_classes_of_its_formats() {
    let capabilities = |model: EndpointModel| {
        let entity = Entity::new(model, &[(STREAM, DESTINATION)]);
        let mut talker = entity;
        talker.start(Instant::ZERO);
        talker.handle_timeout(Instant::ZERO + Duration::from_secs(1));
        let adpdu = std::iter::from_fn(|| talker.poll_transmit())
            .find_map(|(_, bytes)| Adpdu::decode(&bytes).ok())
            .unwrap();
        adpdu.entity_capabilities
    };
    let class_a = capabilities(model(TALKER, "Talker", true));
    assert!(class_a.contains(EntityCapabilities::CLASS_A_SUPPORTED));
    assert!(!class_a.contains(EntityCapabilities::CLASS_B_SUPPORTED));
    let mut video = model(TALKER, "Talker", true);
    let mjpeg = StreamFormat(0x0302_0080_0001_a05a);
    video.outputs[0] = StreamModel {
        name: "Camera".into(),
        formats: vec![mjpeg],
        current_format: mjpeg,
        channels: 0,
        unit: 0,
    };
    let class_b = capabilities(video);
    assert!(!class_b.contains(EntityCapabilities::CLASS_A_SUPPORTED));
    assert!(class_b.contains(EntityCapabilities::CLASS_B_SUPPORTED));
}

/// Audio streams on another unit index get an AUDIO_UNIT of their own,
/// their ports following those of the units before (Basic Video BV-62).
#[test]
fn audio_streams_sit_on_the_unit_they_name() {
    use atdecc::AemCommandType as Aem;

    let mut model = model(TALKER, "Talker", true);
    model.outputs.push(StreamModel {
        unit: 1,
        ..stream("Playback")
    });
    model.outputs.push(stream("Call"));
    let mut talker = Entity::new(
        model,
        &[
            (STREAM, DESTINATION),
            (STREAM, DESTINATION),
            (STREAM, DESTINATION),
        ],
    );
    let read = |talker: &mut Entity, descriptor: DescriptorType, index: u16| {
        let mut payload = [0; 8];
        payload[4..6].copy_from_slice(&descriptor.0.to_be_bytes());
        payload[6..8].copy_from_slice(&index.to_be_bytes());
        let answer = aem(talker, Instant::ZERO, FIRST, Aem::READ_DESCRIPTOR, &payload);
        (answer.status, answer.payload[4..].to_vec())
    };
    let u16_at = |octets: &[u8], at: usize| u16::from_be_bytes([octets[at], octets[at + 1]]);
    let (_, configuration) = read(&mut talker, DescriptorType::CONFIGURATION, 0);
    let counts = u16_at(&configuration, 70);
    let units = (0..usize::from(counts))
        .map(|at| {
            (
                u16_at(&configuration, 74 + 4 * at),
                u16_at(&configuration, 76 + 4 * at),
            )
        })
        .find(|(kind, _)| *kind == DescriptorType::AUDIO_UNIT.0);
    assert_eq!(units, Some((DescriptorType::AUDIO_UNIT.0, 2)));
    // Unit 0 has outputs 0 and 2 as ports 0 and 1; unit 1 has output 1 as port 2.
    let (_, first) = read(&mut talker, DescriptorType::AUDIO_UNIT, 0);
    assert_eq!((u16_at(&first, 76), u16_at(&first, 78)), (2, 0));
    let (_, second) = read(&mut talker, DescriptorType::AUDIO_UNIT, 1);
    assert_eq!(&second[4..11], b"Audio 2");
    assert_eq!((u16_at(&second, 76), u16_at(&second, 78)), (1, 2));
    let (_, port) = read(&mut talker, DescriptorType::STREAM_PORT_OUTPUT, 2);
    assert_eq!(
        u16_at(&port, 14),
        16,
        "port 2's first cluster, after 16 channels"
    );
    let (_, map) = read(&mut talker, DescriptorType::AUDIO_MAP, 2);
    assert_eq!(u16_at(&map, 8), 1, "port 2 maps output 1");
    let (_, cluster) = read(&mut talker, DescriptorType::AUDIO_CLUSTER, 16);
    assert_eq!(u16_at(&cluster, 72), 1, "its signal is AUDIO_UNIT 1");
    let (status, _) = read(&mut talker, DescriptorType::AUDIO_UNIT, 2);
    assert_eq!(status, AemStatus::NO_SUCH_DESCRIPTOR);
    let rate = aem(
        &mut talker,
        Instant::ZERO,
        FIRST,
        Aem::GET_SAMPLING_RATE,
        &[0x00, 0x02, 0, 1],
    );
    assert_eq!(rate.status, AemStatus::SUCCESS);
}

/// An entity taking over tells its registered controllers what differs
/// from the one before, here a stream's name (AVB Core §5.3).
#[test]
fn a_rebuilt_entity_tells_what_changed() {
    use atdecc::AemCommandType as Aem;

    let mut earlier = Entity::new(model(TALKER, "Talker", true), &[(STREAM, DESTINATION)]);
    earlier.start(Instant::ZERO);
    let now = Instant::ZERO;
    aem(
        &mut earlier,
        now,
        FIRST,
        Aem::REGISTER_UNSOLICITED_NOTIFICATION,
        &[0; 4],
    );
    let mut renamed = model(TALKER, "Talker", true);
    renamed.outputs[0].name = "Speakers".into();
    let mut made = Entity::new(renamed, &[(STREAM, DESTINATION)]);
    made.take_over(now, &earlier);
    made.notify_changes(&earlier);
    let told: Vec<Answer> = answers_of(&mut made, Aem::SET_NAME)
        .into_iter()
        .filter(|answer| answer.unsolicited)
        .collect();
    assert_eq!(told.len(), 1, "{told:?}");
    assert_eq!(told[0].controller, FIRST.0);
    assert_eq!(&told[0].payload[..4], &[0x00, 0x06, 0, 0]);
    assert_eq!(&told[0].payload[8..16], b"Speakers");
}

/// Video outputs on another unit index get a VIDEO_UNIT of their own, whose
/// clusters name it as their signal (Basic Video BV-62).
#[test]
fn video_streams_sit_on_the_unit_they_name() {
    use atdecc::aecp::AemCommandType;
    use atdecc::entity::{VideoCluster, VideoClusterFormat};

    const MJPEG: StreamFormat = StreamFormat(0x0302_0080_0001_a05a);
    let mut model = model(TALKER, "Talker", true);
    for (name, unit) in [("Camera", 0), ("Screen", 1)] {
        model.outputs.push(StreamModel {
            name: name.into(),
            formats: vec![MJPEG],
            current_format: MJPEG,
            channels: 0,
            unit,
        });
    }
    let mut talker = Entity::new(
        model,
        &[
            (STREAM, DESTINATION),
            (STREAM, DESTINATION),
            (STREAM, DESTINATION),
        ],
    );
    for stream in [1, 2] {
        let cluster = VideoCluster::new(
            VideoClusterFormat::MJPEG,
            vec![(1280, 720)],
            vec![30],
            40_000_000,
        );
        talker.set_video_clusters(false, stream, vec![cluster]);
    }
    let read = |talker: &mut Entity, kind: DescriptorType, index: u16| {
        let mut payload = vec![0, 0, 0, 0];
        payload.extend_from_slice(&kind.0.to_be_bytes());
        payload.extend_from_slice(&index.to_be_bytes());
        let (status, answer) = ask(talker, AemCommandType::READ_DESCRIPTOR, &payload);
        (
            status,
            answer.get(4..).map(<[u8]>::to_vec).unwrap_or_default(),
        )
    };
    let u16_at = |octets: &[u8], at: usize| u16::from_be_bytes([octets[at], octets[at + 1]]);
    let (_, configuration) = read(&mut talker, DescriptorType::CONFIGURATION, 0);
    let units = (0..usize::from(u16_at(&configuration, 70)))
        .map(|at| {
            (
                u16_at(&configuration, 74 + 4 * at),
                u16_at(&configuration, 76 + 4 * at),
            )
        })
        .find(|(kind, _)| *kind == DescriptorType::VIDEO_UNIT.0);
    assert_eq!(units, Some((DescriptorType::VIDEO_UNIT.0, 2)));
    let (_, first) = read(&mut talker, DescriptorType::VIDEO_UNIT, 0);
    assert_eq!((u16_at(&first, 76), u16_at(&first, 78)), (1, 1));
    let (_, second) = read(&mut talker, DescriptorType::VIDEO_UNIT, 1);
    assert_eq!(&second[4..11], b"Video 2");
    assert_eq!((u16_at(&second, 76), u16_at(&second, 78)), (1, 2));
    let (_, cluster) = read(&mut talker, DescriptorType::VIDEO_CLUSTER, 1);
    assert_eq!(
        (u16_at(&cluster, 70), u16_at(&cluster, 72)),
        (DescriptorType::VIDEO_UNIT.0, 1)
    );
    assert_eq!(
        read(&mut talker, DescriptorType::VIDEO_UNIT, 2).0,
        AemStatus::NO_SUCH_DESCRIPTOR
    );
}
