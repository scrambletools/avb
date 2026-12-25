//! An ATDECC talker or listener entity (IEEE 1722.1-2021 with Milan 1.3):
//! it advertises itself with ADP, answers the AEM commands controllers
//! send, and connects its streams with Milan's ACMP, a listener probing
//! the talker it is bound to.
//!
//! Like the controller it does no I/O: the caller hands it frames and the
//! time, takes back frames to send and events, and tells it what it knows
//! of gPTP and stream reservation, which other parts of the program run.

mod call;
pub mod model;
mod video;

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::string::String;
use alloc::vec::Vec;
use core::time::Duration;

use avb_mrp::msrp::Domain;
use avb_net::MacAddress;

use crate::ADP_ACMP_MULTICAST;
use crate::acmp::{AcmpFlags, AcmpMessageType, AcmpStatus, Acmpdu};
use crate::adp::{
    AdpMessageType, Adpdu, EntityCapabilities, ListenerCapabilities, TalkerCapabilities,
};
use crate::aecp::{
    AaMode, AaStatus, AaTlv, AddressAccessPdu, AecpHeader, AecpMessageType, AemCommandType, AemPdu,
    AemStatus, VendorUniquePdu,
};
use crate::aem::{AudioMapping, AvbInfoFlags, MAX_AEM_PAYLOAD, NAME_LENGTH, StreamInfoFlags};
use crate::avtp::{read_u16, read_u32, read_u64};
use crate::descriptor::{DescriptorType, MemoryObjectOperation, MemoryObjectType};
use crate::id::{ClockIdentity, EntityId, StreamId};
use crate::lite::{LiteCommandType, LiteConfigFlags, LiteFlags, LiteStatus, STATUS_PROTOCOL_ID};
use crate::log::{LOG_ADDRESS, LogRing};
use crate::mvu::{MVU_PROTOCOL_ID, MilanFeatures, MvuCommandType, MvuStatus};
use crate::pdu::{self, Pdu};
use crate::profiles::{self, PROFILES_PROTOCOL_ID, Profile};
use crate::stream_format::StreamFormat;
use crate::time::Instant;

pub use call::{CallEvent, CallSettings};
use model::{BUFFER_LENGTH_AT, EntityState, ExtraMemory, name_field};
pub use model::{
    CRASH_DUMP_ADDRESS, ClockQuality, EndpointModel, FIRMWARE_ADDRESS, LOGO_ADDRESS,
    MEMORY_SEGMENT, MIN_BUFFER_LENGTH, StreamModel, VENDOR_LOGO_ADDRESS,
};
pub use video::{VideoChange, VideoCluster, VideoClusterFormat};

/// How long the advertisement stays valid, in units of 2 s.
const VALID_TIME: u8 = 31;
/// How often ENTITY_AVAILABLE goes out, well inside the valid time.
const ADVERTISE_INTERVAL: Duration = Duration::from_secs(10);
/// The longest wait before answering ENTITY_DISCOVER.
const DISCOVER_DELAY: Duration = Duration::from_millis(500);
/// How long a listener waits for its talker's PROBE_TX_RESPONSE, and
/// between probes once it has given up waiting (Milan 1.3, 5.5.3).
const PROBE_TIMEOUT: Duration = Duration::from_millis(200);
/// An output's destination before it has one, as while MAAP claims it.
pub const UNADDRESSED: MacAddress = MacAddress([0; 6]);
const PROBE_RETRY: Duration = Duration::from_secs(4);
/// The most controller changes to video clusters kept for a program that takes none.
const MOST_VIDEO_CHANGES: usize = 16;
/// How long a lock lasts without being renewed (Milan 1.3, 5.4.2.2).
const LOCK_TIME: Duration = Duration::from_secs(60);
/// LOCK_ENTITY's UNLOCK flag, in the low octet of its flags.
const LOCK_UNLOCK: u8 = 1;
/// The default max transit time of a class A stream.
const MAX_TRANSIT_TIME: u32 = 2_000_000;
/// A class B stream output's max transit time when none is set, in
/// nanoseconds, room for a Wi-Fi hop.
const MAX_TRANSIT_TIME_CLASS_B: u32 = 12_000_000;
/// A video stream output's max transit time when none is set: class B's
/// 50 ms (Basic Video §4, IEEE 1722-2016 Table 3).
const MAX_TRANSIT_TIME_VIDEO: u32 = 50_000_000;
/// The registered controllers an entity keeps (Milan 1.3, 5.4.2.20).
const MOST_REGISTERED: usize = 16;
/// How long a registered controller may send nothing before the entity asks it CONTROLLER_AVAILABLE (AVB Core §5.3).
const CONTROLLER_QUIET: Duration = Duration::from_secs(30);
/// How long the entity waits for an answer to its own AEM command, asking twice (IEEE 1722.1-2021, 9.2.1.2.5).
const AEM_TIMEOUT: Duration = Duration::from_millis(250);
/// The descriptors whose object_name, after their type and index, a controller may set (7.4.17): those it has with a name but the ENTITY, whose names are its own.
const NAMED: [DescriptorType; 12] = [
    DescriptorType::CONFIGURATION,
    DescriptorType::AUDIO_UNIT,
    DescriptorType::VIDEO_UNIT,
    DescriptorType::STREAM_INPUT,
    DescriptorType::STREAM_OUTPUT,
    DescriptorType::AVB_INTERFACE,
    DescriptorType::CLOCK_SOURCE,
    DescriptorType::MEMORY_OBJECT,
    DescriptorType::AUDIO_CLUSTER,
    DescriptorType::VIDEO_CLUSTER,
    DescriptorType::CONTROL,
    DescriptorType::CLOCK_DOMAIN,
];
/// The GET commands GET_DYNAMIC_INFO answers in one (7.4.76).
const DYNAMIC: [AemCommandType; 14] = [
    AemCommandType::GET_CONFIGURATION,
    AemCommandType::GET_STREAM_FORMAT,
    AemCommandType::GET_STREAM_INFO,
    AemCommandType::GET_NAME,
    AemCommandType::GET_SAMPLING_RATE,
    AemCommandType::GET_CLOCK_SOURCE,
    AemCommandType::GET_CONTROL,
    AemCommandType::GET_AVB_INFO,
    AemCommandType::GET_AS_PATH,
    AemCommandType::GET_COUNTERS,
    AemCommandType::GET_AUDIO_MAP,
    AemCommandType::GET_VIDEO_FORMAT,
    AemCommandType::GET_VIDEO_MAP,
    AemCommandType::GET_MAX_TRANSIT_TIME,
];
/// Before each dynamic_info: its data length, then its status and command type (Figure 7-94).
const DYNAMIC_INFO_HEADER: usize = 8;
/// The Milan specification this entity implements.
const MILAN_VERSION: [u8; 4] = [1, 3, 0, 0];

/// What the entity knows of gPTP on its interface, from whatever runs it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Gptp {
    pub grandmaster: ClockIdentity,
    pub domain: u8,
    /// Peer delay to the neighbor, in nanoseconds.
    pub propagation_delay: u32,
    pub as_capable: bool,
    /// The path from the grandmaster, as PATH_TRACE carries it.
    pub path: Vec<ClockIdentity>,
}

/// A stream output's reservation, from MSRP.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct OutputReservation {
    /// Listeners ready for the stream behind the port.
    pub ready_listeners: u16,
    /// The talker declares the stream.
    pub registering: bool,
}

/// A stream input's reservation, from MSRP.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct InputReservation {
    /// The talker's advertisement is registered.
    pub talker_registered: bool,
    /// Why and where the reservation failed, from a Talker Failed.
    pub failure: Option<(u8, u64)>,
    pub accumulated_latency: u32,
    /// The listener declares the stream.
    pub registering: bool,
}

/// What a stream input is bound to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InputBinding {
    pub talker: EntityId,
    pub talker_unique_id: u16,
    pub controller: EntityId,
    pub flags: AcmpFlags,
}

/// The stream a probe found for a bound input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProbedStream {
    pub stream_id: StreamId,
    pub destination: MacAddress,
    /// The VLAN the talker said, where zero means its SR class's.
    pub vlan_id: u16,
}

/// What happened that the program running the entity acts on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntityEvent {
    /// Identification starts or stops.
    Identify(bool),
    /// A controller bound a stream input to a talker's stream output.
    InputBound {
        index: u16,
        binding: InputBinding,
    },
    /// The probe found the bound talker's stream, or found it again.
    InputSettled {
        index: u16,
        stream: ProbedStream,
    },
    /// The input lost its talker's stream: unbound, or the talker left.
    InputUnsettled {
        index: u16,
    },
    InputUnbound {
        index: u16,
    },
    StreamFormatChanged {
        descriptor_type: DescriptorType,
        index: u16,
        format: StreamFormat,
    },
    SamplingRateChanged(u32),
    ClockSourceChanged(u16),
    /// A controller allowed or disallowed escalating streams to
    /// multicast in AVB Lite (SET_LITE_CONFIG).
    LiteConfigChanged {
        escalation_allowed: bool,
    },
    MaxTransitTimeChanged {
        index: u16,
        nanoseconds: u32,
    },
    /// A name changed, to be kept.
    NameChanged,
    /// A controller held a bound input's stream, which then presents nothing (STOP_STREAMING), or let it present again (START_STREAMING).
    InputStreaming {
        index: u16,
        streaming: bool,
    },
    /// A controller changed which of an input's stream channels its
    /// clusters take (ADD_AUDIO_MAPPINGS, REMOVE_AUDIO_MAPPINGS).
    MappingsChanged {
        index: u16,
    },
}

/// Where a bound input's probe stands (Milan 1.3, 5.5.3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Probe {
    /// Waiting to send a probe at this time.
    Due(Instant),
    /// Sent with this sequence ID, answered by this time.
    Waiting {
        sequence: u16,
        until: Instant,
    },
    Settled(ProbedStream),
}

#[derive(Debug, Clone)]
struct Input {
    binding: Option<InputBinding>,
    /// The bound stream's ID, as last found (AVB Core 4.1).
    bound_stream: Option<StreamId>,
    probe: Option<Probe>,
    /// The last probe found nothing, and the next waits its turn.
    unanswered: bool,
    /// The status of the last probe.
    probe_status: AcmpStatus,
    reservation: InputReservation,
    counters: [u32; 32],
}

/// The SR classes' VLAN unless an MSRP Domain says another (IEEE 802.1Q 35.2.2.8.4).
pub const SR_CLASS_VLAN: u16 = 2;

#[derive(Debug, Clone)]
struct Output {
    stream_id: StreamId,
    destination: MacAddress,
    /// The VLAN its stream is declared on.
    vlan_id: u16,
    reservation: OutputReservation,
    max_transit_time: u32,
    counters: [u32; 32],
}

impl Output {
    /// Whether it streams, as Milan has it (5.3.7.3): declared, with a
    /// listener ready for it.
    fn streaming(&self) -> bool {
        self.reservation.registering && self.reservation.ready_listeners > 0
    }
}

/// A stream output's max transit time when none is set, by its format.
fn default_transit(format: StreamFormat) -> u32 {
    if format.is_video() {
        MAX_TRANSIT_TIME_VIDEO
    } else if format.is_class_b() {
        MAX_TRANSIT_TIME_CLASS_B
    } else {
        MAX_TRANSIT_TIME
    }
}

/// An entity this one has heard advertise.
#[derive(Debug, Clone, Copy)]
struct Known {
    available_index: u32,
    expires: Instant,
}

/// A controller registered for unsolicited notifications.
#[derive(Debug, Clone, Copy)]
struct Registered {
    controller: EntityId,
    mac: MacAddress,
    /// The sequence ID of its last notification, its own (AVB Core §5.3).
    sequence: u16,
    /// When it last sent the entity a command, or answered one.
    heard: Instant,
    /// The CONTROLLER_AVAILABLE it has yet to answer.
    asked: Option<Asked>,
}

/// A CONTROLLER_AVAILABLE sent: its sequence ID, when the wait for its answer ends, and whether it was sent again.
#[derive(Debug, Clone, Copy)]
struct Asked {
    sequence: u16,
    until: Instant,
    again: bool,
}

/// A small xorshift generator for the random delays ADP calls for.
#[derive(Debug, Clone, Copy)]
struct Random(u64);

impl Random {
    fn up_to(&mut self, limit: Duration) -> Duration {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        let millis = limit.as_millis() as u64;
        Duration::from_millis(self.0 % (millis + 1))
    }
}

/// A talker or listener entity.
pub struct Entity {
    model: EndpointModel,
    available_index: u32,
    advertise_at: Option<Instant>,
    gptp: Gptp,
    identifying: bool,
    lock: Option<(EntityId, Instant)>,
    registered: Vec<Registered>,
    /// The sequence ID of its last AEM command, as CONTROLLER_AVAILABLE.
    aem_sequence: u16,
    acmp_sequence: u16,
    /// SR classes A and B's domains on its port, as GET_AVB_INFO tells them.
    sr_classes: [Domain; 2],
    /// What GET_LITE_STATUS answers, for an entity that supports AVB Lite.
    lite: Option<LiteStatus>,
    /// What GET_PROFILES lists.
    profiles: Vec<Profile>,
    outputs: Vec<Output>,
    inputs: Vec<Input>,
    /// The clock domain's counters: how often it locked and unlocked.
    clock_counters: [u32; 32],
    /// The AVB_INTERFACE's counters: how often its link went up and down,
    /// and its grandmaster changed.
    interface_counters: [u32; 32],
    /// Each stream port input's dynamic mappings, by port.
    input_mappings: Vec<Vec<AudioMapping>>,
    known: BTreeMap<EntityId, Known>,
    /// Talkers the program running it knows to be Milan, which an input
    /// lets go of without DISCONNECT_TX.
    milan_talkers: BTreeSet<EntityId>,
    random: Random,
    /// Its log, kept since the instant given, as a LOG_OBJECT after its
    /// logos.
    log: Option<(LogRing, Instant)>,
    /// Its crash dump, empty when it has none, and the most it holds, as
    /// a CRASH_DUMP after its log.
    crash_dump: Option<(Vec<u8>, u64)>,
    /// The last operation_id START_OPERATION gave.
    operation_id: u16,
    /// The OPERATION_STATUS of an operation START_OPERATION finished at
    /// once, to send once it is answered.
    operation_done: Option<Vec<u8>>,
    /// Its firmware image, uploaded as Annex D has it, if it takes one.
    firmware: Option<Firmware>,
    /// How it takes calls, and the rings it answered.
    calls: call::Calls,
    outgoing: VecDeque<(MacAddress, Vec<u8>)>,
    events: VecDeque<EntityEvent>,
    /// Its video streams' ports and clusters.
    video: video::Video,
    /// Controllers' changes to video clusters, for the program to take.
    video_changes: VecDeque<VideoChange>,
    /// Each audio stream's path latency, in nanoseconds, by whether it is an input and its index.
    audio_latency: BTreeMap<(bool, u16), u32>,
    /// The names controllers gave descriptors other than the ENTITY and its streams, by descriptor.
    names: BTreeMap<(DescriptorType, u16), String>,
    /// Each stream input's buffer_length, in nanoseconds, where the program said it.
    buffer_lengths: BTreeMap<u16, u32>,
}

impl Entity {
    /// An entity for `model`, with each stream output sent as the stream
    /// ID and to the destination given, in order.
    pub fn new(model: EndpointModel, outputs: &[(StreamId, MacAddress)]) -> Self {
        let outputs = model
            .outputs
            .iter()
            .zip(outputs)
            .map(|(stream, &(stream_id, destination))| Output {
                stream_id,
                destination,
                vlan_id: SR_CLASS_VLAN,
                reservation: OutputReservation::default(),
                max_transit_time: default_transit(stream.current_format),
                counters: [0; 32],
            })
            .collect();
        let inputs = model
            .inputs
            .iter()
            .map(|_| Input {
                binding: None,
                bound_stream: None,
                probe: None,
                unanswered: false,
                probe_status: AcmpStatus::SUCCESS,
                reservation: InputReservation::default(),
                counters: [0; 32],
            })
            .collect();
        // Each input's channels to its clusters one to one, until a
        // controller maps them otherwise.
        let input_mappings = model
            .ports()
            .into_iter()
            .filter(|port| port.input)
            .map(|port| one_to_one(port.stream, port.channels))
            .collect();
        Entity {
            random: Random(model.entity_id.0 | 1),
            input_mappings,
            model,
            available_index: 0,
            advertise_at: None,
            gptp: Gptp::default(),
            identifying: false,
            lock: None,
            registered: Vec::new(),
            aem_sequence: 0,
            acmp_sequence: 0,
            sr_classes: [Domain::CLASS_A, Domain::CLASS_B],
            lite: None,
            profiles: Vec::new(),
            outputs,
            inputs,
            clock_counters: [0; 32],
            interface_counters: [0; 32],
            known: BTreeMap::new(),
            milan_talkers: BTreeSet::new(),
            log: None,
            crash_dump: None,
            operation_id: 0,
            operation_done: None,
            firmware: None,
            calls: call::Calls::default(),
            outgoing: VecDeque::new(),
            events: VecDeque::new(),
            video: video::Video::default(),
            video_changes: VecDeque::new(),
            audio_latency: BTreeMap::new(),
            names: BTreeMap::new(),
            buffer_lengths: BTreeMap::new(),
        }
    }

    /// Describes stream input or output `stream` as video in `clusters`, one per codec, or as no video where empty, on the VIDEO_UNIT its model names; registered controllers hear a cluster's rate or H.264 size change.
    pub fn set_video_clusters(&mut self, input: bool, stream: u16, clusters: Vec<VideoCluster>) {
        let before = self.video_clusters(input, stream).to_vec();
        let unit = self
            .stream_model(input, stream)
            .map_or(0, |model| model.unit);
        self.video.set(input, stream, unit, clusters);
        let Some(base) = self.video.first_cluster(input, stream) else {
            return;
        };
        let format = self.video_format_of(input, stream);
        let now = self.video_clusters(input, stream).to_vec();
        for (offset, (was, cluster)) in before.iter().zip(&now).enumerate() {
            if was.format != cluster.format {
                continue;
            }
            let index = base + offset as u16;
            let mut payload = Vec::from(DescriptorType::VIDEO_CLUSTER.0.to_be_bytes());
            payload.extend_from_slice(&index.to_be_bytes());
            if was.current_rate != cluster.current_rate {
                let mut rate = payload.clone();
                rate.extend_from_slice(&cluster.current_rate.to_be_bytes());
                self.notify(AemCommandType::SET_SAMPLING_RATE, &rate, None);
            }
            if cluster.format == VideoClusterFormat::H264
                && was.current_size != cluster.current_size
            {
                payload.extend_from_slice(&video::format_fields(cluster, format));
                self.notify(AemCommandType::SET_VIDEO_FORMAT, &payload, None);
            }
        }
    }

    /// Stream input or output `stream`'s model.
    fn stream_model(&self, input: bool, stream: u16) -> Option<&StreamModel> {
        let streams = if input {
            &self.model.inputs
        } else {
            &self.model.outputs
        };
        streams.get(usize::from(stream))
    }

    /// The clusters of stream input or output `stream`, as controllers last set them.
    pub fn video_clusters(&self, input: bool, stream: u16) -> &[VideoCluster] {
        self.video
            .ports
            .iter()
            .find(|port| port.input == input && port.stream == stream)
            .map_or(&[], |port| &port.clusters)
    }

    /// Sets the path latency each of an audio stream's AUDIO_CLUSTERs states (Basic Audio, BA-09 and BA-10): for an output, from the sound's capture to its going to the MAC; for an input, from its presentation time to its playing.
    pub fn set_audio_latency(&mut self, input: bool, stream: u16, nanoseconds: u32) {
        self.audio_latency.insert((input, stream), nanoseconds);
    }

    /// The next change a controller made to a video cluster, for the program to act on.
    pub fn take_video_change(&mut self) -> Option<VideoChange> {
        self.video_changes.pop_front()
    }

    /// Keeps a change for the program, the oldest let go past [`MOST_VIDEO_CHANGES`] where it takes none.
    fn push_video_change(&mut self, change: VideoChange) {
        if self.video_changes.len() >= MOST_VIDEO_CHANGES {
            self.video_changes.pop_front();
        }
        self.video_changes.push_back(change);
    }

    /// The video ports' descriptor indices, after the audio stream ports.
    fn video_places(&self) -> Vec<video::Place> {
        let ports = self.model.ports();
        let inputs = ports.iter().filter(|port| port.input).count() as u16;
        self.video.places(inputs, ports.len() as u16 - inputs)
    }

    /// A video stream's current format.
    fn video_format_of(&self, input: bool, stream: u16) -> StreamFormat {
        self.stream_model(input, stream)
            .map_or(StreamFormat(0), |stream| stream.current_format)
    }

    /// The descriptors of its video streams, where `descriptor_type` and `index` name one.
    fn video_descriptor(&self, descriptor_type: DescriptorType, index: u16) -> Option<Vec<u8>> {
        if self.video.is_empty() {
            return None;
        }
        let places = self.video_places();
        match descriptor_type {
            DescriptorType::VIDEO_UNIT if index < self.video.units() => {
                let ports = self.model.ports();
                let inputs = ports.iter().filter(|port| port.input).count() as u16;
                Some(video::unit(
                    index,
                    &places,
                    &self.video.ports,
                    (inputs, ports.len() as u16 - inputs),
                ))
            }
            DescriptorType::STREAM_PORT_INPUT | DescriptorType::STREAM_PORT_OUTPUT => {
                let input = descriptor_type == DescriptorType::STREAM_PORT_INPUT;
                let at = self.video.port_at(&places, input, index)?;
                Some(video::port(input, places[at], &self.video.ports[at]))
            }
            DescriptorType::VIDEO_CLUSTER => {
                let (at, offset) = self.video.cluster_at(index)?;
                let port = &self.video.ports[at];
                let format = self.video_format_of(port.input, port.stream);
                Some(video::cluster(
                    index,
                    port.input,
                    port.unit,
                    &port.clusters[offset],
                    format,
                ))
            }
            DescriptorType::VIDEO_MAP => {
                let at = places.iter().position(|place| place.map == Some(index))?;
                Some(video::map(index, self.video.ports[at].stream))
            }
            _ => None,
        }
    }

    /// GET_VIDEO_FORMAT and SET_VIDEO_FORMAT on a VIDEO_CLUSTER: SET changes an H.264 cluster's picture size.
    fn video_format(
        &mut self,
        command_type: AemCommandType,
        payload: &[u8],
    ) -> (AemStatus, Vec<u8>, bool) {
        let echo = Vec::from(payload);
        if payload.len() < 4
            || DescriptorType(read_u16(payload, 0)) != DescriptorType::VIDEO_CLUSTER
        {
            return (AemStatus::NO_SUCH_DESCRIPTOR, echo, false);
        }
        let Some((at, offset)) = self.video.cluster_at(read_u16(payload, 2)) else {
            return (AemStatus::NO_SUCH_DESCRIPTOR, echo, false);
        };
        let (input, stream) = (self.video.ports[at].input, self.video.ports[at].stream);
        let current_format = self.video_format_of(input, stream);
        let answer = |cluster: &VideoCluster| {
            let mut answer = Vec::from(&payload[..4]);
            answer.extend_from_slice(&video::format_fields(cluster, current_format));
            answer
        };
        if command_type == AemCommandType::GET_VIDEO_FORMAT {
            return (
                AemStatus::SUCCESS,
                answer(&self.video.ports[at].clusters[offset]),
                false,
            );
        }
        if payload.len() < 16 {
            return (AemStatus::BAD_ARGUMENTS, echo, false);
        }
        let wanted = &payload[4..16];
        let cluster = &self.video.ports[at].clusters[offset];
        let size = (read_u16(payload, 12), read_u16(payload, 14));
        let mut fields = video::format_fields(cluster, current_format);
        fields[8..].copy_from_slice(&video::frame_size(size).to_be_bytes());
        if wanted != fields || !cluster.sizes.contains(&size) {
            return (AemStatus::BAD_ARGUMENTS, answer(cluster), false);
        }
        if video::current_size(cluster, current_format) == size {
            return (AemStatus::SUCCESS, answer(cluster), false);
        }
        // MJPEG's and raw video's size is the stream format's, set by SET_STREAM_FORMAT.
        if cluster.format != VideoClusterFormat::H264 {
            return (AemStatus::NOT_SUPPORTED, answer(cluster), false);
        }
        if !input
            && self
                .outputs
                .get(usize::from(stream))
                .is_some_and(Output::streaming)
        {
            return (AemStatus::STREAM_IS_RUNNING, answer(cluster), false);
        }
        let cluster = &mut self.video.ports[at].clusters[offset];
        cluster.current_size = size;
        let change = VideoChange {
            input,
            stream,
            format: cluster.format,
            size,
            rate: cluster.current_rate,
        };
        self.push_video_change(change);
        let cluster = &self.video.ports[at].clusters[offset];
        (AemStatus::SUCCESS, answer(cluster), true)
    }

    /// GET_SAMPLING_RATE and SET_SAMPLING_RATE on a VIDEO_CLUSTER: its frame rate.
    fn video_rate(
        &mut self,
        command_type: AemCommandType,
        payload: &[u8],
    ) -> (AemStatus, Vec<u8>, bool) {
        let mut answer = Vec::from(payload);
        answer.resize(8, 0);
        let Some((at, offset)) = self.video.cluster_at(read_u16(payload, 2)) else {
            return (AemStatus::NO_SUCH_DESCRIPTOR, answer, false);
        };
        let (input, stream) = (self.video.ports[at].input, self.video.ports[at].stream);
        let current = self.video.ports[at].clusters[offset].current_rate;
        answer[4..8].copy_from_slice(&current.to_be_bytes());
        if command_type == AemCommandType::GET_SAMPLING_RATE {
            return (AemStatus::SUCCESS, answer, false);
        }
        // SET's rate follows the descriptor (7.4.22).
        if payload.len() < 8 {
            return (AemStatus::BAD_ARGUMENTS, answer, false);
        }
        let rate = read_u32(payload, 4);
        if !self.video.ports[at].clusters[offset].rates.contains(&rate) {
            return (AemStatus::BAD_ARGUMENTS, answer, false);
        }
        if rate == current {
            return (AemStatus::SUCCESS, answer, false);
        }
        if !input
            && self
                .outputs
                .get(usize::from(stream))
                .is_some_and(Output::streaming)
        {
            return (AemStatus::STREAM_IS_RUNNING, answer, false);
        }
        let cluster = &mut self.video.ports[at].clusters[offset];
        cluster.current_rate = rate;
        let change = VideoChange {
            input,
            stream,
            format: cluster.format,
            size: cluster.current_size,
            rate,
        };
        self.push_video_change(change);
        answer[4..8].copy_from_slice(&rate.to_be_bytes());
        (AemStatus::SUCCESS, answer, true)
    }

    /// GET_VIDEO_MAP on a video stream port: its stream to the cluster of its current format.
    fn video_map(&self, payload: &[u8]) -> (AemStatus, Vec<u8>, bool) {
        let echo = Vec::from(payload);
        if payload.len() < 8 {
            return (AemStatus::BAD_ARGUMENTS, echo, false);
        }
        let input = match DescriptorType(read_u16(payload, 0)) {
            DescriptorType::STREAM_PORT_INPUT => true,
            DescriptorType::STREAM_PORT_OUTPUT => false,
            _ => return (AemStatus::NO_SUCH_DESCRIPTOR, echo, false),
        };
        let places = self.video_places();
        let Some(at) = self.video.port_at(&places, input, read_u16(payload, 2)) else {
            return (AemStatus::NO_SUCH_DESCRIPTOR, echo, false);
        };
        if read_u16(payload, 4) != 0 {
            return (AemStatus::BAD_ARGUMENTS, echo, false);
        }
        let port = &self.video.ports[at];
        let cluster = video::current_cluster(port, self.video_format_of(input, port.stream));
        let mut answer = Vec::from(&payload[..6]);
        for value in [1, 1, 0, port.stream, 0, 0, cluster] {
            answer.extend_from_slice(&u16::to_be_bytes(value));
        }
        (AemStatus::SUCCESS, answer, false)
    }

    /// Keeps a log of the latest `ring` octets written with
    /// [`log`](Self::log), from `now` in the boot `boot`, for controllers
    /// to read through Address Access as a LOG_OBJECT memory object (see
    /// [`crate::log`]). Called before [`start`](Self::start), as it adds
    /// a descriptor.
    pub fn keep_log(&mut self, now: Instant, ring: u32, boot: u32) {
        self.log = Some((LogRing::new(ring, boot), now));
    }

    /// Says in its log's header why this boot began, ESP-IDF's
    /// `esp_reset_reason_t`, and how many boots began unexpectedly, if it
    /// keeps a log.
    pub fn set_log_reset(&mut self, reason: u8, resets: u16) {
        if let Some((log, _)) = &mut self.log {
            log.set_reset(reason, resets);
        }
    }

    /// Writes to its log, if it keeps one.
    pub fn log(&mut self, octets: &[u8]) {
        if let Some((log, _)) = &mut self.log {
            log.write(octets);
        }
    }

    /// Counts a line its log dropped whole, if it keeps one.
    pub fn log_dropped_line(&mut self) {
        if let Some((log, _)) = &mut self.log {
            log.drop_line();
        }
    }

    /// Keeps a crash dump of up to `maximum_length` octets, `dump` or none
    /// when it is empty, for controllers to read through Address Access as
    /// a CRASH_DUMP memory object at [`CRASH_DUMP_ADDRESS`], after its log,
    /// and to erase with START_OPERATION. Called before
    /// [`start`](Self::start), as it adds a descriptor.
    pub fn keep_crash_dump(&mut self, maximum_length: u64, mut dump: Vec<u8>) {
        dump.truncate(usize::try_from(maximum_length).unwrap_or(usize::MAX));
        self.crash_dump = Some((dump, maximum_length));
    }

    /// Its crash dump, empty once erased, if it keeps one.
    pub fn crash_dump(&self) -> Option<&[u8]> {
        self.crash_dump.as_ref().map(|(dump, _)| &dump[..])
    }

    /// Its memory objects beyond its logos, in index order: its log, then
    /// its crash dump.
    fn extra_memory(&self) -> Vec<ExtraMemory> {
        let log = self.log.as_ref().map(|(log, _)| ExtraMemory {
            memory_object_type: MemoryObjectType::LOG_OBJECT,
            name: "Log",
            address: LOG_ADDRESS,
            length: log.length(),
            maximum_length: log.maximum_length(),
        });
        let crash = self.crash_dump.as_ref().map(|(dump, maximum)| ExtraMemory {
            memory_object_type: MemoryObjectType::CRASH_DUMP,
            name: "Crash dump",
            address: CRASH_DUMP_ADDRESS,
            length: dump.len() as u64,
            maximum_length: *maximum,
        });
        let firmware = self.firmware.as_ref().map(|firmware| ExtraMemory {
            memory_object_type: MemoryObjectType::FIRMWARE_IMAGE,
            name: "Firmware",
            address: FIRMWARE_ADDRESS,
            length: firmware.staged,
            maximum_length: firmware.maximum,
        });
        log.into_iter().chain(crash).chain(firmware).collect()
    }

    /// START_OPERATION: an ERASE of its crash dump, done at once, is the
    /// one operation it has.
    fn start_operation(
        &mut self,
        controller: EntityId,
        payload: &[u8],
    ) -> (AemStatus, Vec<u8>, bool) {
        let mut answer = Vec::from(payload);
        if payload.len() < 8 {
            return (AemStatus::BAD_ARGUMENTS, answer, false);
        }
        let descriptor_type = DescriptorType(read_u16(payload, 0));
        let index = read_u16(payload, 2);
        let operation_type = MemoryObjectOperation(read_u16(payload, 6));
        let memory_object = descriptor_type == DescriptorType::MEMORY_OBJECT;
        if memory_object && Some(index) == self.firmware_index() {
            return self.firmware_operation(controller, operation_type, answer);
        }
        let crash_dump = memory_object && Some(index) == self.crash_dump_index();
        if !crash_dump {
            return (AemStatus::NO_SUCH_DESCRIPTOR, answer, false);
        }
        if operation_type != MemoryObjectOperation::ERASE {
            return (AemStatus::BAD_ARGUMENTS, answer, false);
        }
        if let Some((dump, _)) = &mut self.crash_dump {
            dump.clear();
        }
        let operation_id = self.next_operation_id();
        answer[4..6].copy_from_slice(&operation_id.to_be_bytes());
        // Done at once: 1000 to the registered controllers once answered.
        let mut done = Vec::from(&answer[..6]);
        done.extend_from_slice(&1000u16.to_be_bytes());
        self.operation_done = Some(done);
        (AemStatus::SUCCESS, answer, false)
    }

    fn next_operation_id(&mut self) -> u16 {
        self.operation_id = self.operation_id.wrapping_add(1).max(1);
        self.operation_id
    }

    /// Takes firmware images of up to `maximum_length` octets, uploaded
    /// as IEEE 1722.1-2021 Annex D has it: a FIRMWARE_IMAGE memory object
    /// at [`FIRMWARE_ADDRESS`], after its crash dump. START_OPERATION's
    /// UPLOAD gives its length, Address Access WRITEs its octets in
    /// order, and STORE or STORE_AND_REBOOT hands it over:
    /// [`take_stored_firmware`](Self::take_stored_firmware) gives it to
    /// the program running the entity, which checks it, keeps it and says
    /// how that went with [`finish_firmware`](Self::finish_firmware).
    /// Called before [`start`](Self::start), as it adds a descriptor.
    pub fn keep_firmware(&mut self, maximum_length: u64) {
        self.firmware = Some(Firmware {
            maximum: maximum_length,
            streams_running: false,
            upload: None,
            stored: None,
            storing: None,
            staged: 0,
        });
    }

    /// Says whether its streams run: while they do, an UPLOAD is refused
    /// with STREAM_IS_RUNNING, unless the controller asking holds its
    /// lock, which lets it stop them.
    pub fn set_streams_running(&mut self, running: bool) {
        if let Some(firmware) = &mut self.firmware {
            firmware.streams_running = running;
        }
    }

    /// Whether an upload goes on: from UPLOAD to its STORE or abort.
    pub fn uploading(&self) -> bool {
        self.firmware
            .as_ref()
            .is_some_and(|firmware| firmware.upload.is_some())
    }

    /// The image a STORE or STORE_AND_REBOOT handed over, once.
    pub fn take_stored_firmware(&mut self) -> Option<StoredFirmware> {
        self.firmware.as_mut()?.stored.take()
    }

    /// Says whether the image handed over was checked and kept: sends
    /// OPERATION_STATUS of 1000, or 0 for a failure, for the store and
    /// the upload to the registered controllers.
    pub fn finish_firmware(&mut self, kept: bool) {
        let Some(index) = self.firmware_index() else {
            return;
        };
        let Some(firmware) = &mut self.firmware else {
            return;
        };
        let Some((store, upload, length)) = firmware.storing.take() else {
            return;
        };
        firmware.staged = if kept { length } else { 0 };
        let percent: u16 = if kept { 1000 } else { 0 };
        for operation_id in [store, upload] {
            let mut status = Vec::new();
            status.extend_from_slice(&DescriptorType::MEMORY_OBJECT.0.to_be_bytes());
            status.extend_from_slice(&index.to_be_bytes());
            status.extend_from_slice(&operation_id.to_be_bytes());
            status.extend_from_slice(&percent.to_be_bytes());
            self.notify(AemCommandType::OPERATION_STATUS, &status, None);
        }
    }

    /// The MEMORY_OBJECT index of its firmware image, if it takes one.
    fn firmware_index(&self) -> Option<u16> {
        self.firmware.as_ref()?;
        Some(
            self.model.memory_count()
                + u16::from(self.log.is_some())
                + u16::from(self.crash_dump.is_some()),
        )
    }

    /// START_OPERATION on its firmware image: UPLOAD, STORE or
    /// STORE_AND_REBOOT.
    fn firmware_operation(
        &mut self,
        controller: EntityId,
        operation_type: MemoryObjectOperation,
        mut answer: Vec<u8>,
    ) -> (AemStatus, Vec<u8>, bool) {
        let locked = matches!(self.lock, Some((holder, _)) if holder == controller);
        let operation_id = self.operation_id.wrapping_add(1).max(1);
        let Some(firmware) = &mut self.firmware else {
            return (AemStatus::NO_SUCH_DESCRIPTOR, answer, false);
        };
        match operation_type {
            MemoryObjectOperation::UPLOAD => {
                if answer.len() < 16 {
                    return (AemStatus::BAD_ARGUMENTS, answer, false);
                }
                let length = read_u64(&answer, 8);
                if length == 0 || length > firmware.maximum {
                    return (AemStatus::BAD_ARGUMENTS, answer, false);
                }
                if firmware.streams_running && !locked {
                    return (AemStatus::STREAM_IS_RUNNING, answer, false);
                }
                firmware.upload = Some(Upload {
                    length,
                    data: Vec::new(),
                    operation_id,
                    last: None,
                });
                firmware.staged = 0;
            }
            MemoryObjectOperation::STORE | MemoryObjectOperation::STORE_AND_REBOOT => {
                let whole = firmware
                    .upload
                    .as_ref()
                    .is_some_and(|upload| upload.data.len() as u64 == upload.length);
                if !whole {
                    return (AemStatus::BAD_ARGUMENTS, answer, false);
                }
                let Some(upload) = firmware.upload.take() else {
                    return (AemStatus::BAD_ARGUMENTS, answer, false);
                };
                firmware.storing = Some((operation_id, upload.operation_id, upload.length));
                firmware.stored = Some(StoredFirmware {
                    image: upload.data,
                    reboot: operation_type == MemoryObjectOperation::STORE_AND_REBOOT,
                });
            }
            _ => return (AemStatus::BAD_ARGUMENTS, answer, false),
        }
        self.operation_id = operation_id;
        answer[4..6].copy_from_slice(&operation_id.to_be_bytes());
        (AemStatus::SUCCESS, answer, false)
    }

    /// ABORT_OPERATION: an upload of its firmware stops, its octets
    /// dropped.
    fn abort_operation(&mut self, payload: &[u8]) -> (AemStatus, Vec<u8>, bool) {
        let answer = Vec::from(payload);
        if payload.len() < 6 {
            return (AemStatus::BAD_ARGUMENTS, answer, false);
        }
        let descriptor_type = DescriptorType(read_u16(payload, 0));
        let index = read_u16(payload, 2);
        let operation_id = read_u16(payload, 4);
        if descriptor_type != DescriptorType::MEMORY_OBJECT || Some(index) != self.firmware_index()
        {
            return (AemStatus::NO_SUCH_DESCRIPTOR, answer, false);
        }
        let Some(firmware) = &mut self.firmware else {
            return (AemStatus::NO_SUCH_DESCRIPTOR, answer, false);
        };
        match &firmware.upload {
            Some(upload) if upload.operation_id == operation_id => {
                firmware.upload = None;
                (AemStatus::SUCCESS, answer, false)
            }
            _ => (AemStatus::BAD_ARGUMENTS, answer, false),
        }
    }

    /// An Address Access WRITE of its firmware image's next octets, or a
    /// repeat of the last, answered in place without writing it again.
    fn write_firmware(&mut self, command: &AddressAccessPdu<'_>) -> Result<Vec<u8>, AaStatus> {
        let mut tlvs = command.tlvs();
        let tlv = tlvs
            .next()
            .ok_or(AaStatus::TLV_INVALID)?
            .map_err(|_| AaStatus::TLV_INVALID)?;
        if tlvs.next().is_some() {
            return Err(AaStatus::TLV_INVALID);
        }
        let upload = self
            .firmware
            .as_mut()
            .and_then(|firmware| firmware.upload.as_mut())
            .ok_or(AaStatus::ADDRESS_INVALID)?;
        let offset = tlv.address - FIRMWARE_ADDRESS;
        let length = tlv.data.len();
        if upload.last == Some((offset, length)) {
            // A retry of the last, after its answer went missing.
        } else if offset != upload.data.len() as u64 {
            return Err(AaStatus::ADDRESS_INVALID);
        } else if offset + length as u64 > upload.length {
            return Err(AaStatus::ADDRESS_TOO_HIGH);
        } else {
            upload.data.extend_from_slice(tlv.data);
            upload.last = Some((offset, length));
        }
        let mut answer = alloc::vec![0; AaTlv::HEADER_LEN + length];
        tlv.encode(&mut answer).map_err(|_| AaStatus::TLV_INVALID)?;
        Ok(answer)
    }

    /// The MEMORY_OBJECT index of its crash dump, if it keeps one.
    fn crash_dump_index(&self) -> Option<u16> {
        self.crash_dump.as_ref()?;
        Some(self.model.memory_count() + u16::from(self.log.is_some()))
    }

    pub fn model(&self) -> &EndpointModel {
        &self.model
    }

    pub fn entity_id(&self) -> EntityId {
        self.model.entity_id
    }

    /// The stream ID and destination of a stream output.
    pub fn output_stream(&self, index: u16) -> Option<(StreamId, MacAddress)> {
        let output = self.outputs.get(usize::from(index))?;
        Some((output.stream_id, output.destination))
    }

    /// The max transit time of a stream output, in nanoseconds: how far
    /// ahead of sending its presentation times are.
    pub fn max_transit_time(&self, index: u16) -> Option<u32> {
        Some(self.outputs.get(usize::from(index))?.max_transit_time)
    }

    /// Whether a stream output's max transit time is its class's default.
    pub fn max_transit_time_is_default(&self, index: u16) -> bool {
        let at = usize::from(index);
        self.outputs
            .get(at)
            .zip(self.model.outputs.get(at))
            .is_none_or(|(output, stream)| {
                output.max_transit_time == default_transit(stream.current_format)
            })
    }

    /// Gives a stream output back the max transit time a controller set
    /// before, as the entity starts; zero is the default.
    pub fn restore_max_transit_time(&mut self, index: u16, nanoseconds: u32) {
        let at = usize::from(index);
        let Some(format) = self
            .model
            .outputs
            .get(at)
            .map(|stream| stream.current_format)
        else {
            return;
        };
        if let Some(output) = self.outputs.get_mut(at) {
            output.max_transit_time = match nanoseconds {
                0 => default_transit(format),
                nanoseconds => nanoseconds,
            };
        }
    }

    /// The mappings of stream input `index`'s port: which of its channels
    /// each of its clusters takes. None for an input without a port, as a
    /// media clock's.
    pub fn input_mappings(&self, index: u16) -> Option<&[AudioMapping]> {
        let port = self.input_port(index)?;
        self.input_mappings
            .get(usize::from(port))
            .map(Vec::as_slice)
    }

    /// Whether stream input `index`'s mappings are one to one, as they
    /// start.
    pub fn input_mappings_are_default(&self, index: u16) -> bool {
        let Some(port) = self
            .model
            .ports()
            .into_iter()
            .find(|port| port.input && port.stream == index)
        else {
            return true;
        };
        self.input_mappings(index)
            .is_none_or(|mappings| mappings == one_to_one(port.stream, port.channels))
    }

    /// Takes the mappings a controller gave stream input `index` before,
    /// as `(stream channel, cluster)`, those that fit its channels.
    pub fn restore_input_mappings(&mut self, index: u16, mappings: &[(u16, u16)]) {
        let Some(port) = self
            .model
            .ports()
            .into_iter()
            .find(|port| port.input && port.stream == index)
        else {
            return;
        };
        let mut kept: Vec<AudioMapping> = Vec::new();
        for &(stream_channel, cluster) in mappings {
            let mapping = AudioMapping {
                stream_index: index,
                stream_channel,
                cluster_offset: cluster,
                cluster_channel: 0,
            };
            if stream_channel < port.channels
                && cluster < port.channels
                && !kept.iter().any(|other| other.cluster_offset == cluster)
            {
                kept.push(mapping);
            }
        }
        kept.sort();
        self.input_mappings[usize::from(port.index)] = kept;
    }

    /// The stream port input of stream input `index`.
    fn input_port(&self, index: u16) -> Option<u16> {
        self.model
            .ports()
            .into_iter()
            .find(|port| port.input && port.stream == index)
            .map(|port| port.index)
    }

    pub fn input_binding(&self, index: u16) -> Option<InputBinding> {
        self.inputs.get(usize::from(index))?.binding
    }

    /// Sets the tsLAN profiles GET_PROFILES lists, none unless set. An
    /// entity lists a profile only if it meets every mandatory requirement
    /// of it for the roles flagged, and the list does not change while the
    /// device runs, so set it before `start` (AVB Core profile, 5.5).
    pub fn set_profiles(&mut self, mut profiles: Vec<Profile>) {
        profiles.sort_by_key(|profile| profile.number);
        profiles.dedup_by_key(|profile| profile.number);
        self.profiles = profiles;
    }

    /// What GET_LITE_STATUS answers now, for an entity that supports AVB
    /// Lite.
    pub fn lite_status(&self) -> Option<&LiteStatus> {
        self.lite.as_ref()
    }

    /// Sets what GET_LITE_STATUS answers for the entity's interface,
    /// telling registered controllers when anything but the offset
    /// changes, or the offset crosses the AVB Lite alarm of 50 us (AVB
    /// Lite profile, 2.4).
    pub fn set_lite_status(&mut self, status: LiteStatus) {
        const ALARM: i32 = 50_000;
        let alarmed = |status: &LiteStatus| {
            status
                .offset()
                .is_some_and(|offset| offset.unsigned_abs() > ALARM.unsigned_abs())
        };
        let tell = self.lite.is_none_or(|before| {
            let quiet = |status: &LiteStatus| LiteStatus {
                offset_from_grandmaster: 0,
                ..*status
            };
            quiet(&before) != quiet(&status) || alarmed(&before) != alarmed(&status)
        });
        self.lite = Some(status);
        if tell {
            for at in 0..self.registered.len() {
                let registered = self.registered[at];
                let header = AecpHeader {
                    message_type: AecpMessageType::VENDOR_UNIQUE_RESPONSE,
                    status: 0,
                    target_entity_id: self.model.entity_id,
                    controller_entity_id: registered.controller,
                    sequence_id: self.next_sequence(at),
                };
                let mut data = (0x8000 | LiteCommandType::GET_LITE_STATUS.0)
                    .to_be_bytes()
                    .to_vec();
                data.extend_from_slice(&status.to_bytes());
                let pdu = VendorUniquePdu {
                    header,
                    protocol_id: STATUS_PROTOCOL_ID,
                    payload: &data,
                };
                let mut out = [0; 200];
                if let Ok(length) = pdu.encode(&mut out) {
                    self.outgoing
                        .push_back((registered.mac, out[..length].to_vec()));
                }
            }
        }
    }

    /// Sends output `index`'s stream to `destination` from now on, as MAAP
    /// gave it, telling registered controllers.
    pub fn set_output_destination(&mut self, index: u16, destination: MacAddress) {
        let Some(output) = self.outputs.get_mut(usize::from(index)) else {
            return;
        };
        if output.destination != destination {
            output.destination = destination;
            self.notify_stream_info(DescriptorType::STREAM_OUTPUT, index);
        }
    }

    /// Declares output `index`'s stream on `vlan_id` from now on, telling registered controllers.
    pub fn set_output_vlan(&mut self, index: u16, vlan_id: u16) {
        let Some(output) = self.outputs.get_mut(usize::from(index)) else {
            return;
        };
        if output.vlan_id != vlan_id {
            output.vlan_id = vlan_id;
            self.notify_stream_info(DescriptorType::STREAM_OUTPUT, index);
        }
    }

    /// Sends output `index`'s stream as `stream_id` from now on, as when it
    /// grew and a bridge may hold its old reservation a while, telling
    /// registered controllers.
    pub fn set_output_stream_id(&mut self, index: u16, stream_id: StreamId) {
        let Some(output) = self.outputs.get_mut(usize::from(index)) else {
            return;
        };
        if output.stream_id != stream_id {
            output.stream_id = stream_id;
            self.notify_stream_info(DescriptorType::STREAM_OUTPUT, index);
        }
    }

    /// Probes the talker of bound input `index` again, as when its stream
    /// may have moved.
    pub fn probe_again(&mut self, now: Instant, index: u16) {
        if let Some(input) = self.inputs.get_mut(usize::from(index))
            && input.binding.is_some()
            && !matches!(input.probe, Some(Probe::Waiting { .. }))
        {
            input.probe = Some(Probe::Due(now));
            input.unanswered = false;
        }
    }

    /// Binds stream input `index` as it was bound before the entity last
    /// stopped, as a Milan listener keeps its binding across a restart,
    /// and probes the talker at once.
    pub fn restore_binding(&mut self, now: Instant, index: u16, binding: InputBinding) {
        let Some(input) = self.inputs.get_mut(usize::from(index)) else {
            return;
        };
        input.binding = Some(binding);
        input.bound_stream = None;
        input.probe = Some(Probe::Due(now));
        input.unanswered = false;
        self.events
            .push_back(EntityEvent::InputBound { index, binding });
    }

    /// Gives an input bound by [`Entity::restore_binding`] the stream ID it had, to settle on its talker's declaration where no probe is answered.
    pub fn restore_bound_stream(&mut self, index: u16, stream_id: StreamId) {
        if let Some(input) = self.inputs.get_mut(usize::from(index))
            && input.binding.is_some()
        {
            input.bound_stream = Some(stream_id);
        }
    }

    /// The stream ID of a bound input's stream as last found, to keep with its binding.
    pub fn bound_stream(&self, index: u16) -> Option<StreamId> {
        self.inputs.get(usize::from(index))?.bound_stream
    }

    /// The stream a bound input whose probe found nothing would settle on, were its talker declared ([`Entity::settle_input`]).
    pub fn awaited_stream(&self, index: u16) -> Option<StreamId> {
        let input = self.inputs.get(usize::from(index))?;
        input.bound_stream.filter(|_| {
            input.binding.is_some()
                && input.unanswered
                && matches!(input.probe, Some(Probe::Due(_)))
        })
    }

    /// Settles input `index` on the stream it awaits, as its talker declares it with MSRP (AVB Core 4.3); whether it did.
    pub fn settle_input(&mut self, index: u16, stream: ProbedStream) -> bool {
        if self.awaited_stream(index) != Some(stream.stream_id) {
            return false;
        }
        let input = &mut self.inputs[usize::from(index)];
        input.probe = Some(Probe::Settled(stream));
        input.unanswered = false;
        self.events
            .push_back(EntityEvent::InputSettled { index, stream });
        self.notify_stream_info(DescriptorType::STREAM_INPUT, index);
        true
    }

    /// The stream a bound input's probe found.
    pub fn input_stream(&self, index: u16) -> Option<ProbedStream> {
        match self.inputs.get(usize::from(index))?.probe {
            Some(Probe::Settled(stream)) => Some(stream),
            _ => None,
        }
    }

    /// Starts advertising, a random moment from now.
    pub fn start(&mut self, now: Instant) {
        if self.advertise_at.is_none() {
            self.advertise_at = Some(now + self.random.up_to(DISCOVER_DELAY));
        }
    }

    /// The link came up again: advertises a random moment from now, as
    /// what it sent while the link was down reached no one, rather than
    /// at its next interval (IEEE 1722.1's advertising state machine on a
    /// link state change). Nothing before it starts.
    pub fn link_up(&mut self, now: Instant) {
        if let Some(at) = self.advertise_at {
            let soon = now + self.random.up_to(DISCOVER_DELAY);
            self.advertise_at = Some(at.min(soon));
        }
    }

    /// Takes over from `earlier`, this entity before its model changed,
    /// in place of starting: its advertisements count on from that one's,
    /// so controllers read the new model rather than see it leave or
    /// restart; it advertises at once, and keeps the controllers
    /// registered with it, its lock and the entities it heard.
    pub fn take_over(&mut self, now: Instant, earlier: &Entity) {
        self.available_index = earlier.available_index;
        self.sr_classes = earlier.sr_classes;
        self.registered.clone_from(&earlier.registered);
        self.aem_sequence = earlier.aem_sequence;
        for (key, name) in &earlier.names {
            self.names.entry(*key).or_insert_with(|| name.clone());
        }
        self.lock = earlier.lock;
        self.known.clone_from(&earlier.known);
        self.milan_talkers.clone_from(&earlier.milan_talkers);
        self.advertise_at = Some(now);
    }

    /// Tells the registered controllers what of its dynamic state differs from `earlier`'s, which it took over from, once it carries on its streams: names, formats, rates, clock source, transit times, streams and mappings, those both have (AVB Core §5.3).
    pub fn notify_changes(&mut self, earlier: &Entity) {
        let before = earlier.dynamic_state();
        let changed: Vec<(AemCommandType, Vec<u8>)> = self
            .dynamic_state()
            .into_iter()
            .filter(|(key, item)| before.get(key).is_some_and(|was| was != item))
            .map(|(_, item)| item)
            .collect();
        for (command_type, payload) in changed {
            self.notify(command_type, &payload, None);
        }
        for port in self.model.ports().into_iter().filter(|port| port.input) {
            let (Some(now), Some(was)) = (
                self.input_mappings(port.stream),
                earlier.input_mappings(port.stream),
            ) else {
                continue;
            };
            let removed: Vec<AudioMapping> =
                was.iter().filter(|m| !now.contains(m)).copied().collect();
            let added: Vec<AudioMapping> =
                now.iter().filter(|m| !was.contains(m)).copied().collect();
            for (command_type, mappings) in [
                (AemCommandType::REMOVE_AUDIO_MAPPINGS, removed),
                (AemCommandType::ADD_AUDIO_MAPPINGS, added),
            ] {
                if !mappings.is_empty() {
                    self.notify(command_type, &mappings_payload(port.index, &mappings), None);
                }
            }
        }
    }

    /// Its dynamic state, as the notifications that tell it, by command, descriptor and name index.
    fn dynamic_state(&self) -> BTreeMap<StateKey, (AemCommandType, Vec<u8>)> {
        let mut state = BTreeMap::new();
        let mut put = |command_type: AemCommandType, payload: Vec<u8>, name_index: u16| {
            let key = (
                command_type.0,
                read_u16(&payload, 0),
                read_u16(&payload, 2),
                name_index,
            );
            state.insert(key, (command_type, payload));
        };
        let descriptor = |descriptor_type: DescriptorType, index: u16| {
            let mut payload = Vec::from(descriptor_type.0.to_be_bytes());
            payload.extend_from_slice(&index.to_be_bytes());
            payload
        };
        let mut named = Vec::from([
            (DescriptorType::ENTITY, 0, 0),
            (DescriptorType::ENTITY, 0, 1),
        ]);
        for (descriptor_type, count) in [
            (DescriptorType::STREAM_INPUT, self.model.inputs.len()),
            (DescriptorType::STREAM_OUTPUT, self.model.outputs.len()),
        ] {
            named.extend((0..count as u16).map(|index| (descriptor_type, index, 0)));
        }
        named.extend(
            self.names
                .keys()
                .map(|&(descriptor_type, index)| (descriptor_type, index, 0)),
        );
        for (descriptor_type, index, name_index) in named {
            if let Ok(name) = self.name_of(descriptor_type, index, name_index) {
                let mut payload = descriptor(descriptor_type, index);
                payload.extend_from_slice(&name_index.to_be_bytes());
                payload.extend_from_slice(&[0, 0]);
                payload.extend_from_slice(&name_field(&name));
                put(AemCommandType::SET_NAME, payload, name_index);
            }
        }
        for (descriptor_type, streams) in [
            (DescriptorType::STREAM_INPUT, &self.model.inputs),
            (DescriptorType::STREAM_OUTPUT, &self.model.outputs),
        ] {
            for (index, stream) in streams.iter().enumerate() {
                let index = index as u16;
                let mut payload = descriptor(descriptor_type, index);
                payload.extend_from_slice(&stream.current_format.0.to_be_bytes());
                put(AemCommandType::SET_STREAM_FORMAT, payload, 0);
                if let Some(info) = self.stream_info(descriptor_type, index) {
                    put(AemCommandType::GET_STREAM_INFO, info, 0);
                }
            }
        }
        for unit in 0..self.model.audio_units() {
            let mut payload = descriptor(DescriptorType::AUDIO_UNIT, unit);
            payload.extend_from_slice(&self.model.current_sampling_rate.to_be_bytes());
            put(AemCommandType::SET_SAMPLING_RATE, payload, 0);
        }
        let mut payload = descriptor(DescriptorType::CLOCK_DOMAIN, 0);
        payload.extend_from_slice(&self.model.clock_source.to_be_bytes());
        payload.extend_from_slice(&[0, 0]);
        put(AemCommandType::SET_CLOCK_SOURCE, payload, 0);
        for (index, output) in self.outputs.iter().enumerate() {
            let mut payload = descriptor(DescriptorType::STREAM_OUTPUT, index as u16);
            payload.extend_from_slice(&u64::from(output.max_transit_time).to_be_bytes());
            put(AemCommandType::SET_MAX_TRANSIT_TIME, payload, 0);
        }
        let mut index = 0u16;
        for port in &self.video.ports {
            let format = self.video_format_of(port.input, port.stream);
            for cluster in &port.clusters {
                let mut payload = descriptor(DescriptorType::VIDEO_CLUSTER, index);
                payload.extend_from_slice(&cluster.current_rate.to_be_bytes());
                put(AemCommandType::SET_SAMPLING_RATE, payload, 0);
                if cluster.format == VideoClusterFormat::H264 {
                    let mut payload = descriptor(DescriptorType::VIDEO_CLUSTER, index);
                    payload.extend_from_slice(&video::format_fields(cluster, format));
                    put(AemCommandType::SET_VIDEO_FORMAT, payload, 0);
                }
                index += 1;
            }
        }
        state
    }

    /// Lets go of the talkers of its bound inputs but those at the indexes
    /// `kept`, which an entity taking over carries on, as it leaves.
    pub fn release_inputs(&mut self, kept: &[u16]) {
        let bound: Vec<(u16, InputBinding)> = (0..self.inputs.len() as u16)
            .filter(|index| !kept.contains(index))
            .filter_map(|index| {
                self.inputs[usize::from(index)]
                    .binding
                    .map(|binding| (index, binding))
            })
            .collect();
        for (index, binding) in bound {
            self.let_go(index, binding);
        }
    }

    /// Says whether `talker` is a Milan entity, as a controller learns from
    /// its GET_MILAN_INFO. An input bound to a Milan talker lets go of it
    /// without DISCONNECT_TX: a Milan talker counts its listeners by their
    /// MSRP declarations, its probe and disconnect responses counting none
    /// (Milan 1.3, Tables 5.48 and 5.50), and one that takes the command
    /// as IEEE 1722.1-2013 has it can drop a listener the network still
    /// has, and stop streaming to it. A talker not said to be Milan, as
    /// the Mac's, is told as before.
    pub fn set_milan_talker(&mut self, talker: EntityId, milan: bool) {
        if milan {
            self.milan_talkers.insert(talker);
        } else {
            self.milan_talkers.remove(&talker);
        }
    }

    /// Tells the talker an input was bound to that the input no longer
    /// takes its stream (DISCONNECT_TX): a talker outside Milan, as the
    /// Mac's, keeps the connection a listener's probe made, and streams
    /// on, until told so. A talker known to be Milan is not told
    /// ([`Entity::set_milan_talker`]).
    fn let_go(&mut self, index: u16, binding: InputBinding) {
        if self.milan_talkers.contains(&binding.talker) {
            return;
        }
        self.acmp_sequence = self.acmp_sequence.wrapping_add(1);
        let command = Acmpdu::command(
            AcmpMessageType::DISCONNECT_TX_COMMAND,
            binding.controller,
            (binding.talker, binding.talker_unique_id),
            (self.model.entity_id, index),
            self.acmp_sequence,
        );
        self.send_acmp(&command);
    }

    /// Carries the state of `earlier`'s stream outputs and inputs at the
    /// indexes given into this entity's, those streams running on as
    /// they were: their reservations and counters, and an input's
    /// binding, the stream its probe found and its mappings, so it need
    /// not probe again.
    pub fn carry_streams(&mut self, earlier: &Entity, outputs: &[u16], inputs: &[u16]) {
        for &index in outputs {
            let at = usize::from(index);
            if let (Some(output), Some(before)) =
                (self.outputs.get_mut(at), earlier.outputs.get(at))
            {
                output.vlan_id = before.vlan_id;
                output.reservation = before.reservation;
                output.counters = before.counters;
            }
        }
        for &index in inputs {
            let at = usize::from(index);
            if let (Some(input), Some(before)) = (self.inputs.get_mut(at), earlier.inputs.get(at)) {
                input.binding = before.binding;
                input.bound_stream = before.bound_stream;
                input.probe = before.probe;
                input.unanswered = before.unanswered;
                input.probe_status = before.probe_status;
                input.reservation = before.reservation;
                input.counters = before.counters;
            }
            if let (Some(port), Some(mappings)) =
                (self.input_port(index), earlier.input_mappings(index))
                && let Some(slot) = self.input_mappings.get_mut(usize::from(port))
            {
                slot.clone_from(&mappings.to_vec());
            }
        }
    }

    /// Says the entity is leaving and stops advertising, letting go of
    /// the talkers its inputs are bound to.
    pub fn depart(&mut self) {
        self.release_inputs(&[]);
        self.advertise_at = None;
        let mut adpdu = self.adpdu();
        adpdu.message_type = AdpMessageType::ENTITY_DEPARTING;
        adpdu.valid_time = 0;
        self.send_adp(&adpdu);
    }

    /// Takes the interface's own PTP Instance, as whatever runs gPTP says
    /// once it answers: its clock identity and how the BTCA ranks it, as
    /// the AVB_INTERFACE reports them.
    pub fn set_clock(&mut self, identity: ClockIdentity, quality: ClockQuality) {
        self.model.clock_identity = identity;
        self.model.clock_quality = quality;
    }

    /// Takes what gPTP says: a new grandmaster is advertised at once, and
    /// registered controllers hear the change.
    pub fn set_gptp(&mut self, now: Instant, gptp: Gptp) {
        if gptp == self.gptp {
            return;
        }
        let new_grandmaster =
            gptp.grandmaster != self.gptp.grandmaster || gptp.domain != self.gptp.domain;
        let (info, path) = (self.avb_info(0), self.as_path(0));
        self.gptp = gptp;
        if new_grandmaster && self.advertise_at.is_some() {
            self.advertise_at = Some(now);
        }
        let info_now = self.avb_info(0);
        if info_now != info {
            self.notify(AemCommandType::GET_AVB_INFO, &info_now, None);
        }
        let path_now = self.as_path(0);
        if path_now != path {
            self.notify(AemCommandType::GET_AS_PATH, &path_now, None);
        }
    }

    /// Takes the priority and VLAN of SR classes A and B on its port, as
    /// MSRP's Domain declarations have them: registered controllers hear
    /// the change (AVB Core 3.2). [`Self::set_output_vlan`] moves the
    /// streams.
    pub fn set_sr_classes(&mut self, classes: [Domain; 2]) {
        if classes != self.sr_classes {
            self.sr_classes = classes;
            let info = self.avb_info(0);
            self.notify(AemCommandType::GET_AVB_INFO, &info, None);
        }
    }

    /// SR classes A and B's domains ([`Self::set_sr_classes`]).
    pub fn sr_classes(&self) -> [Domain; 2] {
        self.sr_classes
    }

    /// Takes a stream output's reservation, from MSRP.
    pub fn set_output_reservation(&mut self, index: u16, reservation: OutputReservation) {
        let Some(output) = self.outputs.get_mut(usize::from(index)) else {
            return;
        };
        if output.reservation != reservation {
            output.reservation = reservation;
            self.notify_stream_info(DescriptorType::STREAM_OUTPUT, index);
        }
    }

    /// Takes a stream input's reservation, from MSRP.
    pub fn set_input_reservation(&mut self, index: u16, reservation: InputReservation) {
        let Some(input) = self.inputs.get_mut(usize::from(index)) else {
            return;
        };
        if input.reservation != reservation {
            input.reservation = reservation;
            self.notify_stream_info(DescriptorType::STREAM_INPUT, index);
        }
    }

    /// Takes a stream's, the clock domain's or the AVB_INTERFACE's
    /// counters, by their place in GET_COUNTERS (Milan 1.3, 5.4.2.25):
    /// registered controllers hear when they change. Call it no more than
    /// once a second.
    pub fn set_counters(
        &mut self,
        descriptor_type: DescriptorType,
        index: u16,
        counters: [u32; 32],
    ) {
        let slot = match descriptor_type {
            DescriptorType::CLOCK_DOMAIN if index == 0 => Some(&mut self.clock_counters),
            DescriptorType::AVB_INTERFACE if index == 0 => Some(&mut self.interface_counters),
            DescriptorType::STREAM_INPUT => self
                .inputs
                .get_mut(usize::from(index))
                .map(|input| &mut input.counters),
            DescriptorType::STREAM_OUTPUT => self
                .outputs
                .get_mut(usize::from(index))
                .map(|output| &mut output.counters),
            _ => None,
        };
        let Some(slot) = slot else {
            return;
        };
        if *slot != counters {
            *slot = counters;
            if let Some(payload) = self.counters(descriptor_type, index) {
                self.notify(AemCommandType::GET_COUNTERS, &payload, None);
            }
        }
    }

    fn entity_state(&self) -> EntityState {
        EntityState {
            capabilities: self.capabilities().0,
            talker_capabilities: self.talker_capabilities().0,
            listener_capabilities: self.listener_capabilities().0,
            available_index: self.available_index,
            identifying: self.identifying,
        }
    }

    fn capabilities(&self) -> EntityCapabilities {
        let mut capabilities = EntityCapabilities::AEM_SUPPORTED
            | EntityCapabilities::VENDOR_UNIQUE_SUPPORTED
            | EntityCapabilities::GPTP_SUPPORTED
            | EntityCapabilities::AEM_IDENTIFY_CONTROL_INDEX_VALID
            | EntityCapabilities::AEM_INTERFACE_INDEX_VALID;
        // Its logos and log are read through Address Access.
        // Firmware Upgrade mode, from an UPLOAD to its STORE or abort.
        if self.uploading() {
            capabilities |= EntityCapabilities::EFU_MODE;
        }
        if self.model.has_memory()
            || self.log.is_some()
            || self.crash_dump.is_some()
            || self.firmware.is_some()
        {
            capabilities |= EntityCapabilities::ADDRESS_ACCESS_SUPPORTED;
        }
        // The SR classes its streams' formats go in (AVB Core §5.1).
        let model = &self.model;
        let formats = || {
            model
                .outputs
                .iter()
                .chain(&model.inputs)
                .flat_map(|stream| &stream.formats)
        };
        if formats().any(|format| !format.is_class_b()) {
            capabilities |= EntityCapabilities::CLASS_A_SUPPORTED;
        }
        if formats().any(|format| format.is_class_b()) {
            capabilities |= EntityCapabilities::CLASS_B_SUPPORTED;
        }
        capabilities
    }

    /// A talker, if it has outputs, of the kinds they send: audio, video
    /// and media clock, any of them together.
    fn talker_capabilities(&self) -> TalkerCapabilities {
        let outputs = &self.model.outputs;
        let mut capabilities = TalkerCapabilities::default();
        if !outputs.is_empty() {
            capabilities |= TalkerCapabilities::IMPLEMENTED;
        }
        for output in outputs {
            let format = output.current_format;
            capabilities |= if format.is_clock() {
                TalkerCapabilities::MEDIA_CLOCK_SOURCE
            } else if format.is_video() {
                TalkerCapabilities::VIDEO_SOURCE
            } else {
                TalkerCapabilities::AUDIO_SOURCE
            };
        }
        capabilities
    }

    /// A listener, if it has inputs, of the kinds they take: audio, video
    /// and media clock, any of them together.
    fn listener_capabilities(&self) -> ListenerCapabilities {
        let inputs = &self.model.inputs;
        let mut capabilities = ListenerCapabilities::default();
        if !inputs.is_empty() {
            capabilities |= ListenerCapabilities::IMPLEMENTED;
        }
        for input in inputs {
            let format = input.current_format;
            capabilities |= if format.is_clock() {
                ListenerCapabilities::MEDIA_CLOCK_SINK
            } else if format.is_video() {
                ListenerCapabilities::VIDEO_SINK
            } else {
                ListenerCapabilities::AUDIO_SINK
            };
        }
        capabilities
    }

    fn adpdu(&self) -> Adpdu {
        Adpdu {
            message_type: AdpMessageType::ENTITY_AVAILABLE,
            valid_time: VALID_TIME,
            entity_id: self.model.entity_id,
            entity_model_id: self.model.entity_model_id,
            entity_capabilities: self.capabilities(),
            talker_stream_sources: self.model.outputs.len() as u16,
            talker_capabilities: self.talker_capabilities(),
            listener_stream_sinks: self.model.inputs.len() as u16,
            listener_capabilities: self.listener_capabilities(),
            available_index: self.available_index,
            gptp_grandmaster_id: self.gptp.grandmaster,
            gptp_domain_number: self.gptp.domain,
            ..Adpdu::default()
        }
    }

    fn send_adp(&mut self, adpdu: &Adpdu) {
        let mut out = [0; Adpdu::LEN];
        if let Ok(length) = adpdu.encode(&mut out) {
            self.outgoing
                .push_back((ADP_ACMP_MULTICAST, out[..length].to_vec()));
        }
    }

    fn send_acmp(&mut self, acmpdu: &Acmpdu) {
        let mut out = [0; Acmpdu::FULL_LEN];
        if let Ok(length) = acmpdu.encode(&mut out) {
            self.outgoing
                .push_back((ADP_ACMP_MULTICAST, out[..length].to_vec()));
        }
    }

    /// Handles a frame received on the AVTP ethertype from `source`.
    pub fn handle_frame(&mut self, now: Instant, source: MacAddress, bytes: &[u8]) {
        let Ok(pdu) = pdu::decode(bytes) else {
            return;
        };
        match pdu {
            Pdu::Adp(adpdu) => self.handle_adp(now, &adpdu),
            Pdu::Acmp(acmpdu) => self.handle_acmp(now, &acmpdu),
            Pdu::Aem(aem)
                if aem.header.target_entity_id == self.model.entity_id
                    && aem.header.message_type == AecpMessageType::AEM_COMMAND =>
            {
                self.handle_command(now, source, &aem);
            }
            Pdu::Aem(aem)
                if aem.header.controller_entity_id == self.model.entity_id
                    && aem.header.message_type == AecpMessageType::AEM_RESPONSE
                    && aem.command_type == AemCommandType::CONTROLLER_AVAILABLE =>
            {
                self.controller_answered(now, &aem.header);
            }
            Pdu::VendorUnique(vendor)
                if vendor.header.target_entity_id == self.model.entity_id
                    && vendor.header.message_type == AecpMessageType::VENDOR_UNIQUE_COMMAND =>
            {
                self.heard_from(now, vendor.header.controller_entity_id);
                self.handle_vendor_unique(now, source, &vendor);
            }
            Pdu::Aecp(header, _)
                if header.target_entity_id == self.model.entity_id
                    && header.message_type == AecpMessageType::ADDRESS_ACCESS_COMMAND =>
            {
                self.heard_from(now, header.controller_entity_id);
                if let Ok(command) = AddressAccessPdu::decode(bytes) {
                    self.handle_address_access(now, source, &command);
                }
            }
            _ => {}
        }
    }

    /// Address Access: reads of its memory objects' octets, its logos',
    /// as many as one response carries. It writes and executes nothing,
    /// and without a logo has no memory to read.
    fn handle_address_access(
        &mut self,
        now: Instant,
        source: MacAddress,
        command: &AddressAccessPdu<'_>,
    ) {
        let writes_firmware = command
            .tlvs()
            .next()
            .and_then(Result::ok)
            .is_some_and(|tlv| tlv.mode == AaMode::WRITE && tlv.address >= FIRMWARE_ADDRESS);
        let answered = if writes_firmware {
            self.write_firmware(command)
        } else {
            self.read_memory(now, command)
        };
        let (status, tlv_count, tlvs) = match answered {
            Ok(answer) => (AaStatus::SUCCESS, command.tlv_count, answer),
            Err(refusal) => {
                let (count, tlvs) = refused(command);
                (refusal, count, tlvs)
            }
        };
        let response = AddressAccessPdu {
            header: AecpHeader {
                message_type: AecpMessageType::ADDRESS_ACCESS_RESPONSE,
                status: status.0,
                ..command.header
            },
            tlv_count,
            tlvs: &tlvs,
        };
        let mut out = [0; 1500];
        if let Ok(length) = response.encode(&mut out) {
            self.outgoing.push_back((source, out[..length].to_vec()));
        }
    }

    /// The response TLVs of an Address Access command whose every TLV
    /// reads its memory, each with the octets read.
    fn read_memory(
        &self,
        now: Instant,
        command: &AddressAccessPdu<'_>,
    ) -> Result<Vec<u8>, AaStatus> {
        if !self.model.has_memory() && self.log.is_none() && self.crash_dump.is_none() {
            return Err(AaStatus::NOT_IMPLEMENTED);
        }
        // Every TLV reads the log as it is now, header and ring alike.
        let log_header = self.log.as_ref().map(|(log, since)| {
            let ms = now.saturating_duration_since(*since).as_millis() as u32;
            log.header(ms, 0).encode()
        });
        let mut log_octets = Vec::new();
        let mut answer = Vec::new();
        for tlv in command.tlvs() {
            let tlv = tlv.map_err(|_| AaStatus::TLV_INVALID)?;
            if tlv.mode != AaMode::READ {
                return Err(AaStatus::UNSUPPORTED);
            }
            let data = match (&self.log, &log_header) {
                _ if tlv.address >= CRASH_DUMP_ADDRESS => {
                    let dump = self
                        .crash_dump
                        .as_ref()
                        .map(|(dump, _)| &dump[..])
                        .ok_or(AaStatus::ADDRESS_INVALID)?;
                    let start = usize::try_from(tlv.address - CRASH_DUMP_ADDRESS)
                        .map_err(|_| AaStatus::ADDRESS_TOO_HIGH)?;
                    start
                        .checked_add(usize::from(tlv.length))
                        .filter(|end| *end <= dump.len())
                        .map(|end| &dump[start..end])
                        .ok_or(AaStatus::ADDRESS_TOO_HIGH)?
                }
                (Some((log, _)), Some(header)) if tlv.address >= LOG_ADDRESS => {
                    log_octets.clear();
                    log.read(
                        tlv.address - LOG_ADDRESS,
                        usize::from(tlv.length),
                        header,
                        &mut log_octets,
                    )?;
                    &log_octets[..]
                }
                _ => self.model.memory(tlv.address, tlv.length)?,
            };
            let at = answer.len();
            let end = at + AaTlv::HEADER_LEN + data.len();
            if end > AddressAccessPdu::MAX_TLVS_LEN {
                return Err(AaStatus::TLV_INVALID);
            }
            answer.resize(end, 0);
            AaTlv { data, ..tlv }
                .encode(&mut answer[at..])
                .map_err(|_| AaStatus::TLV_INVALID)?;
        }
        Ok(answer)
    }

    fn handle_adp(&mut self, now: Instant, adpdu: &Adpdu) {
        match adpdu.message_type {
            AdpMessageType::ENTITY_DISCOVER => {
                let wanted = adpdu.entity_id;
                if (wanted == EntityId(0) || wanted == self.model.entity_id)
                    && let Some(at) = self.advertise_at
                {
                    let soon = now + self.random.up_to(DISCOVER_DELAY);
                    self.advertise_at = Some(at.min(soon));
                }
            }
            AdpMessageType::ENTITY_AVAILABLE if adpdu.entity_id != self.model.entity_id => {
                let expires = now + Duration::from_secs(u64::from(adpdu.valid_seconds().max(2)));
                let restarted = self
                    .known
                    .get(&adpdu.entity_id)
                    .is_none_or(|known| adpdu.available_index < known.available_index);
                self.known.insert(
                    adpdu.entity_id,
                    Known {
                        available_index: adpdu.available_index,
                        expires,
                    },
                );
                if restarted {
                    self.talker_appeared(now, adpdu.entity_id);
                }
            }
            AdpMessageType::ENTITY_DEPARTING => {
                self.known.remove(&adpdu.entity_id);
                self.talker_left(now, adpdu.entity_id);
                self.registered
                    .retain(|registered| registered.controller != adpdu.entity_id);
            }
            _ => {}
        }
    }

    /// A talker came online, or restarted: inputs bound to it probe again.
    fn talker_appeared(&mut self, now: Instant, talker: EntityId) {
        for input in &mut self.inputs {
            if input
                .binding
                .is_some_and(|binding| binding.talker == talker)
                && !matches!(input.probe, Some(Probe::Waiting { .. }))
            {
                input.probe = Some(Probe::Due(now));
                input.unanswered = false;
            }
        }
    }

    /// A talker went away: inputs bound to it lose their stream and wait
    /// for it.
    fn talker_left(&mut self, now: Instant, talker: EntityId) {
        for index in 0..self.inputs.len() {
            let input = &mut self.inputs[index];
            if input
                .binding
                .is_some_and(|binding| binding.talker == talker)
            {
                let settled = matches!(input.probe, Some(Probe::Settled(_)));
                input.probe = Some(Probe::Due(now + PROBE_RETRY));
                input.unanswered = false;
                if settled {
                    self.events.push_back(EntityEvent::InputUnsettled {
                        index: index as u16,
                    });
                    self.notify_stream_info(DescriptorType::STREAM_INPUT, index as u16);
                }
            }
        }
    }

    fn handle_acmp(&mut self, now: Instant, acmpdu: &Acmpdu) {
        let us = self.model.entity_id;
        let message = acmpdu.message_type;
        if message.is_command() && acmpdu.talker_entity_id == us && is_talker_command(message) {
            self.answer_talker(acmpdu);
        } else if message.is_command()
            && acmpdu.listener_entity_id == us
            && !is_talker_command(message)
        {
            // A talker command naming this entity's input is its own probe,
            // as it hears its own frames: its talker answers it.
            self.answer_listener(now, acmpdu);
        } else if message == AcmpMessageType::PROBE_TX_RESPONSE && acmpdu.listener_entity_id == us {
            self.probe_answered(now, acmpdu);
        }
    }

    fn answer_talker(&mut self, command: &Acmpdu) {
        let mut response = Acmpdu {
            message_type: command.message_type.response(),
            ip: None,
            ..*command
        };
        match self.outputs.get(usize::from(command.talker_unique_id)) {
            None => response.status = AcmpStatus::TALKER_UNKNOWN_ID,
            Some(output) => match command.message_type {
                AcmpMessageType::PROBE_TX_COMMAND | AcmpMessageType::GET_TX_STATE_COMMAND => {
                    response.stream_id = output.stream_id;
                    response.stream_dest_mac = output.destination;
                    response.stream_vlan_id = output.vlan_id;
                    response.connection_count = output.reservation.ready_listeners;
                    response.flags = AcmpFlags::default();
                    // No address yet, as while MAAP claims one: a probing
                    // listener tries again later.
                    if output.destination == UNADDRESSED
                        && command.message_type == AcmpMessageType::PROBE_TX_COMMAND
                    {
                        response.status = AcmpStatus::TALKER_DEST_MAC_FAIL;
                    }
                }
                AcmpMessageType::DISCONNECT_TX_COMMAND => {}
                _ => response.status = AcmpStatus::NOT_SUPPORTED,
            },
        }
        self.send_acmp(&response);
    }

    fn answer_listener(&mut self, now: Instant, command: &Acmpdu) {
        let index = command.listener_unique_id;
        let mut response = Acmpdu {
            message_type: command.message_type.response(),
            ip: None,
            ..*command
        };
        if usize::from(index) >= self.inputs.len() {
            response.status = AcmpStatus::LISTENER_UNKNOWN_ID;
            self.send_acmp(&response);
            return;
        }
        // Milan 1.3, 5.5.2.4 and 5.5.2.5: a locked entity binds and
        // unbinds its inputs for the controller holding the lock alone.
        let binds = matches!(
            command.message_type,
            AcmpMessageType::BIND_RX_COMMAND | AcmpMessageType::UNBIND_RX_COMMAND
        );
        if binds && !self.may_change(command.controller_entity_id) {
            response.status = AcmpStatus::CONTROLLER_NOT_AUTHORIZED;
            self.send_acmp(&response);
            return;
        }
        match command.message_type {
            AcmpMessageType::BIND_RX_COMMAND => {
                let binding = InputBinding {
                    talker: command.talker_entity_id,
                    talker_unique_id: command.talker_unique_id,
                    controller: command.controller_entity_id,
                    flags: command.flags,
                };
                let input = &mut self.inputs[usize::from(index)];
                let same = input.binding.is_some_and(|bound| {
                    bound.talker == binding.talker
                        && bound.talker_unique_id == binding.talker_unique_id
                });
                if !same {
                    let settled = matches!(input.probe, Some(Probe::Settled(_)));
                    let before = input.binding.replace(binding);
                    input.bound_stream = None;
                    input.probe = Some(Probe::Due(now));
                    input.unanswered = false;
                    if settled {
                        self.events.push_back(EntityEvent::InputUnsettled { index });
                    }
                    self.events
                        .push_back(EntityEvent::InputBound { index, binding });
                    // Bound elsewhere, it lets go of the talker before.
                    if let Some(before) = before {
                        self.let_go(index, before);
                    }
                } else {
                    input.binding = Some(binding);
                }
                response.connection_count = 1;
                self.fill_rx_state(index, &mut response);
                self.send_acmp(&response);
                self.notify_stream_info(DescriptorType::STREAM_INPUT, index);
            }
            AcmpMessageType::UNBIND_RX_COMMAND => {
                let input = &mut self.inputs[usize::from(index)];
                if let Some(before) = input.binding.take() {
                    let settled = matches!(input.probe, Some(Probe::Settled(_)));
                    input.bound_stream = None;
                    input.probe = None;
                    input.unanswered = false;
                    if settled {
                        self.events.push_back(EntityEvent::InputUnsettled { index });
                    }
                    self.events.push_back(EntityEvent::InputUnbound { index });
                    self.let_go(index, before);
                }
                response.connection_count = 0;
                self.send_acmp(&response);
                self.notify_stream_info(DescriptorType::STREAM_INPUT, index);
            }
            AcmpMessageType::GET_RX_STATE_COMMAND => {
                self.fill_rx_state(index, &mut response);
                self.send_acmp(&response);
            }
            _ => {
                response.status = AcmpStatus::NOT_SUPPORTED;
                self.send_acmp(&response);
            }
        }
    }

    /// The binding and stream of an input, in an ACMP response. The
    /// response keeps the asking controller's ID, not the binding's, so
    /// any controller may read it (Milan 1.3, Tables 5.37 and 5.42).
    fn fill_rx_state(&self, index: u16, response: &mut Acmpdu) {
        let input = &self.inputs[usize::from(index)];
        match input.binding {
            Some(binding) => {
                response.talker_entity_id = binding.talker;
                response.talker_unique_id = binding.talker_unique_id;
                response.connection_count = 1;
                response.flags = binding.flags;
            }
            None => {
                response.talker_entity_id = EntityId(0);
                response.talker_unique_id = 0;
                response.connection_count = 0;
            }
        }
        if let Some(Probe::Settled(stream)) = input.probe {
            response.stream_id = stream.stream_id;
            response.stream_dest_mac = stream.destination;
            response.stream_vlan_id = stream.vlan_id;
        }
    }

    fn probe_answered(&mut self, now: Instant, response: &Acmpdu) {
        let index = response.listener_unique_id;
        let Some(input) = self.inputs.get_mut(usize::from(index)) else {
            return;
        };
        let Some(Probe::Waiting { sequence, .. }) = input.probe else {
            return;
        };
        if sequence != response.sequence_id
            || input.binding.is_none_or(|binding| {
                binding.talker != response.talker_entity_id
                    || binding.talker_unique_id != response.talker_unique_id
            })
        {
            return;
        }
        input.probe_status = response.status;
        if response.status.is_success() {
            let stream = ProbedStream {
                stream_id: response.stream_id,
                destination: response.stream_dest_mac,
                vlan_id: response.stream_vlan_id,
            };
            input.bound_stream = Some(stream.stream_id);
            input.probe = Some(Probe::Settled(stream));
            input.unanswered = false;
            self.events
                .push_back(EntityEvent::InputSettled { index, stream });
            self.notify_stream_info(DescriptorType::STREAM_INPUT, index);
        } else {
            input.probe = Some(Probe::Due(now + PROBE_RETRY));
            input.unanswered = true;
        }
    }

    /// Sends the probes that are due, and gives up on those unanswered.
    fn probe(&mut self, now: Instant) {
        for index in 0..self.inputs.len() {
            let input = &self.inputs[index];
            let (Some(binding), Some(probe)) = (input.binding, input.probe) else {
                continue;
            };
            match probe {
                Probe::Due(at) if at <= now => {
                    self.acmp_sequence = self.acmp_sequence.wrapping_add(1);
                    let sequence = self.acmp_sequence;
                    let command = Acmpdu {
                        flags: binding.flags,
                        ..Acmpdu::command(
                            AcmpMessageType::PROBE_TX_COMMAND,
                            binding.controller,
                            (binding.talker, binding.talker_unique_id),
                            (self.model.entity_id, index as u16),
                            sequence,
                        )
                    };
                    self.send_acmp(&command);
                    self.inputs[index].probe = Some(Probe::Waiting {
                        sequence,
                        until: now + PROBE_TIMEOUT,
                    });
                }
                Probe::Waiting { until, .. } if until <= now => {
                    self.inputs[index].probe_status = AcmpStatus::LISTENER_TALKER_TIMEOUT;
                    self.inputs[index].probe = Some(Probe::Due(now + PROBE_RETRY));
                    self.inputs[index].unanswered = true;
                }
                _ => {}
            }
        }
    }

    /// Handles the timers due by `now`.
    pub fn handle_timeout(&mut self, now: Instant) {
        if self.advertise_at.is_some_and(|at| at <= now) {
            self.available_index = self.available_index.wrapping_add(1);
            let adpdu = self.adpdu();
            self.send_adp(&adpdu);
            self.advertise_at = Some(now + ADVERTISE_INTERVAL);
        }
        if self.lock.is_some_and(|(_, until)| until <= now) {
            self.lock = None;
            // Milan 1.3, 5.4.2.2 and Table 5.21: the registered
            // controllers hear that the entity unlocked itself, as an
            // UNLOCK answered, held by no one.
            let mut unlocked = [0; 16];
            unlocked[3] = LOCK_UNLOCK;
            self.notify(AemCommandType::LOCK_ENTITY, &unlocked, None);
        }
        let expired: Vec<EntityId> = self
            .known
            .iter()
            .filter(|(_, known)| known.expires <= now)
            .map(|(entity_id, _)| *entity_id)
            .collect();
        for entity_id in expired {
            self.known.remove(&entity_id);
            self.talker_left(now, entity_id);
        }
        self.probe(now);
        self.check_controllers(now);
    }

    /// Asks a registered controller that has sent nothing for [`CONTROLLER_QUIET`] whether it is there, twice, and drops one that does not answer (AVB Core §5.3).
    fn check_controllers(&mut self, now: Instant) {
        let mut gone = Vec::new();
        for at in 0..self.registered.len() {
            let registered = self.registered[at];
            match registered.asked {
                None if registered.heard + CONTROLLER_QUIET <= now => {
                    self.aem_sequence = self.aem_sequence.wrapping_add(1);
                    self.ask_available(now, at, self.aem_sequence, false);
                }
                Some(asked) if asked.until <= now && !asked.again => {
                    self.ask_available(now, at, asked.sequence, true);
                }
                Some(asked) if asked.until <= now => gone.push(registered.controller),
                _ => {}
            }
        }
        self.registered
            .retain(|registered| !gone.contains(&registered.controller));
    }

    /// Sends registered controller `at` CONTROLLER_AVAILABLE as `sequence`.
    fn ask_available(&mut self, now: Instant, at: usize, sequence: u16, again: bool) {
        let registered = &mut self.registered[at];
        registered.asked = Some(Asked {
            sequence,
            until: now + AEM_TIMEOUT,
            again,
        });
        let (controller, mac) = (registered.controller, registered.mac);
        let pdu = AemPdu {
            header: AecpHeader {
                message_type: AecpMessageType::AEM_COMMAND,
                status: 0,
                target_entity_id: controller,
                controller_entity_id: self.model.entity_id,
                sequence_id: sequence,
            },
            unsolicited: false,
            controller_request: false,
            command_type: AemCommandType::CONTROLLER_AVAILABLE,
            payload: &[],
        };
        let mut out = [0; 64];
        if let Ok(length) = pdu.encode(&mut out) {
            self.outgoing.push_back((mac, out[..length].to_vec()));
        }
    }

    /// A registered controller answered the CONTROLLER_AVAILABLE it was asked.
    fn controller_answered(&mut self, now: Instant, header: &AecpHeader) {
        if let Some(registered) = self.registered.iter_mut().find(|registered| {
            registered.controller == header.target_entity_id
                && registered
                    .asked
                    .is_some_and(|asked| asked.sequence == header.sequence_id)
        }) {
            registered.heard = now;
            registered.asked = None;
        }
    }

    /// A command came from `controller`: if registered, it is there.
    fn heard_from(&mut self, now: Instant, controller: EntityId) {
        if let Some(registered) = self
            .registered
            .iter_mut()
            .find(|registered| registered.controller == controller)
        {
            registered.heard = now;
            registered.asked = None;
        }
    }

    /// The next sequence ID of registered controller `at`'s notifications.
    fn next_sequence(&mut self, at: usize) -> u16 {
        let registered = &mut self.registered[at];
        registered.sequence = registered.sequence.wrapping_add(1);
        registered.sequence
    }

    /// When `handle_timeout` should next be called.
    pub fn poll_timeout(&self) -> Option<Instant> {
        let probes = self.inputs.iter().filter_map(|input| match input.probe {
            Some(Probe::Due(at)) => Some(at),
            Some(Probe::Waiting { until, .. }) => Some(until),
            _ => None,
        });
        let known = self.known.values().map(|known| known.expires);
        let lock = self.lock.map(|(_, until)| until);
        let controllers = self.registered.iter().map(|registered| {
            registered
                .asked
                .map_or(registered.heard + CONTROLLER_QUIET, |asked| asked.until)
        });
        probes
            .chain(known)
            .chain(lock)
            .chain(controllers)
            .chain(self.advertise_at)
            .min()
    }

    /// The next frame to send: its destination and the octets after the
    /// Ethernet header.
    pub fn poll_transmit(&mut self) -> Option<(MacAddress, Vec<u8>)> {
        self.outgoing.pop_front()
    }

    pub fn poll_event(&mut self) -> Option<EntityEvent> {
        self.events.pop_front()
    }

    /// Sends an AEM response, or an unsolicited notification.
    fn respond(
        &mut self,
        destination: MacAddress,
        header: AecpHeader,
        command_type: AemCommandType,
        status: AemStatus,
        payload: &[u8],
        unsolicited: bool,
    ) {
        let pdu = AemPdu {
            header: AecpHeader {
                message_type: AecpMessageType::AEM_RESPONSE,
                status: status.0,
                target_entity_id: self.model.entity_id,
                ..header
            },
            unsolicited,
            controller_request: false,
            command_type,
            payload,
        };
        let mut out = [0; 1500];
        if let Ok(length) = pdu.encode(&mut out) {
            self.outgoing
                .push_back((destination, out[..length].to_vec()));
        }
    }

    /// Tells every registered controller but `except` what changed, as
    /// the response to `command_type` with `payload`.
    fn notify(&mut self, command_type: AemCommandType, payload: &[u8], except: Option<EntityId>) {
        for at in 0..self.registered.len() {
            let registered = self.registered[at];
            if Some(registered.controller) == except {
                continue;
            }
            let header = AecpHeader {
                message_type: AecpMessageType::AEM_RESPONSE,
                status: 0,
                target_entity_id: self.model.entity_id,
                controller_entity_id: registered.controller,
                sequence_id: self.next_sequence(at),
            };
            self.respond(
                registered.mac,
                header,
                command_type,
                AemStatus::SUCCESS,
                payload,
                true,
            );
        }
    }

    fn notify_stream_info(&mut self, descriptor_type: DescriptorType, index: u16) {
        if let Some(payload) = self.stream_info(descriptor_type, index) {
            self.notify(AemCommandType::GET_STREAM_INFO, &payload, None);
        }
    }

    /// Whether `controller` may change the entity: no other controller
    /// holds its lock.
    fn may_change(&self, controller: EntityId) -> bool {
        self.lock.is_none_or(|(holder, _)| holder == controller)
    }

    fn handle_command(&mut self, now: Instant, source: MacAddress, command: &AemPdu<'_>) {
        let controller = command.header.controller_entity_id;
        self.heard_from(now, controller);
        let changes = matches!(
            command.command_type,
            AemCommandType::SET_CONFIGURATION
                | AemCommandType::START_STREAMING
                | AemCommandType::STOP_STREAMING
                | AemCommandType::SET_STREAM_FORMAT
                | AemCommandType::SET_NAME
                | AemCommandType::SET_SAMPLING_RATE
                | AemCommandType::SET_VIDEO_FORMAT
                | AemCommandType::SET_CLOCK_SOURCE
                | AemCommandType::SET_CONTROL
                | AemCommandType::SET_MAX_TRANSIT_TIME
                | AemCommandType::ADD_AUDIO_MAPPINGS
                | AemCommandType::REMOVE_AUDIO_MAPPINGS
                | AemCommandType::START_OPERATION
                | AemCommandType::ABORT_OPERATION
        );
        if changes && !self.may_change(controller) {
            let payload = Vec::from(command.payload);
            self.respond(
                source,
                command.header,
                command.command_type,
                AemStatus::ENTITY_LOCKED,
                &payload,
                false,
            );
            return;
        }
        let (status, payload, notify) = self.answer(now, source, command);
        self.respond(
            source,
            command.header,
            command.command_type,
            status,
            &payload,
            false,
        );
        if status.is_success() && notify {
            self.notify(command.command_type, &payload, Some(controller));
        }
        // An operation done at once: its OPERATION_STATUS to every
        // registered controller (7.4.55).
        if let Some(done) = self.operation_done.take()
            && status.is_success()
        {
            self.notify(AemCommandType::OPERATION_STATUS, &done, None);
        }
    }

    /// The status and payload answering an AEM command, and whether the
    /// other registered controllers hear of it.
    fn answer(
        &mut self,
        now: Instant,
        source: MacAddress,
        command: &AemPdu<'_>,
    ) -> (AemStatus, Vec<u8>, bool) {
        let payload = command.payload;
        let echo = || Vec::from(payload);
        let short = |needed: usize| payload.len() < needed;
        let controller = command.header.controller_entity_id;
        match command.command_type {
            AemCommandType::ENTITY_AVAILABLE | AemCommandType::CONTROLLER_AVAILABLE => {
                (AemStatus::SUCCESS, echo(), false)
            }
            AemCommandType::READ_DESCRIPTOR => {
                if short(8) {
                    return (AemStatus::BAD_ARGUMENTS, echo(), false);
                }
                let descriptor_type = DescriptorType(read_u16(payload, 4));
                let index = read_u16(payload, 6);
                match self.descriptor_octets(descriptor_type, index) {
                    Some(descriptor) => {
                        let mut answer = Vec::from(&payload[..4]);
                        answer.extend_from_slice(&descriptor);
                        (AemStatus::SUCCESS, answer, false)
                    }
                    None => (AemStatus::NO_SUCH_DESCRIPTOR, echo(), false),
                }
            }
            AemCommandType::LOCK_ENTITY => {
                if short(16) {
                    return (AemStatus::BAD_ARGUMENTS, echo(), false);
                }
                // Milan 1.3, 5.4.2.2: the entity locks as a whole alone.
                if DescriptorType(read_u16(payload, 12)) != DescriptorType::ENTITY {
                    return (AemStatus::NOT_SUPPORTED, echo(), false);
                }
                let unlock = read_u32(payload, 0) & u32::from(LOCK_UNLOCK) != 0;
                let mut answer = echo();
                let before = self.locked_by();
                let status = match (unlock, self.lock) {
                    (_, Some((holder, _))) if holder != controller => {
                        answer[4..12].copy_from_slice(&holder.to_bytes());
                        AemStatus::ENTITY_LOCKED
                    }
                    (true, _) => {
                        self.lock = None;
                        answer[4..12].copy_from_slice(&[0; 8]);
                        AemStatus::SUCCESS
                    }
                    (false, _) => {
                        self.lock = Some((controller, now + LOCK_TIME));
                        answer[4..12].copy_from_slice(&controller.to_bytes());
                        AemStatus::SUCCESS
                    }
                };
                // The others hear it lock and unlock (Milan 1.3, 5.4.2.2).
                let changed = self.locked_by() != before;
                (status, answer, changed)
            }
            AemCommandType::REGISTER_UNSOLICITED_NOTIFICATION => {
                if !self
                    .registered
                    .iter()
                    .any(|registered| registered.controller == controller)
                {
                    if self.registered.len() >= MOST_REGISTERED {
                        return (AemStatus::NO_RESOURCES, echo(), false);
                    }
                    self.registered.push(Registered {
                        controller,
                        mac: source,
                        sequence: 0,
                        heard: now,
                        asked: None,
                    });
                }
                (AemStatus::SUCCESS, echo(), false)
            }
            AemCommandType::DEREGISTER_UNSOLICITED_NOTIFICATION => {
                self.registered
                    .retain(|registered| registered.controller != controller);
                (AemStatus::SUCCESS, echo(), false)
            }
            AemCommandType::GET_STREAM_FORMAT | AemCommandType::SET_STREAM_FORMAT => {
                self.stream_format(command.command_type, payload)
            }
            AemCommandType::GET_STREAM_INFO => {
                if short(4) {
                    return (AemStatus::BAD_ARGUMENTS, echo(), false);
                }
                let descriptor_type = DescriptorType(read_u16(payload, 0));
                match self.stream_info(descriptor_type, read_u16(payload, 2)) {
                    Some(answer) => (AemStatus::SUCCESS, answer, false),
                    None => (AemStatus::NO_SUCH_DESCRIPTOR, echo(), false),
                }
            }
            AemCommandType::GET_NAME | AemCommandType::SET_NAME => {
                self.name(command.command_type, payload)
            }
            AemCommandType::GET_SAMPLING_RATE | AemCommandType::SET_SAMPLING_RATE
                if payload.len() >= 4
                    && DescriptorType(read_u16(payload, 0)) == DescriptorType::VIDEO_CLUSTER =>
            {
                self.video_rate(command.command_type, payload)
            }
            AemCommandType::GET_VIDEO_FORMAT | AemCommandType::SET_VIDEO_FORMAT => {
                self.video_format(command.command_type, payload)
            }
            AemCommandType::GET_VIDEO_MAP => self.video_map(payload),
            AemCommandType::GET_SAMPLING_RATE | AemCommandType::SET_SAMPLING_RATE => {
                // GET's command is the descriptor alone, SET's adds the rate (7.4.22); an answer always has the current rate.
                let set = command.command_type == AemCommandType::SET_SAMPLING_RATE;
                if short(4)
                    || DescriptorType(read_u16(payload, 0)) != DescriptorType::AUDIO_UNIT
                    || read_u16(payload, 2) >= self.model.audio_units()
                {
                    return (AemStatus::NO_SUCH_DESCRIPTOR, echo(), false);
                }
                let unit = read_u16(payload, 2);
                let mut changed = false;
                if set && short(8) {
                    return (AemStatus::BAD_ARGUMENTS, echo(), false);
                }
                let mut answer = echo();
                answer.resize(8, 0);
                let current = self.model.current_sampling_rate.to_be_bytes();
                if set {
                    let rate = read_u32(payload, 4);
                    if !self.model.sampling_rates.contains(&rate) {
                        answer[4..8].copy_from_slice(&current);
                        return (AemStatus::BAD_ARGUMENTS, answer, false);
                    }
                    if rate != self.model.current_sampling_rate
                        && self.rate_change_blocked(rate, None)
                    {
                        answer[4..8].copy_from_slice(&current);
                        return (AemStatus::STREAM_IS_RUNNING, answer, false);
                    }
                    if rate != self.model.current_sampling_rate {
                        self.model.current_sampling_rate = rate;
                        self.events
                            .push_back(EntityEvent::SamplingRateChanged(rate));
                        self.follow_rate(rate, None);
                        // Its units share one rate: the others' moved too.
                        self.notify_rate(rate, Some(unit));
                        changed = true;
                    }
                }
                answer[4..8].copy_from_slice(&self.model.current_sampling_rate.to_be_bytes());
                (AemStatus::SUCCESS, answer, changed)
            }
            AemCommandType::GET_CLOCK_SOURCE | AemCommandType::SET_CLOCK_SOURCE => {
                // GET's command is the descriptor alone, SET's adds the source (7.4.23).
                let set = command.command_type == AemCommandType::SET_CLOCK_SOURCE;
                if short(4)
                    || DescriptorType(read_u16(payload, 0)) != DescriptorType::CLOCK_DOMAIN
                    || read_u16(payload, 2) != 0
                {
                    return (AemStatus::NO_SUCH_DESCRIPTOR, echo(), false);
                }
                if set && short(6) {
                    return (AemStatus::BAD_ARGUMENTS, echo(), false);
                }
                let mut answer = echo();
                answer.resize(8, 0);
                let mut changed = false;
                if set {
                    let source = read_u16(payload, 4);
                    if source >= self.model.clock_sources() {
                        return (AemStatus::BAD_ARGUMENTS, answer, false);
                    }
                    if source != self.model.clock_source {
                        self.model.clock_source = source;
                        self.events
                            .push_back(EntityEvent::ClockSourceChanged(source));
                        changed = true;
                    }
                }
                answer[4..6].copy_from_slice(&self.model.clock_source.to_be_bytes());
                (AemStatus::SUCCESS, answer, changed)
            }
            AemCommandType::GET_CONTROL | AemCommandType::SET_CONTROL => {
                if short(4)
                    || DescriptorType(read_u16(payload, 0)) != DescriptorType::CONTROL
                    || read_u16(payload, 2) != 0
                {
                    return (AemStatus::NO_SUCH_DESCRIPTOR, echo(), false);
                }
                let mut changed = false;
                if command.command_type == AemCommandType::SET_CONTROL {
                    let Some(&value) = payload.get(4) else {
                        return (AemStatus::BAD_ARGUMENTS, echo(), false);
                    };
                    let identifying = value != 0;
                    if identifying != self.identifying {
                        self.identifying = identifying;
                        self.events.push_back(EntityEvent::Identify(identifying));
                        changed = true;
                    }
                }
                let mut answer = Vec::from(&payload[..4]);
                answer.push(if self.identifying { 255 } else { 0 });
                (AemStatus::SUCCESS, answer, changed)
            }
            AemCommandType::GET_AVB_INFO => {
                if short(4)
                    || DescriptorType(read_u16(payload, 0)) != DescriptorType::AVB_INTERFACE
                    || read_u16(payload, 2) != 0
                {
                    return (AemStatus::NO_SUCH_DESCRIPTOR, echo(), false);
                }
                (AemStatus::SUCCESS, self.avb_info(0), false)
            }
            AemCommandType::GET_AS_PATH => {
                if short(2) || read_u16(payload, 0) != 0 {
                    return (AemStatus::NO_SUCH_DESCRIPTOR, echo(), false);
                }
                (AemStatus::SUCCESS, self.as_path(0), false)
            }
            AemCommandType::GET_COUNTERS => {
                if short(4) {
                    return (AemStatus::BAD_ARGUMENTS, echo(), false);
                }
                let descriptor_type = DescriptorType(read_u16(payload, 0));
                let index = read_u16(payload, 2);
                match self.counters(descriptor_type, index) {
                    Some(answer) => (AemStatus::SUCCESS, answer, false),
                    None => (AemStatus::NO_SUCH_DESCRIPTOR, echo(), false),
                }
            }
            AemCommandType::GET_MAX_TRANSIT_TIME | AemCommandType::SET_MAX_TRANSIT_TIME => {
                if short(4) || DescriptorType(read_u16(payload, 0)) != DescriptorType::STREAM_OUTPUT
                {
                    return (AemStatus::NO_SUCH_DESCRIPTOR, echo(), false);
                }
                let index = read_u16(payload, 2);
                let format = self
                    .model
                    .outputs
                    .get(usize::from(index))
                    .map(|stream| stream.current_format);
                let (Some(format), Some(output)) =
                    (format, self.outputs.get_mut(usize::from(index)))
                else {
                    return (AemStatus::NO_SUCH_DESCRIPTOR, echo(), false);
                };
                let mut answer = Vec::from(&payload[..4]);
                let mut changed = false;
                if command.command_type == AemCommandType::SET_MAX_TRANSIT_TIME {
                    if short(12) {
                        return (AemStatus::BAD_ARGUMENTS, echo(), false);
                    }
                    // Zero asks for the default.
                    let wanted = match read_u64(payload, 4) {
                        0 => default_transit(format),
                        nanoseconds => u32::try_from(nanoseconds).unwrap_or(u32::MAX),
                    };
                    // A streaming output keeps it (Milan, 5.4.2.30).
                    if output.streaming() && wanted != output.max_transit_time {
                        answer.extend_from_slice(&u64::from(output.max_transit_time).to_be_bytes());
                        return (AemStatus::STREAM_IS_RUNNING, answer, false);
                    }
                    if wanted != output.max_transit_time {
                        output.max_transit_time = wanted;
                        self.events.push_back(EntityEvent::MaxTransitTimeChanged {
                            index,
                            nanoseconds: wanted,
                        });
                        changed = true;
                    }
                }
                let output = &self.outputs[usize::from(index)];
                answer.extend_from_slice(&u64::from(output.max_transit_time).to_be_bytes());
                (AemStatus::SUCCESS, answer, changed)
            }
            AemCommandType::GET_MEMORY_OBJECT_LENGTH => {
                if short(4) {
                    return (AemStatus::BAD_ARGUMENTS, echo(), false);
                }
                let (configuration, index) = (read_u16(payload, 0), read_u16(payload, 2));
                let length = match index.checked_sub(self.model.memory_count()) {
                    Some(extra) => self
                        .extra_memory()
                        .get(usize::from(extra))
                        .map(|object| object.length),
                    None => self.model.memory_length(index),
                };
                match length {
                    Some(length) if configuration == 0 => {
                        let mut answer = Vec::from(&payload[..4]);
                        answer.extend_from_slice(&length.to_be_bytes());
                        (AemStatus::SUCCESS, answer, false)
                    }
                    _ => (AemStatus::NO_SUCH_DESCRIPTOR, echo(), false),
                }
            }
            AemCommandType::START_OPERATION => self.start_operation(controller, payload),
            AemCommandType::ABORT_OPERATION => self.abort_operation(payload),
            AemCommandType::GET_AUDIO_MAP => self.audio_map(payload),
            AemCommandType::ADD_AUDIO_MAPPINGS | AemCommandType::REMOVE_AUDIO_MAPPINGS => {
                self.change_mappings(command.command_type, payload)
            }
            // Milan 1.3, 5.4.2.1: LOCK_ENTITY does what acquiring would.
            AemCommandType::ACQUIRE_ENTITY => (AemStatus::NOT_SUPPORTED, echo(), false),
            // Its one configuration, 0, which no running stream may be taken from (AVB Core §5.4).
            AemCommandType::GET_CONFIGURATION => (AemStatus::SUCCESS, Vec::from([0; 4]), false),
            AemCommandType::SET_CONFIGURATION => {
                if short(4) {
                    return (AemStatus::BAD_ARGUMENTS, echo(), false);
                }
                let answer = Vec::from([payload[0], payload[1], 0, 0]);
                let status = if self.streams_run() {
                    AemStatus::STREAM_IS_RUNNING
                } else if read_u16(payload, 2) != 0 {
                    AemStatus::BAD_ARGUMENTS
                } else {
                    AemStatus::SUCCESS
                };
                (status, answer, false)
            }
            AemCommandType::START_STREAMING | AemCommandType::STOP_STREAMING => {
                self.streaming(controller, command.command_type, payload)
            }
            AemCommandType::GET_DYNAMIC_INFO => self.dynamic_info(now, source, command),
            _ => (AemStatus::NOT_IMPLEMENTED, echo(), false),
        }
    }

    /// Whether a stream runs: an input bound, or an output streaming.
    fn streams_run(&self) -> bool {
        self.inputs.iter().any(|input| input.binding.is_some())
            || self.outputs.iter().any(Output::streaming)
    }

    /// START_STREAMING and STOP_STREAMING: a bound input presents its stream, or holds it with STREAMING_WAIT set until started again; an output answers NOT_SUPPORTED, and an unbound input has nothing to start or stop (AVB Core §5.4).
    fn streaming(
        &mut self,
        controller: EntityId,
        command_type: AemCommandType,
        payload: &[u8],
    ) -> (AemStatus, Vec<u8>, bool) {
        let echo = Vec::from(payload);
        if payload.len() < 4 {
            return (AemStatus::BAD_ARGUMENTS, echo, false);
        }
        let index = read_u16(payload, 2);
        let start = command_type == AemCommandType::START_STREAMING;
        match DescriptorType(read_u16(payload, 0)) {
            DescriptorType::STREAM_OUTPUT if usize::from(index) < self.outputs.len() => {
                (AemStatus::NOT_SUPPORTED, echo, false)
            }
            DescriptorType::STREAM_INPUT if usize::from(index) < self.inputs.len() => {
                let Some(binding) = &mut self.inputs[usize::from(index)].binding else {
                    return (AemStatus::SUCCESS, echo, false);
                };
                if binding.flags.contains(AcmpFlags::STREAMING_WAIT) == start {
                    binding.flags.set(AcmpFlags::STREAMING_WAIT, !start);
                    self.events.push_back(EntityEvent::InputStreaming {
                        index,
                        streaming: start,
                    });
                    if let Some(info) = self.stream_info(DescriptorType::STREAM_INPUT, index) {
                        self.notify(AemCommandType::GET_STREAM_INFO, &info, Some(controller));
                    }
                }
                (AemStatus::SUCCESS, echo, false)
            }
            _ => (AemStatus::NO_SUCH_DESCRIPTOR, echo, false),
        }
    }

    /// GET_DYNAMIC_INFO: the answers to the GET commands it carries, each as its own GET would answer it, as many as fit (7.4.76).
    fn dynamic_info(
        &mut self,
        now: Instant,
        source: MacAddress,
        command: &AemPdu<'_>,
    ) -> (AemStatus, Vec<u8>, bool) {
        let echo = Vec::from(command.payload);
        let mut answer = Vec::new();
        let mut rest = command.payload;
        while !rest.is_empty() {
            let length = rest
                .get(..2)
                .map_or(usize::MAX, |_| usize::from(read_u16(rest, 0)));
            let Some(data) = DYNAMIC_INFO_HEADER
                .checked_add(length)
                .and_then(|end| rest.get(DYNAMIC_INFO_HEADER..end))
            else {
                return (AemStatus::BAD_ARGUMENTS, echo, false);
            };
            let command_type = AemCommandType(read_u16(rest, 6) & 0x7fff);
            let (status, data) = if DYNAMIC.contains(&command_type) {
                let get = AemPdu {
                    command_type,
                    payload: data,
                    ..*command
                };
                let (status, data, _) = self.answer(now, source, &get);
                (status, data)
            } else {
                (AemStatus::NOT_IMPLEMENTED, Vec::from(data))
            };
            if answer.len() + DYNAMIC_INFO_HEADER + data.len() > MAX_AEM_PAYLOAD {
                break;
            }
            answer.extend_from_slice(&(data.len() as u16).to_be_bytes());
            answer.extend_from_slice(&[0, 0, status.0 << 3, 0]);
            answer.extend_from_slice(&command_type.0.to_be_bytes());
            answer.extend_from_slice(&data);
            rest = &rest[DYNAMIC_INFO_HEADER + length..];
        }
        (AemStatus::SUCCESS, answer, false)
    }

    /// Tells the registered controllers every AUDIO_UNIT's rate is `rate`, but `except`'s.
    fn notify_rate(&mut self, rate: u32, except: Option<u16>) {
        for unit in (0..self.model.audio_units()).filter(|unit| Some(*unit) != except) {
            let mut payload = Vec::from(DescriptorType::AUDIO_UNIT.0.to_be_bytes());
            payload.extend_from_slice(&unit.to_be_bytes());
            payload.extend_from_slice(&rate.to_be_bytes());
            self.notify(AemCommandType::SET_SAMPLING_RATE, &payload, None);
        }
    }

    /// Its descriptor of `descriptor_type` at `index`, as READ_DESCRIPTOR answers it: with the names controllers gave it and its inputs' buffer lengths.
    fn descriptor_octets(&self, descriptor_type: DescriptorType, index: u16) -> Option<Vec<u8>> {
        let mut octets = self.video_descriptor(descriptor_type, index).or_else(|| {
            self.model.descriptor_with_extra(
                descriptor_type,
                index,
                &self.entity_state(),
                &self.extra_memory(),
                self.video.units(),
                &self.audio_latency,
            )
        })?;
        if let Some(name) = self.names.get(&(descriptor_type, index))
            && let Some(field) = octets.get_mut(4..4 + NAME_LENGTH)
        {
            field.copy_from_slice(&name_field(name));
        }
        if descriptor_type == DescriptorType::STREAM_INPUT
            && let Some(length) = self.buffer_lengths.get(&index)
            && let Some(field) = octets.get_mut(BUFFER_LENGTH_AT..BUFFER_LENGTH_AT + 4)
        {
            field.copy_from_slice(&length.to_be_bytes());
        }
        Some(octets)
    }

    /// The controller holding its lock, if one does: while it does, the program changes nothing a command would (AVB Core §5.2).
    pub fn locked_by(&self) -> Option<EntityId> {
        self.lock.map(|(holder, _)| holder)
    }

    /// States in stream input `index`'s descriptor how long its buffer holds a stream, in nanoseconds: at least [`MIN_BUFFER_LENGTH`], which it states until told (AVB Core §5.1).
    pub fn set_buffer_length(&mut self, index: u16, nanoseconds: u32) {
        self.buffer_lengths
            .insert(index, nanoseconds.max(MIN_BUFFER_LENGTH));
    }

    /// The names controllers gave its descriptors beside the entity's and its streams', which its model holds, to keep across restarts (AVB Core §5.1).
    pub fn descriptor_names(&self) -> impl Iterator<Item = (DescriptorType, u16, &str)> {
        self.names
            .iter()
            .map(|(&(descriptor_type, index), name)| (descriptor_type, index, name.as_str()))
    }

    /// Gives a descriptor back the name a controller gave it before, as the entity starts; the entity's and its streams' are its model's.
    pub fn restore_name(&mut self, descriptor_type: DescriptorType, index: u16, name: &str) {
        let streams = [DescriptorType::STREAM_INPUT, DescriptorType::STREAM_OUTPUT];
        if NAMED.contains(&descriptor_type) && !streams.contains(&descriptor_type) {
            self.names.insert((descriptor_type, index), name.into());
        }
    }

    /// GET_AUDIO_MAP: a stream port input's dynamic mappings, in parts of
    /// as many as fit one response; a port with a static map has none to
    /// give, its AUDIO_MAP descriptor saying them.
    fn audio_map(&self, payload: &[u8]) -> (AemStatus, Vec<u8>, bool) {
        let echo = Vec::from(payload);
        if payload.len() < 8 {
            return (AemStatus::BAD_ARGUMENTS, echo, false);
        }
        let descriptor_type = DescriptorType(read_u16(payload, 0));
        let index = read_u16(payload, 2);
        let part = read_u16(payload, 4);
        let mappings = match descriptor_type {
            DescriptorType::STREAM_PORT_INPUT => self.input_mappings.get(usize::from(index)),
            DescriptorType::STREAM_PORT_OUTPUT => return (AemStatus::NOT_SUPPORTED, echo, false),
            _ => None,
        };
        let Some(mappings) = mappings else {
            return (AemStatus::NO_SUCH_DESCRIPTOR, echo, false);
        };
        const PER_PART: usize = (crate::aem::MAX_AEM_PAYLOAD - 12) / 8;
        let parts = mappings.len().div_ceil(PER_PART).max(1);
        if usize::from(part) >= parts {
            return (AemStatus::BAD_ARGUMENTS, echo, false);
        }
        let these: Vec<AudioMapping> = mappings
            .iter()
            .skip(usize::from(part) * PER_PART)
            .take(PER_PART)
            .copied()
            .collect();
        let mut answer = Vec::from(&payload[..6]);
        answer.extend_from_slice(&(parts as u16).to_be_bytes());
        answer.extend_from_slice(&(these.len() as u16).to_be_bytes());
        answer.extend_from_slice(&[0, 0]);
        for mapping in these {
            let mut octets = [0; 8];
            mapping.encode(&mut octets);
            answer.extend_from_slice(&octets);
        }
        (AemStatus::SUCCESS, answer, false)
    }

    /// ADD_AUDIO_MAPPINGS and REMOVE_AUDIO_MAPPINGS on a stream port
    /// input: each mapping its own stream's channel to one of its
    /// clusters, a cluster taking one channel at most; all of them or
    /// none.
    fn change_mappings(
        &mut self,
        command_type: AemCommandType,
        payload: &[u8],
    ) -> (AemStatus, Vec<u8>, bool) {
        let echo = Vec::from(payload);
        let Ok(changed) = crate::aem::AudioMappings::decode(payload) else {
            return (AemStatus::BAD_ARGUMENTS, echo, false);
        };
        if changed.descriptor_type == DescriptorType::STREAM_PORT_OUTPUT {
            return (AemStatus::NOT_SUPPORTED, echo, false);
        }
        let port = self
            .model
            .ports()
            .into_iter()
            .find(|port| port.input && port.index == changed.index);
        let (Some(port), DescriptorType::STREAM_PORT_INPUT) = (port, changed.descriptor_type)
        else {
            return (AemStatus::NO_SUCH_DESCRIPTOR, echo, false);
        };
        let add = command_type == AemCommandType::ADD_AUDIO_MAPPINGS;
        let mut mappings = self.input_mappings[usize::from(port.index)].clone();
        // A stream channel added is one its current format carries (Basic Audio §5, Milan 5.4.2.27); any may be removed.
        let carried = self
            .model
            .inputs
            .get(usize::from(port.stream))
            .and_then(|stream| stream.current_format.channels())
            .unwrap_or(port.channels);
        for mapping in changed.mappings() {
            let fits = mapping.stream_index == port.stream
                && (!add || mapping.stream_channel < carried)
                && mapping.cluster_offset < port.channels
                && mapping.cluster_channel == 0;
            if !fits {
                return (AemStatus::BAD_ARGUMENTS, echo, false);
            }
            if add {
                let taken = mappings.iter().any(|other| {
                    other.cluster_offset == mapping.cluster_offset && *other != mapping
                });
                if taken {
                    return (AemStatus::BAD_ARGUMENTS, echo, false);
                }
                if !mappings.contains(&mapping) {
                    mappings.push(mapping);
                }
            } else {
                mappings.retain(|other| *other != mapping);
            }
        }
        mappings.sort();
        let changed = mappings != self.input_mappings[usize::from(port.index)];
        if changed {
            self.input_mappings[usize::from(port.index)] = mappings;
            self.events
                .push_back(EntityEvent::MappingsChanged { index: port.stream });
        }
        (AemStatus::SUCCESS, echo, changed)
    }

    fn stream_format(
        &mut self,
        command_type: AemCommandType,
        payload: &[u8],
    ) -> (AemStatus, Vec<u8>, bool) {
        let echo = Vec::from(payload);
        if payload.len() < 4 {
            return (AemStatus::BAD_ARGUMENTS, echo, false);
        }
        let descriptor_type = DescriptorType(read_u16(payload, 0));
        let index = read_u16(payload, 2);
        // A format at another rate moves the other streams, which none running may be.
        let rate_blocked = (payload.len() >= 12)
            .then(|| StreamFormat(read_u64(payload, 4)))
            .filter(|format| !format.is_clock())
            .and_then(StreamFormat::sample_rate)
            .is_some_and(|rate| {
                rate != self.model.current_sampling_rate
                    && self.rate_change_blocked(rate, Some((descriptor_type, index)))
            });
        // A bound input or a streaming output keeps its format (Milan,
        // 5.4.2.7).
        let running = match descriptor_type {
            DescriptorType::STREAM_INPUT => self
                .inputs
                .get(usize::from(index))
                .is_some_and(|input| input.binding.is_some()),
            _ => self
                .outputs
                .get(usize::from(index))
                .is_some_and(Output::streaming),
        };
        let streams = match descriptor_type {
            DescriptorType::STREAM_INPUT => &mut self.model.inputs,
            DescriptorType::STREAM_OUTPUT => &mut self.model.outputs,
            _ => return (AemStatus::NO_SUCH_DESCRIPTOR, echo, false),
        };
        let Some(stream) = streams.get_mut(usize::from(index)) else {
            return (AemStatus::NO_SUCH_DESCRIPTOR, echo, false);
        };
        let mut answer = Vec::from(&payload[..4]);
        let mut changed = false;
        if command_type == AemCommandType::SET_STREAM_FORMAT {
            if payload.len() < 12 {
                return (AemStatus::BAD_ARGUMENTS, echo, false);
            }
            let format = StreamFormat(read_u64(payload, 4));
            if !stream.formats.iter().any(|entry| entry.admits(format)) {
                answer.extend_from_slice(&stream.current_format.0.to_be_bytes());
                return (AemStatus::BAD_ARGUMENTS, answer, false);
            }
            if (running || rate_blocked) && format != stream.current_format {
                answer.extend_from_slice(&stream.current_format.0.to_be_bytes());
                return (AemStatus::STREAM_IS_RUNNING, answer, false);
            }
            if format != stream.current_format {
                changed = true;
                let before = stream.current_format;
                stream.current_format = format;
                self.events.push_back(EntityEvent::StreamFormatChanged {
                    descriptor_type,
                    index,
                    format,
                });
                if descriptor_type == DescriptorType::STREAM_OUTPUT {
                    self.transit_follows_class(index, before);
                }
                // A format at another rate takes the entity to that rate,
                // and its other streams with it; a media clock's base
                // frequency is no audio rate.
                if let Some(rate) = format.sample_rate()
                    && !format.is_clock()
                    && rate != self.model.current_sampling_rate
                    && self.model.sampling_rates.contains(&rate)
                {
                    self.model.current_sampling_rate = rate;
                    self.events
                        .push_back(EntityEvent::SamplingRateChanged(rate));
                    self.notify_rate(rate, None);
                    self.follow_rate(rate, Some((descriptor_type, index)));
                }
            }
        }
        let stream = match descriptor_type {
            DescriptorType::STREAM_INPUT => &self.model.inputs,
            _ => &self.model.outputs,
        };
        answer.extend_from_slice(&stream[usize::from(index)].current_format.0.to_be_bytes());
        (AemStatus::SUCCESS, answer, changed)
    }

    /// Keeps a stream output's max transit time its format's default where
    /// its format moved it from the default of `before`, which it had,
    /// telling registered controllers.
    fn transit_follows_class(&mut self, index: u16, before: StreamFormat) {
        let at = usize::from(index);
        let Some(now) = self
            .model
            .outputs
            .get(at)
            .map(|stream| stream.current_format)
        else {
            return;
        };
        let (was, nanoseconds) = (default_transit(before), default_transit(now));
        let Some(output) = self.outputs.get_mut(at) else {
            return;
        };
        if nanoseconds == was || output.max_transit_time != was {
            return;
        }
        output.max_transit_time = nanoseconds;
        self.events
            .push_back(EntityEvent::MaxTransitTimeChanged { index, nanoseconds });
        let mut payload = Vec::from(DescriptorType::STREAM_OUTPUT.0.to_be_bytes());
        payload.extend_from_slice(&index.to_be_bytes());
        payload.extend_from_slice(&u64::from(nanoseconds).to_be_bytes());
        self.notify(AemCommandType::SET_MAX_TRANSIT_TIME, &payload, None);
    }

    /// Moves every stream but `except` to the format that packs samples as
    /// its current one does at `rate`, or, where its channels take more
    /// than a frame there, to that packing of the most channels it offers
    /// at `rate`, telling registered controllers. A current format adapted
    /// from an up-to one moves adapted alike where the new one admits it.
    /// Whether an audio stream other than `except` that runs, a bound input or a streaming output, is at another rate than `rate`, which a change to it would move from under the stream (Basic Audio §5).
    fn rate_change_blocked(&self, rate: u32, except: Option<(DescriptorType, u16)>) -> bool {
        let moved = |model: Option<&StreamModel>| {
            model.is_some_and(|model| {
                !model.current_format.is_clock()
                    && model
                        .current_format
                        .sample_rate()
                        .is_some_and(|at| at != rate)
            })
        };
        let input = self.inputs.iter().enumerate().any(|(index, input)| {
            except != Some((DescriptorType::STREAM_INPUT, index as u16))
                && input.binding.is_some()
                && moved(self.model.inputs.get(index))
        });
        let output = self.outputs.iter().enumerate().any(|(index, output)| {
            except != Some((DescriptorType::STREAM_OUTPUT, index as u16))
                && output.streaming()
                && moved(self.model.outputs.get(index))
        });
        input || output
    }

    fn follow_rate(&mut self, rate: u32, except: Option<(DescriptorType, u16)>) {
        let mut moved = Vec::new();
        for (descriptor_type, streams) in [
            (DescriptorType::STREAM_INPUT, &mut self.model.inputs),
            (DescriptorType::STREAM_OUTPUT, &mut self.model.outputs),
        ] {
            for (index, stream) in streams.iter_mut().enumerate() {
                let index = index as u16;
                if except == Some((descriptor_type, index))
                    || stream.current_format.sample_rate() == Some(rate)
                {
                    continue;
                }
                let current = stream.current_format;
                let entry = stream
                    .formats
                    .iter()
                    .copied()
                    .find(|entry| entry.admits(current))
                    .unwrap_or(current);
                let at_rate = || {
                    stream
                        .formats
                        .iter()
                        .copied()
                        .filter(|format| format.sample_rate() == Some(rate))
                };
                let same = at_rate().find(|format| format.same_but_rate(entry));
                let fewer = || {
                    at_rate()
                        .filter(|format| format.same_but_rate_and_channels(entry))
                        .max_by_key(|format| format.channels())
                };
                if let Some(found) = same.or_else(fewer) {
                    let adapted = found.adapted(current);
                    let format = if entry != current && found.admits(adapted) {
                        adapted
                    } else {
                        found
                    };
                    stream.current_format = format;
                    moved.push((descriptor_type, index, format));
                }
            }
        }
        for (descriptor_type, index, format) in moved {
            self.events.push_back(EntityEvent::StreamFormatChanged {
                descriptor_type,
                index,
                format,
            });
            let mut payload = Vec::from(descriptor_type.0.to_be_bytes());
            payload.extend_from_slice(&index.to_be_bytes());
            payload.extend_from_slice(&format.0.to_be_bytes());
            self.notify(AemCommandType::SET_STREAM_FORMAT, &payload, None);
        }
    }

    /// GET_NAME and SET_NAME, on every name its descriptors have (AVB Core §5.4): the entity's and its streams' in its model, any other's kept over its descriptor's.
    fn name(&mut self, command_type: AemCommandType, payload: &[u8]) -> (AemStatus, Vec<u8>, bool) {
        let echo = Vec::from(payload);
        if payload.len() < 8 {
            return (AemStatus::BAD_ARGUMENTS, echo, false);
        }
        let descriptor_type = DescriptorType(read_u16(payload, 0));
        let index = read_u16(payload, 2);
        let name_index = read_u16(payload, 4);
        let configuration = read_u16(payload, 6);
        let configured = !matches!(
            descriptor_type,
            DescriptorType::ENTITY | DescriptorType::CONFIGURATION
        );
        if configured && configuration != 0 {
            return (AemStatus::NO_SUCH_DESCRIPTOR, echo, false);
        }
        let mut name = match self.name_of(descriptor_type, index, name_index) {
            Ok(name) => name,
            Err(status) => return (status, echo, false),
        };
        let mut changed = false;
        if command_type == AemCommandType::SET_NAME {
            let Some(field) = payload.get(8..8 + NAME_LENGTH) else {
                return (AemStatus::BAD_ARGUMENTS, echo, false);
            };
            let text = String::from(crate::descriptor::aem_string(field));
            if text != name {
                let at = usize::from(index);
                match (descriptor_type, name_index) {
                    (DescriptorType::ENTITY, 0) => self.model.entity_name.clone_from(&text),
                    (DescriptorType::ENTITY, _) => self.model.group_name.clone_from(&text),
                    (DescriptorType::STREAM_INPUT, _) => {
                        self.model.inputs[at].name.clone_from(&text)
                    }
                    (DescriptorType::STREAM_OUTPUT, _) => {
                        self.model.outputs[at].name.clone_from(&text);
                    }
                    _ => {
                        self.names.insert((descriptor_type, index), text.clone());
                    }
                }
                self.events.push_back(EntityEvent::NameChanged);
                name = text;
                changed = true;
            }
        }
        let mut answer = Vec::from(&payload[..8]);
        answer.extend_from_slice(&name_field(&name));
        (AemStatus::SUCCESS, answer, changed)
    }

    /// The name at `name_index` of a descriptor, or why it has none: NO_SUCH_DESCRIPTOR where it has no such descriptor, NOT_SUPPORTED where the descriptor has no name, BAD_ARGUMENTS for a name index it lacks.
    fn name_of(
        &self,
        descriptor_type: DescriptorType,
        index: u16,
        name_index: u16,
    ) -> Result<String, AemStatus> {
        if descriptor_type == DescriptorType::ENTITY {
            return match (index, name_index) {
                (0, 0) => Ok(self.model.entity_name.clone()),
                (0, 1) => Ok(self.model.group_name.clone()),
                (0, _) => Err(AemStatus::BAD_ARGUMENTS),
                _ => Err(AemStatus::NO_SUCH_DESCRIPTOR),
            };
        }
        let octets = self
            .descriptor_octets(descriptor_type, index)
            .ok_or(AemStatus::NO_SUCH_DESCRIPTOR)?;
        if !NAMED.contains(&descriptor_type) {
            return Err(AemStatus::NOT_SUPPORTED);
        }
        if name_index != 0 {
            return Err(AemStatus::BAD_ARGUMENTS);
        }
        let field = octets
            .get(4..4 + NAME_LENGTH)
            .ok_or(AemStatus::NOT_SUPPORTED)?;
        Ok(crate::descriptor::aem_string(field).into())
    }

    /// A GET_AS_PATH answer for AVB_INTERFACE `index`: the path from the grandmaster, as gPTP gives it.
    fn as_path(&self, index: u16) -> Vec<u8> {
        let mut answer = Vec::from(index.to_be_bytes());
        answer.extend_from_slice(&(self.gptp.path.len() as u16).to_be_bytes());
        for identity in &self.gptp.path {
            answer.extend_from_slice(&identity.0.to_be_bytes());
        }
        answer
    }

    /// A GET_AVB_INFO answer for AVB_INTERFACE `index`.
    fn avb_info(&self, index: u16) -> Vec<u8> {
        let mut flags = AvbInfoFlags::GPTP_ENABLED | AvbInfoFlags::SRP_ENABLED;
        if self.gptp.as_capable {
            flags |= AvbInfoFlags::AS_CAPABLE;
        }
        let mut answer = Vec::with_capacity(28);
        answer.extend_from_slice(&DescriptorType::AVB_INTERFACE.0.to_be_bytes());
        answer.extend_from_slice(&index.to_be_bytes());
        answer.extend_from_slice(&self.gptp.grandmaster.0.to_be_bytes());
        answer.extend_from_slice(&self.gptp.propagation_delay.to_be_bytes());
        answer.push(self.gptp.domain);
        answer.push(flags.0);
        answer.extend_from_slice(&2u16.to_be_bytes());
        for (traffic_class, domain) in [1, 0].into_iter().zip(self.sr_classes) {
            answer.extend_from_slice(&[traffic_class, domain.priority]);
            answer.extend_from_slice(&domain.vlan_id.to_be_bytes());
        }
        answer
    }

    /// A GET_STREAM_INFO answer, in Milan's form (Milan 1.3, 5.4.2.10).
    fn stream_info(&self, descriptor_type: DescriptorType, index: u16) -> Option<Vec<u8>> {
        let mut flags = StreamInfoFlags::STREAM_FORMAT_VALID;
        let mut stream_id = StreamId(0);
        let mut destination = MacAddress([0; 6]);
        let mut vlan_id = 0;
        let mut latency = 0;
        let mut failure = (0, 0);
        let mut flags_ex = 0u32;
        let mut probing = 0u8;
        let format;
        match descriptor_type {
            DescriptorType::STREAM_OUTPUT => {
                let output = self.outputs.get(usize::from(index))?;
                format = self.model.outputs[usize::from(index)].current_format;
                stream_id = output.stream_id;
                destination = output.destination;
                vlan_id = output.vlan_id;
                flags |= StreamInfoFlags::STREAM_ID_VALID | StreamInfoFlags::STREAM_VLAN_ID_VALID;
                if destination != UNADDRESSED {
                    flags |= StreamInfoFlags::STREAM_DEST_MAC_VALID;
                }
                if self.model.outputs[usize::from(index)].class_b() {
                    flags |= StreamInfoFlags::CLASS_B;
                }
                if output.reservation.registering {
                    flags_ex |= 1;
                }
                // Milan 1.3, Table 5.9: advertised, with a listener ready,
                // or ready failed, registered for it.
                if output.streaming() {
                    flags |= StreamInfoFlags::CONNECTED;
                }
            }
            DescriptorType::STREAM_INPUT => {
                let input = self.inputs.get(usize::from(index))?;
                format = self.model.inputs[usize::from(index)].current_format;
                if let Some(binding) = input.binding {
                    flags |= StreamInfoFlags::CONNECTED;
                    flags |= StreamInfoFlags(u32::from(binding.flags.0));
                    // Probing ACTIVE until it settles, then COMPLETED.
                    probing = 2;
                }
                if let Some(Probe::Settled(stream)) = input.probe {
                    probing = 3;
                    stream_id = stream.stream_id;
                    destination = stream.destination;
                    vlan_id = stream.vlan_id;
                    flags |= StreamInfoFlags::STREAM_ID_VALID
                        | StreamInfoFlags::STREAM_DEST_MAC_VALID
                        | StreamInfoFlags::STREAM_VLAN_ID_VALID;
                    if input.reservation.talker_registered {
                        flags |= StreamInfoFlags::MSRP_ACC_LAT_VALID;
                        latency = input.reservation.accumulated_latency;
                    }
                    if let Some(found) = input.reservation.failure {
                        flags |= StreamInfoFlags::MSRP_FAILURE_VALID;
                        failure = found;
                    }
                }
                if input.reservation.registering {
                    flags_ex |= 1;
                }
            }
            _ => return None,
        }
        // A talker answering 0 means its SR class's VLAN.
        if vlan_id == 0 {
            vlan_id = self.sr_classes[usize::from(format.is_class_b())].vlan_id;
        }
        let acmp_status = match descriptor_type {
            DescriptorType::STREAM_INPUT => self.inputs[usize::from(index)].probe_status.0 & 0x1f,
            _ => 0,
        };
        let mut answer = Vec::with_capacity(56);
        answer.extend_from_slice(&descriptor_type.0.to_be_bytes());
        answer.extend_from_slice(&index.to_be_bytes());
        answer.extend_from_slice(&flags.0.to_be_bytes());
        answer.extend_from_slice(&format.0.to_be_bytes());
        answer.extend_from_slice(&stream_id.0.to_be_bytes());
        answer.extend_from_slice(&latency.to_be_bytes());
        answer.extend_from_slice(&destination.0);
        answer.push(failure.0);
        answer.push(0);
        answer.extend_from_slice(&failure.1.to_be_bytes());
        answer.extend_from_slice(&vlan_id.to_be_bytes());
        answer.extend_from_slice(&[0, 0]);
        answer.extend_from_slice(&flags_ex.to_be_bytes());
        answer.push((probing << 5) | acmp_status);
        answer.extend_from_slice(&[0, 0, 0]);
        Some(answer)
    }

    /// A GET_COUNTERS answer. Counters this entity does not keep read
    /// zero but are marked valid where Milan requires them.
    fn counters(&self, descriptor_type: DescriptorType, index: u16) -> Option<Vec<u8>> {
        let valid: u32 = match descriptor_type {
            DescriptorType::AVB_INTERFACE if index == 0 => 0b10_0011,
            DescriptorType::CLOCK_DOMAIN if index == 0 => 0b11,
            DescriptorType::STREAM_INPUT if usize::from(index) < self.inputs.len() => 0x0fff,
            DescriptorType::STREAM_OUTPUT if usize::from(index) < self.outputs.len() => 0xff,
            _ => return None,
        };
        let block = match descriptor_type {
            DescriptorType::STREAM_INPUT => self.inputs[usize::from(index)].counters,
            DescriptorType::STREAM_OUTPUT => self.outputs[usize::from(index)].counters,
            DescriptorType::CLOCK_DOMAIN => self.clock_counters,
            DescriptorType::AVB_INTERFACE => self.interface_counters,
            _ => [0; 32],
        };
        let mut answer = Vec::with_capacity(136);
        answer.extend_from_slice(&descriptor_type.0.to_be_bytes());
        answer.extend_from_slice(&index.to_be_bytes());
        answer.extend_from_slice(&valid.to_be_bytes());
        for counter in block {
            answer.extend_from_slice(&counter.to_be_bytes());
        }
        Some(answer)
    }

    fn handle_vendor_unique(
        &mut self,
        now: Instant,
        source: MacAddress,
        command: &VendorUniquePdu<'_>,
    ) {
        let mut data = Vec::new();
        let mut status = MvuStatus::NOT_IMPLEMENTED.0;
        if command.protocol_id == STATUS_PROTOCOL_ID && command.payload.len() >= 4 {
            let command_type = LiteCommandType(read_u16(command.payload, 0) & 0x7fff);
            let interface = read_u16(command.payload, 2);
            data.extend_from_slice(&command.payload[..2]);
            match self.lite {
                Some(lite) if command_type == LiteCommandType::GET_LITE_STATUS => {
                    if interface == lite.interface {
                        status = MvuStatus::SUCCESS.0;
                        data.extend_from_slice(&lite.to_bytes());
                    } else {
                        status = AemStatus::NO_SUCH_DESCRIPTOR.0;
                        data.extend_from_slice(&command.payload[2..]);
                    }
                }
                Some(lite) if command_type == LiteCommandType::SET_LITE_CONFIG => {
                    let flags = command.payload.get(4).copied().map(LiteConfigFlags);
                    let known = LiteConfigFlags::ESCALATION_ALLOWED.0;
                    status = if interface != lite.interface {
                        AemStatus::NO_SUCH_DESCRIPTOR.0
                    } else if command.payload.len() < 8
                        || flags.is_none_or(|flags| flags.0 & !known != 0)
                    {
                        AemStatus::BAD_ARGUMENTS.0
                    } else if !self.may_change(command.header.controller_entity_id) {
                        AemStatus::ENTITY_LOCKED.0
                    } else {
                        MvuStatus::SUCCESS.0
                    };
                    match flags {
                        Some(flags) if status == MvuStatus::SUCCESS.0 => {
                            let allowed = flags.contains(LiteConfigFlags::ESCALATION_ALLOWED);
                            let mut changed = lite;
                            changed.flags = if allowed {
                                changed.flags.union(LiteFlags::ESCALATION_ALLOWED)
                            } else {
                                changed.flags.difference(LiteFlags::ESCALATION_ALLOWED)
                            };
                            if changed != lite {
                                self.events.push_back(EntityEvent::LiteConfigChanged {
                                    escalation_allowed: allowed,
                                });
                                self.set_lite_status(changed);
                            }
                            data.extend_from_slice(&interface.to_be_bytes());
                            data.extend_from_slice(&[flags.0, 0, 0, 0]);
                        }
                        _ => data.extend_from_slice(&command.payload[2..]),
                    }
                }
                _ => data.extend_from_slice(&command.payload[2..]),
            }
        } else if command.protocol_id == MVU_PROTOCOL_ID && command.payload.len() >= 2 {
            let command_type = MvuCommandType(read_u16(command.payload, 0) & 0x7fff);
            data.extend_from_slice(&command.payload[..2]);
            if command_type == MvuCommandType::GET_MILAN_INFO {
                status = MvuStatus::SUCCESS.0;
                data.extend_from_slice(&[0, 0]);
                data.extend_from_slice(&1u32.to_be_bytes());
                data.extend_from_slice(&MilanFeatures::default().0.to_be_bytes());
                data.extend_from_slice(&[0; 4]);
                data.extend_from_slice(&MILAN_VERSION);
            } else {
                data.extend_from_slice(&command.payload[2..]);
            }
        } else if command.protocol_id == PROFILES_PROTOCOL_ID {
            (status, data) = profiles::answer(command.payload, &self.profiles);
        } else if let Some((answer_status, answer)) = self.answer_call(now, source, command) {
            status = answer_status;
            data = answer;
        } else {
            data.extend_from_slice(command.payload);
        }
        let pdu = VendorUniquePdu {
            header: AecpHeader {
                message_type: AecpMessageType::VENDOR_UNIQUE_RESPONSE,
                status,
                ..command.header
            },
            protocol_id: command.protocol_id,
            payload: &data,
        };
        let mut out = [0; 200];
        if let Ok(length) = pdu.encode(&mut out) {
            self.outgoing.push_back((source, out[..length].to_vec()));
        }
    }
}

/// ACMP commands addressed to a talker.
fn is_talker_command(message: AcmpMessageType) -> bool {
    matches!(
        message,
        AcmpMessageType::PROBE_TX_COMMAND
            | AcmpMessageType::DISCONNECT_TX_COMMAND
            | AcmpMessageType::GET_TX_STATE_COMMAND
            | AcmpMessageType::GET_TX_CONNECTION_COMMAND
    )
}

/// The TLVs of a refused Address Access command given back with nothing
/// read, as many as can be read, each READ's length zero, so they read
/// as a response's; and how many.
fn refused(command: &AddressAccessPdu<'_>) -> (u16, Vec<u8>) {
    let mut echo = Vec::new();
    let mut count = 0;
    for tlv in command.tlvs().map_while(Result::ok) {
        let tlv = if tlv.mode == AaMode::READ {
            AaTlv { length: 0, ..tlv }
        } else {
            tlv
        };
        let at = echo.len();
        echo.resize(at + AaTlv::HEADER_LEN + tlv.data.len(), 0);
        if tlv.encode(&mut echo[at..]).is_err() {
            echo.truncate(at);
            break;
        }
        count += 1;
    }
    (count, echo)
}

/// A piece of dynamic state: the command telling it, the descriptor's type and index, and the name index.
type StateKey = (u16, u16, u16, u16);

/// An ADD_AUDIO_MAPPINGS or REMOVE_AUDIO_MAPPINGS payload for stream port input `port`.
fn mappings_payload(port: u16, mappings: &[AudioMapping]) -> Vec<u8> {
    let mut payload = Vec::from(DescriptorType::STREAM_PORT_INPUT.0.to_be_bytes());
    payload.extend_from_slice(&port.to_be_bytes());
    payload.extend_from_slice(&(mappings.len() as u16).to_be_bytes());
    payload.extend_from_slice(&[0, 0]);
    for mapping in mappings {
        let mut octets = [0; 8];
        mapping.encode(&mut octets);
        payload.extend_from_slice(&octets);
    }
    payload
}

/// Stream `stream`'s `channels` channels to its clusters one to one.
fn one_to_one(stream: u16, channels: u16) -> Vec<AudioMapping> {
    (0..channels)
        .map(|channel| AudioMapping {
            stream_index: stream,
            stream_channel: channel,
            cluster_offset: channel,
            cluster_channel: 0,
        })
        .collect()
}

/// A firmware target's state: an upload going on, an image handed over and
/// not yet taken, one being checked, and the length of one kept.
#[derive(Debug, Clone)]
struct Firmware {
    maximum: u64,
    streams_running: bool,
    upload: Option<Upload>,
    stored: Option<StoredFirmware>,
    /// The store's and the upload's operation IDs and the image's length,
    /// until the program says how the check went.
    storing: Option<(u16, u16, u64)>,
    /// The length of the image kept, which its descriptor shows.
    staged: u64,
}

/// An upload going on: its length, the octets so far, its operation_id
/// and the last WRITE's offset and length.
#[derive(Debug, Clone)]
struct Upload {
    length: u64,
    data: Vec<u8>,
    operation_id: u16,
    last: Option<(u64, usize)>,
}

/// A firmware image a STORE or STORE_AND_REBOOT handed over, and whether
/// the entity restarts once it is kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredFirmware {
    pub image: Vec<u8>,
    pub reboot: bool,
}
