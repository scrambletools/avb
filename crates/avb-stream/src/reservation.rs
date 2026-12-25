//! How a program with no entity of its own to bind reserves the streams
//! it listens to on the port: through the participant of the program
//! that runs the port's, as avb-endpointd does, which shares it
//! (`avb_mrp::sharing`), declaring the program's listeners and telling it
//! their talkers, as two participants on one port withdraw each other's
//! declarations; else with MRP participants of its own, MSRP and MVRP,
//! while no program runs one. Its own participants declare the streams
//! it talks too, and say who listens to them and the SR classes' domains
//! the bridge declares.
//!
//! The participants' frames, and what a shared one says, come on threads
//! of their own as [`Input`], into the program's loop, which hands each
//! back here.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use avb_mrp::msrp::{self, Domain, ListenerState, TalkerDeclaration};
use avb_mrp::sharing::{self, Hello, Notice, Refusal, Request, feature};
use avb_mrp::{Participant, Registration, mvrp};
use avb_net::{MacAddress, Socket};

/// MRP's JoinTime (802.1Q 10.7.11): a declaration or withdrawal goes out
/// within it.
const JOIN_TIME: Duration = Duration::from_millis(200);

/// The VLAN class A and B's streams run on, unless their talker says.
pub const VLAN: u16 = 2;

/// What the participants' threads read, for the program's loop to hand
/// back: to [`handle_msrp`](Reservation::handle_msrp),
/// [`handle_mvrp`](Reservation::handle_mvrp) and
/// [`handle_notice`](Reservation::handle_notice), and, for a connection
/// that closed, to share the participant again or take its own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Input {
    /// An MSRP or MVRP frame, for the program's own participants. Empty
    /// for participants beside the system's own
    /// ([`Reservation::own_beside_host`]): frames the system sent, which
    /// they queued, for the handler to take.
    Msrp(Vec<u8>),
    Mvrp(Vec<u8>),
    /// What the program sharing the port's participant said, and that the
    /// connection of this generation to it closed.
    Shared(Notice),
    SharedClosed(u64),
}

/// What the port says of a stream listened to, or of the participant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Heard {
    /// The stream's talker, as it declares it, Talker Advertise or
    /// Talker Failed, or none while no talker does.
    Talker(u64, Option<TalkerDeclaration>),
    /// The program sharing its participant cannot listen for this one now,
    /// as while the port runs AVB Lite, or can again.
    Unavailable,
    Available,
    /// It stops, on purpose, leaving this program's listeners registered
    /// while the port runs AVB, for it to declare them again at once.
    Leaving,
}

/// The program serving `interface`'s participant, connected, if one does.
fn connect(interface: &str) -> Option<UnixStream> {
    UnixStream::connect(sharing::socket_path(interface)?).ok()
}

/// The participants a program reserves its streams through.
pub enum Reservation {
    /// Its own, while no program runs the port's.
    Own(Box<OwnParticipants>),
    /// The port's, shared by the program that runs it.
    Shared(SharedParticipant),
}

/// MSRP and MVRP participants of the program's own.
pub struct OwnParticipants {
    msrp_socket: Arc<Socket>,
    mvrp_socket: Arc<Socket>,
    msrp: Participant,
    mvrp: Participant,
    /// The VLANs joined, the classes' and those of the talkers listened to.
    vlans: HashSet<u16>,
    /// SR class A and B's domains, as the bridge declares them.
    domains: [Domain; 2],
    /// The listeners declared, by stream ID.
    listeners: HashSet<u64>,
    /// The talkers declared, by stream ID: Talker Advertise or Talker
    /// Failed.
    talkers: HashMap<u64, u8>,
    /// Ends the sockets' reader threads as these go.
    stop: Arc<AtomicBool>,
    /// Beside the system's own participants, the frames they sent, MSRP's
    /// and MVRP's, which the readers queue.
    host: Option<Arc<HostFrames>>,
}

/// Frames the system's own participants sent on the port, beside the
/// program's: MSRP's, then MVRP's.
#[derive(Default)]
struct HostFrames {
    msrp: Mutex<VecDeque<Vec<u8>>>,
    mvrp: Mutex<VecDeque<Vec<u8>>>,
}

impl OwnParticipants {
    /// Declares an SR class's domain, joining its VLAN.
    fn declare_domain(&mut self, since: Duration, domain: Domain) {
        self.join(since, domain.vlan_id);
        self.msrp
            .declare(since, msrp::attribute::DOMAIN, domain.value(), None);
    }

    /// Takes a class's priority and VLAN from the bridge, declaring them
    /// as the port's own (AVB Core 3.2).
    fn adopt(&mut self, since: Duration) {
        for heard in registered_domains(&self.msrp) {
            for at in 0..self.domains.len() {
                if let Some(domain) = self.domains[at].adopting(heard) {
                    self.domains[at] = domain;
                    self.declare_domain(since, domain);
                }
            }
        }
    }

    /// Joins `vlan` through MVRP at once, before any frame goes on it.
    fn join(&mut self, since: Duration, vlan: u16) {
        if self.vlans.insert(vlan) {
            self.mvrp.declare(since, mvrp::VID, mvrp::value(vlan), None);
            self.mvrp.hurry(since);
        }
    }
}

impl HostFrames {
    fn take(queue: &Mutex<VecDeque<Vec<u8>>>) -> Vec<Vec<u8>> {
        queue
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .drain(..)
            .collect()
    }
}

/// The participant of the program that runs the port's, shared.
pub struct SharedParticipant {
    writer: UnixStream,
    /// Tells its reader's closing from an earlier connection's.
    generation: u64,
    /// What it said of itself on connecting: none while that is awaited,
    /// and version 0, which says nothing, once awaited in vain.
    hello: Option<Hello>,
    connected: Duration,
}

impl Drop for OwnParticipants {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

impl Drop for SharedParticipant {
    fn drop(&mut self) {
        // Its reader stops as the connection closes, and with it go the
        // listeners it declared for this program.
        let _ = self.writer.shutdown(std::net::Shutdown::Both);
    }
}

impl Reservation {
    /// The participant of the program serving `interface`'s, shared, if
    /// one does, its notices read into `sender` as of `generation`.
    pub fn share<T: From<Input> + Send + 'static>(
        interface: &str,
        sender: &Sender<T>,
        generation: u64,
        since: Duration,
    ) -> Option<Self> {
        shared(connect(interface)?, sender, generation, since).ok()
    }

    /// The program's own participants on `interface`, of address `mac`,
    /// their frames read into `sender`.
    pub fn own<T: From<Input> + Send + 'static>(
        interface: &str,
        mac: MacAddress,
        sender: &Sender<T>,
    ) -> io::Result<Self> {
        own(interface, mac, sender, None)
    }

    /// The program's own participants on `interface`, as
    /// [`own`](Self::own), beside the system's own AVB stack, which keeps
    /// the port and doesn't hear them, as on macOS
    /// ([`Participant::sharing_port`]). They never send LeaveAll, which
    /// would have the bridge take the system's declarations off. The
    /// frames the system sends, which the sockets see with the port's
    /// address `mac`, they take as its: its LeaveAll and its Leave of
    /// what they declare too have them declare again within JoinTime,
    /// and nothing it declares is registered as a peer's. Where its
    /// frames may go unseen, `periodic`, such as 200 ms, has them declare
    /// everything again that often, rather than each second.
    pub fn own_beside_host<T: From<Input> + Send + 'static>(
        interface: &str,
        mac: MacAddress,
        sender: &Sender<T>,
        periodic: Option<Duration>,
    ) -> io::Result<Self> {
        own(interface, mac, sender, Some(periodic))
    }

    /// Whether it is the port's participant, shared.
    pub fn is_shared(&self) -> bool {
        matches!(self, Self::Shared(_))
    }

    /// The generation a shared participant's connection was made as.
    pub fn generation(&self) -> Option<u64> {
        match self {
            Self::Shared(shared) => Some(shared.generation),
            Self::Own(_) => None,
        }
    }

    /// Whether the program can listen through it: always through its
    /// own; through another program's where that says it takes Listen,
    /// `None` while it is yet to say.
    pub fn listens(&self) -> Option<bool> {
        match self {
            Self::Shared(shared) => shared.hello.map(|hello| hello.has(feature::LISTENERS)),
            Self::Own(_) => Some(true),
        }
    }

    /// Declares class A and B's domains and joins their VLANs, which a program sharing
    /// its participant has done already.
    pub fn begin(&mut self, since: Duration) {
        if let Self::Own(own) = self {
            for domain in own.domains {
                own.declare_domain(since, domain);
            }
        }
    }

    /// Starts listening to `stream_id`: a program sharing its participant
    /// is asked to, and answers with its talker; the program's own
    /// participants look for its talker among what they registered.
    pub fn listen(&mut self, stream_id: u64) -> Option<Heard> {
        match self {
            Self::Own(own) => Some(Heard::Talker(stream_id, talker(&own.msrp, stream_id))),
            Self::Shared(shared) => {
                let _ = sharing::write_request(&mut shared.writer, &Request::Listen(stream_id));
                None
            }
        }
    }

    /// Stops listening to `stream_id`.
    pub fn unlisten(&mut self, since: Duration, stream_id: u64) {
        match self {
            Self::Own(own) => {
                if own.listeners.remove(&stream_id) {
                    own.msrp
                        .withdraw(since, msrp::attribute::LISTENER, &stream_id.to_be_bytes());
                }
            }
            Self::Shared(shared) => {
                let _ = sharing::write_request(&mut shared.writer, &Request::Unlisten(stream_id));
            }
        }
    }

    /// Declares the program's listener for the stream `talker` declares, Ready
    /// for its Talker Advertise and Asking Failed for its Talker Failed,
    /// joining its VLAN; or withdraws it for none. A program sharing its
    /// participant does that itself, as the talker comes and goes.
    pub fn follow(&mut self, since: Duration, stream_id: u64, talker: Option<&TalkerDeclaration>) {
        let Self::Own(own) = self else {
            return;
        };
        let key = stream_id.to_be_bytes().to_vec();
        let Some(talker) = talker else {
            if own.listeners.remove(&stream_id) {
                own.msrp.withdraw(since, msrp::attribute::LISTENER, &key);
            }
            return;
        };
        let vlan = if talker.vlan_id == 0 {
            VLAN
        } else {
            talker.vlan_id
        };
        own.join(since, vlan);
        let state = if talker.failure.is_some() {
            ListenerState::AskingFailed
        } else {
            ListenerState::Ready
        };
        own.listeners.insert(stream_id);
        own.msrp
            .declare(since, msrp::attribute::LISTENER, key, Some(state.number()));
    }

    /// Declares the program's talker of `talker.stream_id` through its own
    /// participants: its Talker Advertise, or Talker Failed where it says
    /// why, in place of the stream's declaration before, joining its VLAN.
    /// Beside the system's participants it is declared again each
    /// PeriodicTime, and never with a LeaveAll. Take its priority and VLAN
    /// from the class's domain as the bridge declares it
    /// ([`registered_domains`](Self::registered_domains),
    /// [`TalkerDeclaration::in_domain`]). A shared participant takes no
    /// talkers: this does nothing there.
    pub fn declare_talker(&mut self, since: Duration, talker: &TalkerDeclaration) {
        let Self::Own(own) = self else {
            return;
        };
        let vlan = if talker.vlan_id == 0 {
            VLAN
        } else {
            talker.vlan_id
        };
        own.join(since, vlan);
        declare_talker(&mut own.msrp, &mut own.talkers, since, talker);
    }

    /// Withdraws the program's talker of `stream_id`, its VLAN staying
    /// joined until [`close`](Self::close).
    pub fn withdraw_talker(&mut self, since: Duration, stream_id: u64) {
        if let Self::Own(own) = self {
            withdraw_talker(&mut own.msrp, &mut own.talkers, since, stream_id);
        }
    }

    /// The listeners of `stream_id`, as the bridge declares them to the
    /// program's own participants: Ready, Ready Failed or Asking Failed,
    /// or none while no listener is. Send the stream once one is ready
    /// ([`ListenerState::ready`]). Always none through a shared participant.
    pub fn listener_of(&self, stream_id: u64) -> Option<ListenerState> {
        match self {
            Self::Own(own) => listener_of(&own.msrp, stream_id),
            Self::Shared(_) => None,
        }
    }

    /// The SR classes' domains the bridge declares to the program's own
    /// participants, each with the priority and VLAN its talkers take
    /// ([`Domain::registered`]). None through a shared participant.
    pub fn registered_domains(&self) -> Vec<Domain> {
        match self {
            Self::Own(own) => registered_domains(&own.msrp),
            Self::Shared(_) => Vec::new(),
        }
    }

    /// Takes an MSRP frame the program's own participant received.
    pub fn handle_msrp(&mut self, since: Duration, bytes: &[u8]) {
        if let Self::Own(own) = self {
            if let Some(host) = &own.host {
                for frame in HostFrames::take(&host.msrp) {
                    own.msrp.handle_host_pdu(since, &frame);
                }
            }
            if !bytes.is_empty() {
                own.msrp.handle_pdu(since, bytes);
                own.adopt(since);
            }
        }
    }

    /// Takes an MVRP frame the program's own participant received.
    pub fn handle_mvrp(&mut self, since: Duration, bytes: &[u8]) {
        if let Self::Own(own) = self {
            if let Some(host) = &own.host {
                for frame in HostFrames::take(&host.mvrp) {
                    own.mvrp.handle_host_pdu(since, &frame);
                }
            }
            if !bytes.is_empty() {
                own.mvrp.handle_pdu(since, bytes);
            }
        }
    }

    /// Has the bridge declare again at once all it declares, which the
    /// program's own participants, new to the port, have yet to hear.
    pub fn leave_all(&mut self, since: Duration) {
        if let Self::Own(own) = self {
            own.msrp.leave_all_at(since);
        }
    }

    /// What the program sharing its participant said of a stream this one
    /// listens to, one of `listened`, or of itself.
    pub fn handle_notice(&mut self, notice: Notice, listened: &HashSet<u64>) -> Option<Heard> {
        let Self::Shared(shared) = self else {
            return None;
        };
        match notice {
            Notice::Hello(hello) => {
                shared.hello = Some(hello);
                None
            }
            Notice::Leaving => Some(Heard::Leaving),
            Notice::Talker { stream_id, talker } if listened.contains(&stream_id) => {
                Some(Heard::Talker(stream_id, talker))
            }
            Notice::Refused {
                stream_id,
                refusal: Refusal::Unavailable,
            } if listened.contains(&stream_id) => Some(Heard::Unavailable),
            Notice::Unavailable => Some(Heard::Unavailable),
            Notice::Available => Some(Heard::Available),
            _ => None,
        }
    }

    /// Runs the timers; a shared participant that said no hello in time is
    /// taken for version 0, which listens for no one.
    pub fn handle_timeout(&mut self, since: Duration) {
        match self {
            Self::Own(own) => {
                own.msrp.handle_timeout(since);
                own.mvrp.handle_timeout(since);
            }
            Self::Shared(shared) => {
                if shared.hello.is_none() && since >= shared.connected + sharing::HELLO_WAIT {
                    shared.hello = Some(Hello {
                        version: 0,
                        features: 0,
                    });
                }
            }
        }
    }

    /// What the program's own participants registered of the talkers of
    /// `listened`, each as it is now.
    pub fn poll_heard(&mut self, listened: &HashSet<u64>) -> Vec<Heard> {
        let Self::Own(own) = self else {
            return Vec::new();
        };
        while own.mvrp.poll_event().is_some() {}
        let mut changed = Vec::new();
        while let Some(registration) = own.msrp.poll_event() {
            let (Registration::Joined {
                attribute_type,
                value,
                ..
            }
            | Registration::Left {
                attribute_type,
                value,
            }) = registration;
            if matches!(
                attribute_type,
                msrp::attribute::TALKER_ADVERTISE | msrp::attribute::TALKER_FAILED
            ) && let Some(stream_id) = stream_of(&value)
                && listened.contains(&stream_id)
                && !changed.contains(&stream_id)
            {
                changed.push(stream_id);
            }
        }
        changed
            .into_iter()
            .map(|stream_id| Heard::Talker(stream_id, talker(&own.msrp, stream_id)))
            .collect()
    }

    /// When [`handle_timeout`](Self::handle_timeout) is next due, for the
    /// program's own participants.
    pub fn poll_timeout(&self) -> Option<Duration> {
        match self {
            Self::Own(own) => Some(own.msrp.poll_timeout().min(own.mvrp.poll_timeout())),
            Self::Shared(_) => None,
        }
    }

    /// Sends what the program's own participants queued.
    pub fn send(&mut self) {
        if let Self::Own(own) = self {
            // A VLAN is joined before a talker on it is declared.
            while let Some(pdu) = own.mvrp.poll_transmit() {
                let _ = own.mvrp_socket.send(avb_mrp::MVRP_DESTINATION, &pdu);
            }
            while let Some(pdu) = own.msrp.poll_transmit() {
                let _ = own.msrp_socket.send(avb_mrp::MSRP_DESTINATION, &pdu);
            }
        }
    }

    /// Withdraws all the program's own participants declared and sends
    /// the Leaves now, rather than within JoinTime, as it stops listening
    /// and talking, or goes. A shared one withdraws the program's listeners as its
    /// connection closes.
    pub fn close(&mut self, since: Duration) {
        let Self::Own(own) = self else {
            return;
        };
        for stream_id in std::mem::take(&mut own.listeners) {
            own.msrp
                .withdraw(since, msrp::attribute::LISTENER, &stream_id.to_be_bytes());
        }
        for (stream_id, attribute_type) in std::mem::take(&mut own.talkers) {
            own.msrp
                .withdraw(since, attribute_type, &stream_id.to_be_bytes());
        }
        for domain in own.domains {
            own.msrp
                .withdraw(since, msrp::attribute::DOMAIN, &domain.value());
        }
        for vlan in std::mem::take(&mut own.vlans) {
            own.mvrp.withdraw(since, mvrp::VID, &mvrp::value(vlan));
        }
        self.handle_timeout(since + JOIN_TIME);
        self.send();
    }
}

/// The program's own participants; `beside`, beside the system's, with
/// the PeriodicTime it may give.
fn own<T: From<Input> + Send + 'static>(
    interface: &str,
    mac: MacAddress,
    sender: &Sender<T>,
    beside: Option<Option<Duration>>,
) -> io::Result<Reservation> {
    let msrp_socket = Arc::new(Socket::open(interface, avb_mrp::ETHERTYPE_MSRP)?);
    msrp_socket.join_multicast(avb_mrp::MSRP_DESTINATION)?;
    let mvrp_socket = Arc::new(Socket::open(interface, avb_mrp::ETHERTYPE_MVRP)?);
    mvrp_socket.join_multicast(avb_mrp::MVRP_DESTINATION)?;
    let stop = Arc::new(AtomicBool::new(false));
    let host = beside.map(|_| Arc::new(HostFrames::default()));
    // Beside the system's participants, its frames, from the port's own
    // address, go to their queue.
    let queue = |pick: fn(&HostFrames) -> &Mutex<VecDeque<Vec<u8>>>| {
        host.clone().map(|host| Host { mac, host, pick })
    };
    read_into(
        msrp_socket.clone(),
        stop.clone(),
        sender.clone(),
        "avb-msrp",
        Input::Msrp,
        queue(|host| &host.msrp),
    )?;
    read_into(
        mvrp_socket.clone(),
        stop.clone(),
        sender.clone(),
        "avb-mvrp",
        Input::Mvrp,
        queue(|host| &host.mvrp),
    )?;
    let seed = mac
        .0
        .iter()
        .fold(0u64, |seed, octet| (seed << 8) | u64::from(*octet));
    // A Join of a stream's Talker Advertise or Talker Failed takes the
    // other's place, as a bridge may turn a talker failed and back with
    // Joins alone.
    let mut msrp_participant =
        Participant::new(msrp::FORMAT, Duration::ZERO, seed ^ 0x76).with_twins(msrp::twin);
    let mut mvrp_participant = Participant::new(mvrp::FORMAT, Duration::ZERO, seed ^ 0x5555);
    if let Some(periodic) = beside {
        msrp_participant = msrp_participant.sharing_port();
        mvrp_participant = mvrp_participant.sharing_port();
        if let Some(periodic) = periodic {
            msrp_participant = msrp_participant.with_periodic_time(periodic);
            mvrp_participant = mvrp_participant.with_periodic_time(periodic);
        }
    }
    Ok(Reservation::Own(Box::new(OwnParticipants {
        msrp_socket,
        mvrp_socket,
        msrp: msrp_participant,
        mvrp: mvrp_participant,
        vlans: HashSet::new(),
        domains: [Domain::CLASS_A, Domain::CLASS_B],
        listeners: HashSet::new(),
        talkers: HashMap::new(),
        stop,
        host,
    })))
}

/// Where a reader beside the system's participants puts their frames:
/// those from `mac`, into the queue `pick` gives.
struct Host {
    mac: MacAddress,
    host: Arc<HostFrames>,
    pick: fn(&HostFrames) -> &Mutex<VecDeque<Vec<u8>>>,
}

/// Reads `socket`'s frames into `sender` on a thread named `name` until
/// `stop`, each as `input` makes it.
fn read_into<T: From<Input> + Send + 'static>(
    socket: Arc<Socket>,
    stop: Arc<AtomicBool>,
    sender: Sender<T>,
    name: &str,
    input: fn(Vec<u8>) -> Input,
    host: Option<Host>,
) -> io::Result<()> {
    std::thread::Builder::new()
        .name(name.into())
        .spawn(move || {
            let mut buffer = vec![0u8; 1522];
            while !stop.load(Ordering::Relaxed) {
                match socket.receive(&mut buffer, Some(Duration::from_millis(200))) {
                    Ok(Some(received)) => {
                        let mut bytes = buffer[..received.length].to_vec();
                        // The system's frame is queued, and an empty one
                        // has the program's loop take it.
                        if let Some(host) = host.as_ref().filter(|host| received.source == host.mac)
                        {
                            (host.pick)(&host.host)
                                .lock()
                                .unwrap_or_else(PoisonError::into_inner)
                                .push_back(std::mem::take(&mut bytes));
                        }
                        if sender.send(input(bytes).into()).is_err() {
                            return;
                        }
                    }
                    Ok(None) => {}
                    Err(_) => std::thread::sleep(Duration::from_millis(200)),
                }
            }
        })?;
    Ok(())
}

/// The talker `msrp` registered for `stream_id`, advertised or failed.
fn talker(msrp: &Participant, stream_id: u64) -> Option<TalkerDeclaration> {
    msrp.registered()
        .find(|(attribute_type, value, _)| {
            matches!(
                *attribute_type,
                msrp::attribute::TALKER_ADVERTISE | msrp::attribute::TALKER_FAILED
            ) && stream_of(value) == Some(stream_id)
        })
        .and_then(|(attribute_type, value, _)| {
            msrp::decode_talker(attribute_type, value, avb_mrp::Event::New)
        })
}

/// Declares `talker` through `msrp`, which declares those of `talkers`:
/// its Talker Advertise, or Talker Failed where it says why, the stream's
/// other type withdrawn as this one takes its place.
fn declare_talker(
    msrp: &mut Participant,
    talkers: &mut HashMap<u64, u8>,
    since: Duration,
    talker: &TalkerDeclaration,
) {
    let attribute_type = if talker.failure.is_some() {
        msrp::attribute::TALKER_FAILED
    } else {
        msrp::attribute::TALKER_ADVERTISE
    };
    msrp.declare(since, attribute_type, msrp::talker_value(talker), None);
    if let Some(before) = talkers.insert(talker.stream_id, attribute_type)
        && before != attribute_type
    {
        msrp.withdraw(since, before, &talker.stream_id.to_be_bytes());
    }
}

/// Withdraws the talker of `stream_id` that `msrp` declares, one of
/// `talkers`.
fn withdraw_talker(
    msrp: &mut Participant,
    talkers: &mut HashMap<u64, u8>,
    since: Duration,
    stream_id: u64,
) {
    if let Some(attribute_type) = talkers.remove(&stream_id) {
        msrp.withdraw(since, attribute_type, &stream_id.to_be_bytes());
    }
}

/// The listeners `msrp` registered for `stream_id`.
fn listener_of(msrp: &Participant, stream_id: u64) -> Option<ListenerState> {
    msrp.registered()
        .find(|(attribute_type, value, _)| {
            *attribute_type == msrp::attribute::LISTENER && stream_of(value) == Some(stream_id)
        })
        .map(|(_, _, four_packed)| ListenerState::from_number(four_packed.unwrap_or(0)))
}

/// The SR classes' domains `msrp` registered.
fn registered_domains(msrp: &Participant) -> Vec<Domain> {
    msrp.registered()
        .filter(|(attribute_type, ..)| *attribute_type == msrp::attribute::DOMAIN)
        .filter_map(|(_, value, _)| Domain::decode(value))
        .collect()
}

/// Shares the participant `stream` reaches, its notices read into `sender`
/// on a thread of their own, saying hello first.
fn shared<T: From<Input> + Send + 'static>(
    mut stream: UnixStream,
    sender: &Sender<T>,
    generation: u64,
    since: Duration,
) -> io::Result<Reservation> {
    let hello = Hello {
        version: sharing::VERSION,
        features: feature::HANDOFF,
    };
    sharing::write_request(&mut stream, &Request::Hello(hello))?;
    let mut reader = stream.try_clone()?;
    let sender = sender.clone();
    std::thread::Builder::new()
        .name("avb-sharing".into())
        .spawn(move || {
            while let Ok(notice) = sharing::read_notice(&mut reader) {
                if sender.send(Input::Shared(notice).into()).is_err() {
                    return;
                }
            }
            let _ = sender.send(Input::SharedClosed(generation).into());
        })?;
    Ok(Reservation::Shared(SharedParticipant {
        writer: stream,
        generation,
        hello: None,
        connected: since,
    }))
}

/// The stream ID a listener or talker attribute starts with.
fn stream_of(value: &[u8]) -> Option<u64> {
    Some(u64::from_be_bytes(value.get(..8)?.try_into().ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    const STREAM: u64 = 0x8c1f_6436_c180_0000;

    fn declaration(failed: bool) -> TalkerDeclaration {
        TalkerDeclaration {
            stream_id: STREAM,
            destination: MacAddress([0x91, 0xe0, 0xf0, 0, 0x12, 1]),
            vlan_id: VLAN,
            max_frame_size: 1500,
            max_interval_frames: 3,
            priority: 2,
            rank: true,
            accumulated_latency: 500_000,
            failure: failed.then_some(msrp::TalkerFailure {
                bridge_id: 0x1234,
                code: 1,
            }),
            event: avb_mrp::Event::New,
        }
    }

    #[test]
    fn stream_ids_are_read_from_attributes() {
        assert_eq!(stream_of(&0x1234u64.to_be_bytes()), Some(0x1234));
        assert_eq!(stream_of(&[1, 2]), None);
    }

    /// The listener says hello, asks the program to listen, and hears the
    /// talker, through a socket pair.
    #[test]
    fn a_shared_participant_listens_for_another_program() {
        let (ours, mut theirs) = UnixStream::pair().unwrap();
        let (sender, receiver) = std::sync::mpsc::channel();
        let mut reservation = shared(ours, &sender, 1, Duration::ZERO).unwrap();
        assert!(reservation.is_shared());
        assert_eq!(
            sharing::read_request(&mut theirs).unwrap(),
            Request::Hello(Hello {
                version: sharing::VERSION,
                features: feature::HANDOFF,
            })
        );
        assert_eq!(reservation.listens(), None);
        assert_eq!(reservation.listen(STREAM), None);
        assert_eq!(
            sharing::read_request(&mut theirs).unwrap(),
            Request::Listen(STREAM)
        );
        let listened = HashSet::from([STREAM]);
        let notices = [
            Notice::Hello(Hello {
                version: 2,
                features: feature::LISTENERS | feature::HANDOFF,
            }),
            Notice::Talker {
                stream_id: STREAM,
                talker: Some(declaration(false)),
            },
            // Another program's stream.
            Notice::Talker {
                stream_id: 5,
                talker: None,
            },
            Notice::Leaving,
        ];
        for notice in &notices {
            sharing::write_notice(&mut theirs, notice).unwrap();
        }
        let mut heard = Vec::new();
        for _ in 0..notices.len() {
            let Ok(Input::Shared(notice)) = receiver.recv_timeout(Duration::from_secs(2)) else {
                panic!("no notice");
            };
            heard.extend(reservation.handle_notice(notice, &listened));
        }
        assert_eq!(reservation.listens(), Some(true));
        assert_eq!(
            heard,
            [
                Heard::Talker(STREAM, Some(declaration(false))),
                Heard::Leaving
            ]
        );
        reservation.unlisten(Duration::ZERO, STREAM);
        assert_eq!(
            sharing::read_request(&mut theirs).unwrap(),
            Request::Unlisten(STREAM)
        );
        drop(theirs);
        assert!(matches!(
            receiver.recv_timeout(Duration::from_secs(2)),
            Ok(Input::SharedClosed(1))
        ));
    }

    /// A participant that says no hello listens for no one.
    #[test]
    fn a_silent_participant_is_taken_for_version_0() {
        let (ours, _theirs) = UnixStream::pair().unwrap();
        let (sender, _receiver) = std::sync::mpsc::channel::<Input>();
        let mut reservation = shared(ours, &sender, 1, Duration::ZERO).unwrap();
        reservation.handle_timeout(sharing::HELLO_WAIT);
        assert_eq!(reservation.listens(), Some(false));
    }

    /// The program's own participant reads the talker of a stream from what the
    /// bridge declares.
    #[test]
    fn an_own_participant_hears_the_talker() {
        let mut bridge = Participant::new(msrp::FORMAT, Duration::ZERO, 1).with_twins(msrp::twin);
        let mut ours = Participant::new(msrp::FORMAT, Duration::ZERO, 2).with_twins(msrp::twin);
        let mut since = Duration::ZERO;
        let exchange = |from: &mut Participant, to: &mut Participant, since: Duration| {
            from.handle_timeout(since);
            while let Some(pdu) = from.poll_transmit() {
                to.handle_pdu(since, &pdu);
            }
        };
        bridge.declare(
            since,
            msrp::attribute::TALKER_ADVERTISE,
            msrp::talker_value(&declaration(false)),
            None,
        );
        for _ in 0..10 {
            since += Duration::from_millis(100);
            exchange(&mut bridge, &mut ours, since);
            exchange(&mut ours, &mut bridge, since);
        }
        assert_eq!(talker(&ours, STREAM), Some(declaration(false)));
        assert_eq!(talker(&ours, 9), None);
    }

    /// The program's own participant declares its talker, the bridge
    /// registering it, Advertise then Failed in its place, then none; and
    /// reads the listener and the domains the bridge declares.
    #[test]
    fn an_own_participant_talks_and_hears_its_listeners() {
        let mut bridge = Participant::new(msrp::FORMAT, Duration::ZERO, 1).with_twins(msrp::twin);
        let mut ours = Participant::new(msrp::FORMAT, Duration::ZERO, 2).with_twins(msrp::twin);
        let mut talkers = HashMap::new();
        let mut since = Duration::ZERO;
        // 1.5 s of frames each way, past JoinTime and LeaveTime.
        fn exchange(bridge: &mut Participant, ours: &mut Participant, since: &mut Duration) {
            fn send(from: &mut Participant, to: &mut Participant, since: Duration) {
                from.handle_timeout(since);
                while let Some(pdu) = from.poll_transmit() {
                    to.handle_pdu(since, &pdu);
                }
            }
            for _ in 0..15 {
                *since += Duration::from_millis(100);
                send(bridge, ours, *since);
                send(ours, bridge, *since);
            }
        }

        declare_talker(&mut ours, &mut talkers, since, &declaration(false));
        let class_a = Domain {
            priority: 4,
            vlan_id: 3,
            ..Domain::CLASS_A
        };
        bridge.declare(since, msrp::attribute::DOMAIN, class_a.value(), None);
        exchange(&mut bridge, &mut ours, &mut since);
        assert_eq!(talker(&bridge, STREAM), Some(declaration(false)));
        assert_eq!(listener_of(&ours, STREAM), None);
        assert_eq!(registered_domains(&ours), [class_a]);
        assert_eq!(
            Domain::CLASS_A.registered(registered_domains(&ours)),
            class_a
        );

        bridge.declare(
            since,
            msrp::attribute::LISTENER,
            STREAM.to_be_bytes().to_vec(),
            Some(ListenerState::Ready.number()),
        );
        exchange(&mut bridge, &mut ours, &mut since);
        assert_eq!(listener_of(&ours, STREAM), Some(ListenerState::Ready));
        assert_eq!(listener_of(&ours, 9), None);

        // Failed in Advertise's place, and Advertise again.
        declare_talker(&mut ours, &mut talkers, since, &declaration(true));
        exchange(&mut bridge, &mut ours, &mut since);
        assert_eq!(talker(&bridge, STREAM), Some(declaration(true)));
        declare_talker(&mut ours, &mut talkers, since, &declaration(false));
        exchange(&mut bridge, &mut ours, &mut since);
        assert_eq!(talker(&bridge, STREAM), Some(declaration(false)));

        withdraw_talker(&mut ours, &mut talkers, since, STREAM);
        bridge.withdraw(since, msrp::attribute::LISTENER, &STREAM.to_be_bytes());
        exchange(&mut bridge, &mut ours, &mut since);
        assert_eq!(talker(&bridge, STREAM), None);
        assert_eq!(listener_of(&ours, STREAM), None);
        assert!(talkers.is_empty());
    }
}
