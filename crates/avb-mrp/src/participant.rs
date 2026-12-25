//! An MRP participant (IEEE 802.1Q-2022, 10.7) on one port for one
//! application: the Applicant and Registrar of each attribute, and the
//! join, leave, LeaveAll and periodic timers.
//!
//! Each attribute is named by its type and the leading octets of its
//! value (the stream ID of an MSRP talker or listener, an MVRP VLAN ID);
//! the rest of the value may change while it stays the same attribute.

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::vec::Vec;
use core::time::Duration;

use crate::mrpdu::{self, Event, Format, Message};

/// JoinTime (10.7.11).
const JOIN_TIME: Duration = Duration::from_millis(200);
/// LeaveTime: between 600 ms and 1 s, the registrar keeps a withdrawn
/// attribute before taking it off (10.7.11), unless a port sets its own
/// with [`Participant::with_leave_time`].
pub const LEAVE_TIME: Duration = Duration::from_millis(800);
/// LeaveAllTime, and the spread added to it at random (10.7.11).
const LEAVE_ALL_TIME: Duration = Duration::from_secs(10);
const LEAVE_ALL_SPREAD: Duration = Duration::from_secs(5);
/// PeriodicTime (10.7.10).
const PERIODIC_TIME: Duration = Duration::from_secs(1);

/// The Applicant states (10.7.7): Very anxious, Anxious, Quiet and
/// Leaving, as an Observer, Passive member, New or Active member.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Applicant {
    Vo,
    Vp,
    Vn,
    An,
    Aa,
    Qa,
    La,
    Ao,
    Qo,
    Ap,
    Qp,
    Lo,
}

/// The Registrar states (10.7.8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Registrar {
    In,
    Lv,
    Mt,
}

/// What an Applicant sends at its next transmit opportunity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Send {
    New,
    Join,
    Leave,
}

/// The events that move the state machines.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    New,
    Join,
    Leave,
    Received(Event),
    ReceivedLeaveAll,
    Transmit,
    TransmitLeaveAll,
    Periodic,
}

impl Applicant {
    /// Table 10-3 for a full participant, on a point-to-point link
    /// (operPointToPointMAC TRUE, as full-duplex Ethernet is) or on
    /// shared media. The In and Mt messages its `s` sends are left out:
    /// they only tell what this participant registers.
    fn step(self, step: Step, point_to_point: bool) -> (Applicant, Option<Send>) {
        use Applicant::*;
        let next = match (step, self) {
            (Step::New, _) => Vn,
            (Step::Join, Vo | Lo) => Vp,
            (Step::Join, La) => Aa,
            (Step::Join, Ao) => Ap,
            (Step::Join, Qo) => Qp,
            (Step::Leave, Vp) => Vo,
            // A New sent, or about to be, is left as a Join is.
            (Step::Leave, Vn | An | Aa | Qa) => La,
            (Step::Leave, Ap) => Ao,
            (Step::Leave, Qp) => Qo,
            // Note 4: on a point-to-point link another's Join cannot stand
            // for this participant's, as only it reaches the peer.
            (Step::Received(Event::JoinIn), Vo) if !point_to_point => Ao,
            (Step::Received(Event::JoinIn), Vp) if !point_to_point => Ap,
            (Step::Received(Event::JoinIn), Aa) => Qa,
            // Note 5: In confirms the peer registers it only there too.
            (Step::Received(Event::In), Aa) if point_to_point => Qa,
            (Step::Received(Event::JoinIn), Ao) => Qo,
            (Step::Received(Event::JoinIn), Ap) => Qp,
            (Step::Received(Event::JoinMt | Event::Mt), Qa) => Aa,
            (Step::Received(Event::JoinMt | Event::Mt), Qo) => Ao,
            (Step::Received(Event::JoinMt | Event::Mt), Qp) => Ap,
            (Step::Received(Event::JoinMt | Event::Mt), Lo) => Vo,
            (Step::Received(Event::Lv) | Step::ReceivedLeaveAll, state) => match state {
                Vo | Ao | Qo => Lo,
                An => Vn,
                Aa | Qa | Ap | Qp => Vp,
                other => other,
            },
            (Step::Transmit, state) => {
                return match state {
                    Vp => (Aa, Some(Send::Join)),
                    Vn => (An, Some(Send::New)),
                    An => (Qa, Some(Send::New)),
                    Aa | Ap => (Qa, Some(Send::Join)),
                    La => (Vo, Some(Send::Leave)),
                    Lo => (Vo, None),
                    other => (other, None),
                };
            }
            // With LeaveAll, what is declared goes out again with it, and
            // what was leaving needs no Leave of its own.
            (Step::TransmitLeaveAll, state) => {
                return match state {
                    Vp => (Aa, Some(Send::Join)),
                    Vn => (An, Some(Send::New)),
                    An => (Qa, Some(Send::New)),
                    Aa | Qa | Ap | Qp => (Qa, Some(Send::Join)),
                    Vo | La | Ao | Qo => (Lo, None),
                    Lo => (Lo, None),
                };
            }
            (Step::Periodic, Qa) => Aa,
            (Step::Periodic, Qp) => Ap,
            (_, state) => state,
        };
        (next, None)
    }

    /// Whether it waits to send at the next transmit opportunity (note 6).
    fn anxious(self) -> bool {
        matches!(
            self,
            Applicant::Vp
                | Applicant::Vn
                | Applicant::An
                | Applicant::Aa
                | Applicant::La
                | Applicant::Ap
        )
    }

    /// Whether it does not declare the attribute.
    fn observes(self) -> bool {
        matches!(
            self,
            Applicant::Vo | Applicant::Ao | Applicant::Qo | Applicant::Lo
        )
    }
}

/// A registration change on the port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Registration {
    /// A peer declares the attribute, or declares it with a new value or
    /// four-packed event.
    Joined {
        attribute_type: u8,
        value: Vec<u8>,
        four_packed: Option<u8>,
    },
    /// No peer declares the attribute any more.
    Left { attribute_type: u8, value: Vec<u8> },
}

#[derive(Debug, Clone)]
struct Attribute {
    applicant: Applicant,
    registrar: Registrar,
    /// When the Registrar takes the attribute off, while leaving.
    leave_at: Option<Duration>,
    /// What this participant declares, and the event it sends next.
    declared: Option<(Vec<u8>, Option<u8>)>,
    send: Option<Send>,
    /// What a peer declares.
    registered: Option<(Vec<u8>, Option<u8>)>,
}

impl Attribute {
    fn new() -> Self {
        Attribute {
            applicant: Applicant::Vo,
            registrar: Registrar::Mt,
            leave_at: None,
            declared: None,
            send: None,
            registered: None,
        }
    }
}

/// One application's participant on one port. Feed it received MRPDUs
/// and the time; take back MRPDUs to send, registration changes and the
/// next deadline. Times are durations from any start the caller keeps.
pub struct Participant {
    format: Format,
    attributes: BTreeMap<(u8, Vec<u8>), Attribute>,
    join_at: Option<Duration>,
    leave_all_at: Duration,
    periodic_at: Duration,
    /// The next MRPDU carries LeaveAll.
    leave_all_due: bool,
    random: u64,
    outgoing: VecDeque<Vec<u8>>,
    events: VecDeque<Registration>,
    /// The attribute type whose registration under the same key a
    /// declaration of a type displaces, if any.
    twin: fn(u8) -> Option<u8>,
    /// Whether the port's link joins it to one peer only
    /// (operPointToPointMAC), as full-duplex Ethernet does.
    point_to_point: bool,
    /// How long the registrar keeps a withdrawn attribute.
    leave_time: Duration,
    /// Whether its LeaveAll timer runs: not where it shares its port
    /// ([`Self::sharing_port`]).
    sends_leave_all: bool,
    /// How often every declaration goes again (PeriodicTime).
    periodic_time: Duration,
    /// The attributes the port's other participant declares, as its
    /// frames say ([`Self::handle_host_pdu`]).
    host_declares: BTreeSet<(u8, Vec<u8>)>,
}

impl Participant {
    /// A participant for the application `format` describes; `seed`
    /// spreads its timers from others'.
    pub fn new(format: Format, now: Duration, seed: u64) -> Self {
        let mut participant = Participant {
            format,
            attributes: BTreeMap::new(),
            join_at: None,
            leave_all_at: now,
            periodic_at: now + PERIODIC_TIME,
            leave_all_due: false,
            random: seed | 1,
            outgoing: VecDeque::new(),
            events: VecDeque::new(),
            twin: |_| None,
            point_to_point: true,
            leave_time: LEAVE_TIME,
            sends_leave_all: true,
            periodic_time: PERIODIC_TIME,
            host_declares: BTreeSet::new(),
        };
        participant.leave_all_at = now + participant.leave_all_period();
        participant
    }

    /// Has the participant share its port with another of the same
    /// application on this computer, which it doesn't run and which
    /// doesn't hear it: the system's own AVB stack on macOS, beside a
    /// program that sends and takes raw frames there. It never sends
    /// LeaveAll, which would have the bridge take the other's declarations
    /// off unless renewed within LeaveTime, as the other, not hearing it,
    /// can't know to. Its own declarations go again on a peer's LeaveAll,
    /// as ever, and on the other's, which the bridge takes as the port's,
    /// with [`Self::handle_host_pdu`]; and what the other declares too, it
    /// withdraws with no Leave, which would have the bridge take that off
    /// as well.
    pub fn sharing_port(mut self) -> Self {
        self.sends_leave_all = false;
        self.leave_all_at = Duration::MAX;
        self
    }

    /// Has every declaration go again each `periodic_time`, rather than
    /// each second: where its port's other participant's LeaveAll may go
    /// unseen ([`Self::sharing_port`]), often enough that a bridge keeps
    /// them through its LeaveTime, as each 200 ms does against 600 ms or
    /// more.
    pub fn with_periodic_time(mut self, periodic_time: Duration) -> Self {
        self.periodic_at = self.periodic_at.saturating_sub(self.periodic_time) + periodic_time;
        self.periodic_time = periodic_time;
        self
    }

    /// Has the participant work on shared media, where several peers hear
    /// each other, rather than on a point-to-point link, as AVB's
    /// full-duplex Ethernet always is: a peer's JoinIn of an attribute then
    /// stands for this participant's own until a LeaveAll (Table 10-3).
    pub fn on_shared_media(mut self) -> Self {
        self.point_to_point = false;
        self
    }

    /// Has a peer's declaration of one attribute type take its
    /// registration of the type `twin` names, under the same key, off at
    /// once: MSRP's Talker Advertise and Talker Failed of one stream, with
    /// [`crate::msrp::twin`]. A port registers at most one of the two for
    /// a stream (802.1Q-2022 35.2.6), so a talker changing between them
    /// with a Join of the new type alone leaves no stale registration of
    /// the old one, which would hide the old type's next Join.
    ///
    /// The displaced type's [`Registration::Left`] comes after the new
    /// type's [`Registration::Joined`]: keep talkers by type and stream,
    /// or have a Left take off only a talker of its own type, not every
    /// talker of the stream.
    pub fn with_twins(mut self, twin: fn(u8) -> Option<u8>) -> Self {
        self.twin = twin;
        self
    }

    /// Has the registrar keep a withdrawn attribute `leave_time`, rather
    /// than [`LEAVE_TIME`], before taking it off: longer on a link that
    /// loses frames now and then, as a Wi-Fi station's does, where a peer
    /// that missed a LeaveAll declares again only at its next periodic
    /// transmission, after the usual LeaveTime has run out.
    pub fn with_leave_time(mut self, leave_time: Duration) -> Self {
        self.leave_time = leave_time;
        self
    }

    /// Sets the registrar's LeaveTime, as [`Self::with_leave_time`] does,
    /// for attributes that start leaving from now on.
    pub fn set_leave_time(&mut self, leave_time: Duration) {
        self.leave_time = leave_time;
    }

    pub fn leave_time(&self) -> Duration {
        self.leave_time
    }

    fn next_random(&mut self) -> u64 {
        self.random ^= self.random << 13;
        self.random ^= self.random >> 7;
        self.random ^= self.random << 17;
        self.random
    }

    fn leave_all_period(&mut self) -> Duration {
        let spread = self.next_random() % LEAVE_ALL_SPREAD.as_millis() as u64;
        LEAVE_ALL_TIME + Duration::from_millis(spread)
    }

    fn key(&self, attribute_type: u8, value: &[u8]) -> (u8, Vec<u8>) {
        let length = (self.format.key_length)(attribute_type).min(value.len());
        (attribute_type, Vec::from(&value[..length]))
    }

    /// Asks for a transmit opportunity within JoinTime.
    fn arm_join(&mut self, now: Duration) {
        if self.join_at.is_none() {
            let spread = self.next_random() % JOIN_TIME.as_millis() as u64;
            self.join_at = Some(now + Duration::from_millis(spread));
        }
    }

    /// Sends what waits to be sent at the next `handle_timeout`, rather
    /// than within JoinTime, as a Join that must leave before a frame.
    pub fn hurry(&mut self, now: Duration) {
        if let Some(at) = &mut self.join_at {
            *at = (*at).min(now);
        }
    }

    /// Starts again as the port's link comes up, to a peer that may be
    /// another (802.1Q-2022 10.7.5.1): what a peer registered goes at
    /// once, each with its Left, and all that is declared goes out as New
    /// at the next `handle_timeout`.
    pub fn restart(&mut self, now: Duration) {
        for ((kind, _), attribute) in self.attributes.iter_mut() {
            attribute.registrar = Registrar::Mt;
            attribute.leave_at = None;
            if let Some((value, _)) = attribute.registered.take() {
                self.events.push_back(Registration::Left {
                    attribute_type: *kind,
                    value,
                });
            }
            if attribute.applicant == Applicant::La || attribute.declared.is_none() {
                attribute.applicant = Applicant::Vo;
                attribute.declared = None;
            } else {
                attribute.applicant = Applicant::Vn;
                self.join_at = Some(now);
            }
            attribute.send = None;
        }
        self.leave_all_due = false;
        self.leave_all_at = now + self.leave_all_period();
    }

    /// Declares the attribute `value` names, with `four_packed` for the
    /// types that carry one. Declaring it again with a different value or
    /// four-packed event sends the new one as a New, which the peer
    /// registers in place of the old.
    pub fn declare(
        &mut self,
        now: Duration,
        attribute_type: u8,
        value: Vec<u8>,
        four_packed: Option<u8>,
    ) {
        let key = self.key(attribute_type, &value);
        let attribute = self.attributes.entry(key).or_insert_with(Attribute::new);
        let wanted = Some((value, four_packed));
        let same = attribute.declared == wanted;
        let leaving = attribute.applicant == Applicant::La;
        if same && !leaving && !attribute.applicant.observes() {
            return;
        }
        attribute.declared = wanted;
        // No Leave between the old and the new: the peer would take the
        // attribute off, a stream with it, until the New came.
        let step = if !same || attribute.applicant.observes() {
            Step::New
        } else {
            Step::Join
        };
        attribute.applicant = attribute.applicant.step(step, self.point_to_point).0;
        self.arm_join(now);
    }

    /// Withdraws the attribute `key` names: the leading octets of its
    /// value, as the format counts them. Beside the port's other
    /// participant ([`Self::sharing_port`]), one that the other declares
    /// too goes with no Leave: the bridge registers it for the port, and
    /// keeps it on the other's declaration.
    pub fn withdraw(&mut self, now: Duration, attribute_type: u8, key: &[u8]) {
        let key = self.key(attribute_type, key);
        let quietly = self.host_declares.contains(&key);
        if let Some(attribute) = self.attributes.get_mut(&key)
            && attribute.declared.is_some()
        {
            if quietly {
                // As once its Leave has gone, with none sent.
                attribute.applicant = Applicant::Vo;
                attribute.declared = None;
                attribute.send = None;
                return;
            }
            attribute.applicant = attribute.applicant.step(Step::Leave, self.point_to_point).0;
            self.arm_join(now);
        }
    }

    /// Sends LeaveAll at `at`, or at the next `handle_timeout` once that
    /// has passed, as its LeaveAll timer would, unless the timer or a
    /// peer's LeaveAll comes first: every peer declares its attributes
    /// again within its JoinTime, rather than at its own next LeaveAll,
    /// as a participant that just took a port over from another needs.
    /// Every registration starts leaving, and what is declared goes out
    /// with the LeaveAll: so first declare all that should stay, as a
    /// peer takes off what no declaration renews within its LeaveTime.
    ///
    /// A participant sharing its port ([`Self::sharing_port`]) sends none.
    pub fn leave_all_at(&mut self, at: Duration) {
        if self.sends_leave_all {
            self.leave_all_at = self.leave_all_at.min(at);
        }
    }

    /// Handles an MRPDU that the port's other participant on this computer
    /// sent ([`Self::sharing_port`]), as a program that sees the frames
    /// the computer sends takes it. Its LeaveAll, which has the bridge
    /// take every declaration on the port off unless renewed within
    /// LeaveTime, has this participant's go again within JoinTime; so
    /// does its Leave of an attribute this one declares too, as VLAN 2.
    /// What it declares is its own, not a peer's: nothing is registered
    /// or taken off. This one notes it, though, to withdraw any of it with
    /// no Leave ([`Self::withdraw`]), until the other's Leave of it.
    pub fn handle_host_pdu(&mut self, now: Duration, pdu: &[u8]) {
        let decoded = mrpdu::decode(pdu, &self.format);
        let mut anxious = false;
        for ((kind, _), attribute) in self.attributes.iter_mut() {
            if attribute.declared.is_some() && decoded.leave_all.contains(kind) {
                attribute.applicant = attribute
                    .applicant
                    .step(Step::ReceivedLeaveAll, self.point_to_point)
                    .0;
                anxious |= attribute.applicant.anxious();
            }
        }
        for received in decoded.values {
            let key = self.key(received.attribute_type, &received.value);
            if received.event.declares() {
                self.host_declares.insert(key);
                continue;
            }
            if !matches!(received.event, Event::Lv) {
                continue;
            }
            self.host_declares.remove(&key);
            if let Some(attribute) = self.attributes.get_mut(&key)
                && attribute.declared.is_some()
            {
                attribute.applicant = attribute
                    .applicant
                    .step(Step::Received(Event::Lv), self.point_to_point)
                    .0;
                anxious |= attribute.applicant.anxious();
            }
        }
        if anxious {
            self.arm_join(now);
        }
    }

    /// Handles a received MRPDU's payload.
    pub fn handle_pdu(&mut self, now: Duration, pdu: &[u8]) {
        let decoded = mrpdu::decode(pdu, &self.format);
        for attribute_type in &decoded.leave_all {
            self.leave_all(now, Some(*attribute_type));
        }
        if !decoded.leave_all.is_empty() && self.sends_leave_all {
            // Another participant's LeaveAll stands for ours too.
            self.leave_all_at = now + self.leave_all_period();
        }
        for received in decoded.values {
            let key = self.key(received.attribute_type, &received.value);
            let twin = received
                .event
                .declares()
                .then(|| (self.twin)(received.attribute_type))
                .flatten()
                .map(|twin| self.key(twin, &received.value));
            let attribute = self.attributes.entry(key).or_insert_with(Attribute::new);
            attribute.applicant = attribute
                .applicant
                .step(Step::Received(received.event), self.point_to_point)
                .0;
            let before = attribute.registrar;
            match received.event {
                Event::New | Event::JoinIn | Event::JoinMt => {
                    attribute.registrar = Registrar::In;
                    attribute.leave_at = None;
                    let registered = Some((received.value.clone(), received.four_packed));
                    let changed = before == Registrar::Mt || attribute.registered != registered;
                    attribute.registered = registered;
                    if changed {
                        self.events.push_back(Registration::Joined {
                            attribute_type: received.attribute_type,
                            value: received.value,
                            four_packed: received.four_packed,
                        });
                    }
                }
                Event::Lv => {
                    if before != Registrar::Mt {
                        attribute.registrar = Registrar::Lv;
                        attribute.leave_at = Some(now + self.leave_time);
                    }
                }
                // The sender does not declare it: In and Mt only say
                // what it has registered (10.7.8).
                Event::In | Event::Mt => {}
            }
            if attribute.applicant.anxious() {
                self.arm_join(now);
            }
            if let Some(twin) = twin {
                self.displace(&twin);
            }
        }
    }

    /// Takes a peer's registration of `key` off at once, as an rLv! whose
    /// leave timer runs out at once (802.1Q-2022 35.2.6).
    fn displace(&mut self, key: &(u8, Vec<u8>)) {
        if let Some(attribute) = self.attributes.get_mut(key)
            && attribute.registrar != Registrar::Mt
        {
            attribute.registrar = Registrar::Mt;
            attribute.leave_at = None;
            if let Some((value, _)) = attribute.registered.take() {
                self.events.push_back(Registration::Left {
                    attribute_type: key.0,
                    value,
                });
            }
        }
    }

    /// LeaveAll for one attribute type, or every type when `None`: every
    /// registration starts leaving, and every declaration is made again.
    fn leave_all(&mut self, now: Duration, attribute_type: Option<u8>) {
        let mut anxious = false;
        for ((kind, _), attribute) in self.attributes.iter_mut() {
            if attribute_type.is_some_and(|wanted| wanted != *kind) {
                continue;
            }
            attribute.applicant = attribute
                .applicant
                .step(Step::ReceivedLeaveAll, self.point_to_point)
                .0;
            if attribute.registrar == Registrar::In {
                attribute.registrar = Registrar::Lv;
                attribute.leave_at = Some(now + self.leave_time);
            }
            anxious |= attribute.applicant.anxious();
        }
        if anxious {
            self.arm_join(now);
        }
    }

    /// Handles the timers due by `now`.
    pub fn handle_timeout(&mut self, now: Duration) {
        // Registrations that have finished leaving.
        let mut left = Vec::new();
        for ((kind, _), attribute) in self.attributes.iter_mut() {
            if attribute.leave_at.is_some_and(|at| at <= now) {
                attribute.leave_at = None;
                attribute.registrar = Registrar::Mt;
                if let Some((value, _)) = attribute.registered.take() {
                    left.push(Registration::Left {
                        attribute_type: *kind,
                        value,
                    });
                }
            }
        }
        self.events.extend(left);
        if now >= self.leave_all_at {
            self.leave_all_at = now + self.leave_all_period();
            self.leave_all_due = true;
            self.leave_all(now, None);
            self.join_at = Some(now);
        }
        if now >= self.periodic_at {
            self.periodic_at = now + self.periodic_time;
            let mut anxious = false;
            for attribute in self.attributes.values_mut() {
                attribute.applicant = attribute
                    .applicant
                    .step(Step::Periodic, self.point_to_point)
                    .0;
                anxious |= attribute.applicant.anxious();
            }
            if anxious {
                self.arm_join(now);
            }
        }
        if self.join_at.is_some_and(|at| at <= now) {
            self.join_at = None;
            self.transmit();
        }
        // Attributes neither declared nor registered are forgotten.
        self.attributes.retain(|_, attribute| {
            attribute.declared.is_some() && attribute.applicant != Applicant::Vo
                || attribute.registrar != Registrar::Mt
                || attribute.applicant.anxious()
        });
    }

    /// Sends what every anxious Applicant waits to send, with LeaveAll
    /// when it is due.
    fn transmit(&mut self) {
        let step = if self.leave_all_due {
            Step::TransmitLeaveAll
        } else {
            Step::Transmit
        };
        let mut messages: Vec<Message> = Vec::new();
        for ((kind, _), attribute) in self.attributes.iter_mut() {
            let leaving = attribute.applicant == Applicant::La;
            let (next, send) = attribute.applicant.step(step, self.point_to_point);
            attribute.applicant = next;
            attribute.send = send;
            // A withdrawal the LeaveAll completes, with no Leave of its own.
            if leaving && next != Applicant::La && send.is_none() {
                attribute.declared = None;
            }
            let Some(send) = send else {
                continue;
            };
            let Some((value, four_packed)) = attribute.declared.clone() else {
                continue;
            };
            let event = match send {
                Send::New => Event::New,
                Send::Join if attribute.registrar == Registrar::In => Event::JoinIn,
                Send::Join => Event::JoinMt,
                Send::Leave => Event::Lv,
            };
            if send == Send::Leave {
                attribute.declared = None;
            }
            match messages
                .iter_mut()
                .find(|message| message.attribute_type == *kind)
            {
                Some(message) => message.values.push((value, event, four_packed)),
                None => messages.push(Message {
                    attribute_type: *kind,
                    leave_all: self.leave_all_due,
                    values: Vec::from([(value, event, four_packed)]),
                }),
            }
        }
        if self.leave_all_due {
            // LeaveAll is the whole participant's: it goes for every type
            // the application has, those declared nothing of too, so that
            // peers declare again all they declare, of every type.
            for kind in
                (1..=u8::MAX).filter(|kind| (self.format.first_value_length)(*kind).is_some())
            {
                if !messages
                    .iter()
                    .any(|message| message.attribute_type == kind)
                {
                    messages.push(Message {
                        attribute_type: kind,
                        leave_all: true,
                        values: Vec::new(),
                    });
                }
            }
            messages.sort_by_key(|message| message.attribute_type);
        }
        self.leave_all_due = false;
        self.outgoing.extend(mrpdu::encode_within(
            &messages,
            &self.format,
            mrpdu::MAX_LENGTH,
        ));
    }

    /// The next MRPDU payload to send.
    pub fn poll_transmit(&mut self) -> Option<Vec<u8>> {
        self.outgoing.pop_front()
    }

    /// The next registration change.
    pub fn poll_event(&mut self) -> Option<Registration> {
        self.events.pop_front()
    }

    /// When `handle_timeout` should next be called.
    pub fn poll_timeout(&self) -> Duration {
        let leaving = self
            .attributes
            .values()
            .filter_map(|attribute| attribute.leave_at)
            .min();
        [
            Some(self.leave_all_at),
            Some(self.periodic_at),
            self.join_at,
            leaving,
        ]
        .into_iter()
        .flatten()
        .min()
        .unwrap_or(self.leave_all_at)
    }

    /// The attributes peers declare now: type, value and four-packed
    /// event.
    pub fn registered(&self) -> impl Iterator<Item = (u8, &[u8], Option<u8>)> {
        self.attributes.iter().filter_map(|((kind, _), attribute)| {
            let (value, four_packed) = attribute.registered.as_ref()?;
            Some((*kind, value.as_slice(), *four_packed))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MacAddress;
    use crate::msrp::{self, ListenerState, TalkerDeclaration};

    fn ms(millis: u64) -> Duration {
        Duration::from_millis(millis)
    }

    fn advertise() -> Vec<u8> {
        msrp::talker_value(&TalkerDeclaration {
            stream_id: 0x9c6b_0030_9a2b_0001,
            destination: MacAddress([0x91, 0xe0, 0xf0, 0x00, 0x12, 0x34]),
            vlan_id: 2,
            max_frame_size: 224,
            max_interval_frames: 1,
            priority: 3,
            rank: true,
            accumulated_latency: 0,
            failure: None,
            event: Event::New,
        })
    }

    /// Runs both participants from `from` to `to`, handing each one's
    /// MRPDUs to the other, and returns the registration changes each saw.
    fn run(
        one: &mut Participant,
        other: &mut Participant,
        from: u64,
        to: u64,
    ) -> (Vec<Registration>, Vec<Registration>) {
        let mut seen = (Vec::new(), Vec::new());
        for now in (from..=to).step_by(10).map(ms) {
            one.handle_timeout(now);
            other.handle_timeout(now);
            while let Some(pdu) = one.poll_transmit() {
                other.handle_pdu(now, &pdu);
            }
            while let Some(pdu) = other.poll_transmit() {
                one.handle_pdu(now, &pdu);
            }
            seen.0.extend(core::iter::from_fn(|| one.poll_event()));
            seen.1.extend(core::iter::from_fn(|| other.poll_event()));
        }
        seen
    }

    #[test]
    fn a_talker_and_a_listener_register_each_other() {
        let mut talker = Participant::new(msrp::FORMAT, ms(0), 1);
        let mut listener = Participant::new(msrp::FORMAT, ms(0), 2);
        talker.declare(ms(0), msrp::attribute::TALKER_ADVERTISE, advertise(), None);
        let (_, heard) = run(&mut talker, &mut listener, 0, 500);
        assert_eq!(
            heard,
            [Registration::Joined {
                attribute_type: msrp::attribute::TALKER_ADVERTISE,
                value: advertise(),
                four_packed: None,
            }]
        );
        let stream = advertise()[..8].to_vec();
        let ready = Some(ListenerState::Ready.number());
        listener.declare(ms(500), msrp::attribute::LISTENER, stream.clone(), ready);
        let (heard, _) = run(&mut talker, &mut listener, 500, 1000);
        assert_eq!(
            heard,
            [Registration::Joined {
                attribute_type: msrp::attribute::LISTENER,
                value: stream.clone(),
                four_packed: ready,
            }]
        );
        // LeaveAll cycles come and go without either losing the other.
        let (one, two) = run(&mut talker, &mut listener, 1000, 40_000);
        assert!(one.is_empty() && two.is_empty(), "{one:?} {two:?}");
        assert_eq!(talker.registered().count(), 1);
        assert_eq!(listener.registered().count(), 1);
        // Withdrawn, the listener is taken off within a leave time.
        listener.withdraw(ms(40_000), msrp::attribute::LISTENER, &stream);
        let (heard, _) = run(&mut talker, &mut listener, 40_000, 41_500);
        assert_eq!(
            heard,
            [Registration::Left {
                attribute_type: msrp::attribute::LISTENER,
                value: stream,
            }]
        );
    }

    /// More declarations than one frame holds go out in as many MRPDUs as
    /// they need, each within a frame, and stay registered through
    /// LeaveAll cycles.
    #[test]
    fn many_talkers_go_out_in_mrpdus_that_fit_a_frame() {
        let mut bridge = Participant::new(msrp::FORMAT, ms(0), 3);
        let mut peer = Participant::new(msrp::FORMAT, ms(0), 4);
        let streams = 80u64;
        for index in 0..streams {
            let value = msrp::talker_value(&TalkerDeclaration {
                stream_id: 0x9c6b_0030_9a2b_0000 + index,
                destination: MacAddress([0x91, 0xe0, 0xf0, 0x00, 0x12, index as u8]),
                vlan_id: 2,
                max_frame_size: 224,
                max_interval_frames: 1,
                priority: 3,
                rank: true,
                accumulated_latency: 0,
                failure: None,
                event: Event::New,
            });
            bridge.declare(ms(0), msrp::attribute::TALKER_ADVERTISE, value, None);
        }
        let mut longest = 0;
        let mut left = Vec::new();
        for now in (0..=40_000).step_by(10).map(ms) {
            bridge.handle_timeout(now);
            peer.handle_timeout(now);
            while let Some(pdu) = bridge.poll_transmit() {
                longest = longest.max(pdu.len());
                peer.handle_pdu(now, &pdu);
            }
            while let Some(pdu) = peer.poll_transmit() {
                bridge.handle_pdu(now, &pdu);
            }
            left.extend(
                core::iter::from_fn(|| peer.poll_event())
                    .filter(|event| matches!(event, Registration::Left { .. })),
            );
        }
        assert!(longest <= mrpdu::MAX_LENGTH, "{longest} octets");
        assert_eq!(peer.registered().count() as u64, streams);
        assert!(left.is_empty(), "{left:?}");
    }

    /// Withdrawn while still new, after its first New went out, a
    /// declaration still sends its Leave: the peer takes it off within a
    /// leave time, not at its LeaveAll.
    #[test]
    fn a_declaration_withdrawn_while_new_still_leaves() {
        let mut talker = Participant::new(msrp::FORMAT, ms(0), 7);
        let mut listener = Participant::new(msrp::FORMAT, ms(0), 8);
        let stream = advertise()[..8].to_vec();
        let ready = Some(ListenerState::Ready.number());
        listener.declare(ms(0), msrp::attribute::LISTENER, stream.clone(), ready);
        let mut now = 0;
        let mut joined = Vec::new();
        while joined.is_empty() {
            now += 10;
            listener.handle_timeout(ms(now));
            while let Some(pdu) = listener.poll_transmit() {
                talker.handle_pdu(ms(now), &pdu);
            }
            joined.extend(core::iter::from_fn(|| talker.poll_event()));
        }
        listener.withdraw(ms(now), msrp::attribute::LISTENER, &stream);
        let (heard, _) = run(&mut talker, &mut listener, now, now + 1500);
        assert_eq!(
            heard,
            [Registration::Left {
                attribute_type: msrp::attribute::LISTENER,
                value: stream,
            }]
        );
    }

    /// Table 10-3's Lv! column.
    #[test]
    fn a_leave_request_moves_each_state_as_the_table_says() {
        use Applicant::*;
        for (from, to) in [
            (Vo, Vo),
            (Vp, Vo),
            (Vn, La),
            (An, La),
            (Aa, La),
            (Qa, La),
            (La, La),
            (Ao, Ao),
            (Qo, Qo),
            (Ap, Ao),
            (Qp, Qo),
            (Lo, Lo),
        ] {
            assert_eq!(from.step(Step::Leave, true), (to, None), "{from:?}");
        }
    }

    /// Table 10-3's tx! and txLA! columns. With LeaveAll, VP sends its Join
    /// rather than the table's In or Mt, as all that is declared goes out
    /// with a LeaveAll.
    #[test]
    fn transmitting_moves_each_state_as_the_table_says() {
        use Applicant::*;
        let join = Some(Send::Join);
        let new = Some(Send::New);
        for (from, transmit, with_leave_all) in [
            (Vo, (Vo, None), (Lo, None)),
            (Vp, (Aa, join), (Aa, join)),
            (Vn, (An, new), (An, new)),
            (An, (Qa, new), (Qa, new)),
            (Aa, (Qa, join), (Qa, join)),
            (Qa, (Qa, None), (Qa, join)),
            (La, (Vo, Some(Send::Leave)), (Lo, None)),
            (Ao, (Ao, None), (Lo, None)),
            (Qo, (Qo, None), (Lo, None)),
            (Ap, (Qa, join), (Qa, join)),
            (Qp, (Qp, None), (Qa, join)),
            (Lo, (Vo, None), (Lo, None)),
        ] {
            assert_eq!(from.step(Step::Transmit, true), transmit, "{from:?}");
            assert_eq!(
                from.step(Step::TransmitLeaveAll, true),
                with_leave_all,
                "{from:?}"
            );
        }
    }

    /// Note 4: a peer's JoinIn stands for this participant's own Join, and
    /// quiets it, only on shared media.
    #[test]
    fn a_peers_join_in_stands_for_ours_only_on_shared_media() {
        use Applicant::*;
        let join_in = Step::Received(Event::JoinIn);
        assert_eq!(Vp.step(join_in, true).0, Vp);
        assert_eq!(Vo.step(join_in, true).0, Vo);
        assert_eq!(Vp.step(join_in, false).0, Ap);
        assert_eq!(Vo.step(join_in, false).0, Ao);
        // Passive, it still sends its Join when it next may.
        assert_eq!(Ap.step(Step::Transmit, false), (Qa, Some(Send::Join)));
    }

    #[test]
    fn a_new_four_packed_event_registers_again() {
        let mut talker = Participant::new(msrp::FORMAT, ms(0), 3);
        let mut listener = Participant::new(msrp::FORMAT, ms(0), 4);
        let stream = advertise()[..8].to_vec();
        let asking = Some(ListenerState::AskingFailed.number());
        listener.declare(ms(0), msrp::attribute::LISTENER, stream.clone(), asking);
        run(&mut talker, &mut listener, 0, 500);
        let ready = Some(ListenerState::Ready.number());
        listener.declare(ms(500), msrp::attribute::LISTENER, stream.clone(), ready);
        let (heard, _) = run(&mut talker, &mut listener, 500, 1000);
        assert_eq!(
            heard,
            [Registration::Joined {
                attribute_type: msrp::attribute::LISTENER,
                value: stream,
                four_packed: ready,
            }]
        );
    }

    /// A talker's new accumulated latency reaches the listener in place
    /// of the old, without a Leave that would stop the stream.
    #[test]
    fn a_new_value_replaces_the_old_without_a_leave() {
        let mut talker = Participant::new(msrp::FORMAT, ms(0), 5);
        let mut listener = Participant::new(msrp::FORMAT, ms(0), 6);
        talker.declare(ms(0), msrp::attribute::TALKER_ADVERTISE, advertise(), None);
        run(&mut talker, &mut listener, 0, 500);
        let mut later = advertise();
        let last = later.len() - 1;
        later[last] ^= 0x01;
        talker.declare(
            ms(500),
            msrp::attribute::TALKER_ADVERTISE,
            later.clone(),
            None,
        );
        let mut sent = Vec::new();
        for now in (500..=1000).step_by(10).map(ms) {
            talker.handle_timeout(now);
            while let Some(pdu) = talker.poll_transmit() {
                sent.extend(mrpdu::decode(&pdu, &msrp::FORMAT).values);
                listener.handle_pdu(now, &pdu);
            }
        }
        assert!(
            sent.iter().all(|value| value.event != Event::Lv),
            "{sent:?}"
        );
        assert_eq!(
            core::iter::from_fn(|| listener.poll_event()).collect::<Vec<_>>(),
            [Registration::Joined {
                attribute_type: msrp::attribute::TALKER_ADVERTISE,
                value: later,
                four_packed: None,
            }]
        );
    }

    /// A participant taking a port over from another, which the peer
    /// cannot tell apart, hears the peer's declarations within a JoinTime
    /// of its LeaveAll, not at the peer's next LeaveAll or, as here,
    /// PeriodicTime, and the peer keeps what it declared at once.
    #[test]
    fn a_participant_taking_over_hears_its_peer_at_once() {
        let mut talker = Participant::new(msrp::FORMAT, ms(0), 9);
        let mut before = Participant::new(msrp::FORMAT, ms(0), 10);
        talker.declare(ms(0), msrp::attribute::TALKER_ADVERTISE, advertise(), None);
        let stream = advertise()[..8].to_vec();
        let ready = Some(ListenerState::Ready.number());
        before.declare(ms(0), msrp::attribute::LISTENER, stream.clone(), ready);
        run(&mut talker, &mut before, 0, 3500);
        assert_eq!(talker.registered().count(), 1);
        // Gone without a Leave; another takes over, declaring the same.
        let mut after = Participant::new(msrp::FORMAT, ms(3500), 11);
        after.declare(ms(3500), msrp::attribute::LISTENER, stream.clone(), ready);
        after.leave_all_at(ms(3500));
        let (lost, heard) = run(&mut talker, &mut after, 3500, 3800);
        assert!(lost.is_empty(), "{lost:?}");
        assert_eq!(
            heard,
            [Registration::Joined {
                attribute_type: msrp::attribute::TALKER_ADVERTISE,
                value: advertise(),
                four_packed: None,
            }]
        );
    }

    /// A LeaveAll goes for every MSRP attribute type, those declared
    /// nothing of too, with what is declared.
    #[test]
    fn a_leave_all_goes_for_every_type() {
        let mut listener = Participant::new(msrp::FORMAT, ms(0), 12);
        let stream = advertise()[..8].to_vec();
        let ready = Some(ListenerState::Ready.number());
        listener.declare(ms(0), msrp::attribute::LISTENER, stream.clone(), ready);
        // Past the longest the LeaveAll timer takes.
        listener.handle_timeout(LEAVE_ALL_TIME + LEAVE_ALL_SPREAD);
        let pdu = listener.poll_transmit().expect("a LeaveAll");
        let decoded = mrpdu::decode(&pdu, &msrp::FORMAT);
        assert_eq!(decoded.leave_all, [1, 2, 3, 4]);
        assert_eq!(decoded.values.len(), 1);
        assert_eq!(decoded.values[0].value, stream);
    }

    /// A peer's Talker Failed takes its Talker Advertise of the same
    /// stream off at once and the other way round, so only one is ever
    /// registered, and a talker changing back with a Join alone, its
    /// Advertise never withdrawn, registers again.
    #[test]
    fn a_talker_turning_failed_and_back_displaces_its_twin() {
        let mut talker = Participant::new(msrp::FORMAT, ms(0), 13);
        let mut bridge = Participant::new(msrp::FORMAT, ms(0), 14).with_twins(msrp::twin);
        let failed = {
            let mut declaration = msrp::decode_talker(
                msrp::attribute::TALKER_ADVERTISE,
                &advertise(),
                Event::JoinIn,
            )
            .unwrap();
            declaration.failure = Some(msrp::TalkerFailure {
                bridge_id: 0x8000_000a_92ff_fe02,
                code: 8,
            });
            msrp::talker_value(&declaration)
        };
        let types = |participant: &Participant| -> Vec<u8> {
            participant.registered().map(|(kind, _, _)| kind).collect()
        };
        talker.declare(ms(0), msrp::attribute::TALKER_ADVERTISE, advertise(), None);
        run(&mut talker, &mut bridge, 0, 500);
        // Failed declared over the Advertise, which is not withdrawn.
        talker.declare(
            ms(500),
            msrp::attribute::TALKER_FAILED,
            failed.clone(),
            None,
        );
        let (_, heard) = run(&mut talker, &mut bridge, 500, 1000);
        assert_eq!(
            heard,
            [
                Registration::Joined {
                    attribute_type: msrp::attribute::TALKER_FAILED,
                    value: failed.clone(),
                    four_packed: None,
                },
                Registration::Left {
                    attribute_type: msrp::attribute::TALKER_ADVERTISE,
                    value: advertise(),
                },
            ]
        );
        assert_eq!(types(&bridge), [msrp::attribute::TALKER_FAILED]);
        // Failed withdrawn: the Advertise, still declared, comes back.
        talker.withdraw(ms(1000), msrp::attribute::TALKER_FAILED, &advertise()[..8]);
        let (_, heard) = run(&mut talker, &mut bridge, 1000, 3000);
        assert!(
            heard.contains(&Registration::Joined {
                attribute_type: msrp::attribute::TALKER_ADVERTISE,
                value: advertise(),
                four_packed: None,
            }),
            "{heard:?}"
        );
        assert_eq!(types(&bridge), [msrp::attribute::TALKER_ADVERTISE]);
    }

    /// Both ends of a link declaring the same attribute, as a bridge and
    /// its neighbor both declare VLAN 2 or an SR class domain, each answer
    /// the other's LeaveAll with their own Join within a JoinTime: another's
    /// JoinIn cannot stand for theirs on a point-to-point link (Table 10-3
    /// note 4), so neither's registration of the other ever lapses.
    #[test]
    fn peers_declaring_the_same_attribute_keep_registering_each_other() {
        let mut one = Participant::new(crate::mvrp::FORMAT, ms(0), 15);
        let mut other = Participant::new(crate::mvrp::FORMAT, ms(0), 16);
        for participant in [&mut one, &mut other] {
            participant.declare(ms(0), crate::mvrp::VID, crate::mvrp::value(2), None);
        }
        let (heard_by_one, heard_by_other) = run(&mut one, &mut other, 0, 120_000);
        for heard in [heard_by_one, heard_by_other] {
            assert!(
                !heard
                    .iter()
                    .any(|change| matches!(change, Registration::Left { .. })),
                "{heard:?}"
            );
        }
        assert_eq!(one.registered().count(), 1);
        assert_eq!(other.registered().count(), 1);
    }

    /// A peer whose LeaveAll carries its own declaration as JoinIn, as
    /// macOS's and the ESP boards' do, gets this participant's Join of the
    /// same attribute back within a JoinTime, and again after every
    /// LeaveAll, rather than a silence that lets the peer's registration
    /// of it lapse.
    #[test]
    fn a_leave_all_carrying_the_peers_join_in_is_answered() {
        let vlan = crate::mvrp::value(2);
        let mut bridge = Participant::new(crate::mvrp::FORMAT, ms(0), 17);
        bridge.declare(ms(0), crate::mvrp::VID, vlan.clone(), None);
        let leave_all = mrpdu::encode(
            &[Message {
                attribute_type: crate::mvrp::VID,
                leave_all: true,
                values: Vec::from([(vlan.clone(), Event::JoinIn, None)]),
            }],
            &crate::mvrp::FORMAT,
        );
        let mut now = 0;
        for round in 0..3 {
            // Between the peer's LeaveAlls, which come before this
            // participant's own LeaveAll timer runs out.
            let peer_leave_all = now + 2000;
            while now < peer_leave_all {
                now += 10;
                bridge.handle_timeout(ms(now));
                while bridge.poll_transmit().is_some() {}
            }
            bridge.handle_pdu(ms(now), &leave_all);
            let mut answered = false;
            for _ in 0..30 {
                now += 10;
                bridge.handle_timeout(ms(now));
                while let Some(pdu) = bridge.poll_transmit() {
                    answered |= mrpdu::decode(&pdu, &crate::mvrp::FORMAT)
                        .values
                        .iter()
                        .any(|value| value.value == vlan && value.event.declares());
                }
            }
            assert!(answered, "LeaveAll {round} went unanswered");
        }
    }

    #[test]
    fn a_peer_that_falls_silent_is_taken_off_after_its_leave_all() {
        let mut talker = Participant::new(msrp::FORMAT, ms(0), 5);
        let mut listener = Participant::new(msrp::FORMAT, ms(0), 6);
        talker.declare(ms(0), msrp::attribute::TALKER_ADVERTISE, advertise(), None);
        run(&mut talker, &mut listener, 0, 500);
        // The talker's frames stop arriving: the listener's own LeaveAll
        // starts its registration leaving, and nothing renews it.
        let mut left = Vec::new();
        for now in (500..=20_000).step_by(10).map(ms) {
            listener.handle_timeout(now);
            while listener.poll_transmit().is_some() {}
            left.extend(core::iter::from_fn(|| listener.poll_event()));
        }
        assert!(matches!(left[..], [Registration::Left { .. }]), "{left:?}");
    }

    /// A registrar given a longer LeaveTime keeps an attribute a LeaveAll
    /// started leaving past the usual 800 ms, for a peer that missed the
    /// LeaveAll and declares again only at its next periodic; with no
    /// declaration it still takes it off once its own LeaveTime is out.
    #[test]
    fn a_longer_leave_time_keeps_a_registration_through_a_missed_leave_all() {
        let mut usual = Participant::new(msrp::FORMAT, ms(0), 8);
        let mut longer = Participant::new(msrp::FORMAT, ms(0), 8).with_leave_time(ms(3000));
        assert_eq!(
            (usual.leave_time(), longer.leave_time()),
            (LEAVE_TIME, ms(3000))
        );
        let mut lefts = Vec::new();
        for registrar in [&mut usual, &mut longer] {
            let mut talker = Participant::new(msrp::FORMAT, ms(0), 7);
            talker.declare(ms(0), msrp::attribute::TALKER_ADVERTISE, advertise(), None);
            run(&mut talker, registrar, 0, 500);
            // The registrar's LeaveAll at 600 ms, which the peer misses;
            // nothing of the peer's arrives after it.
            registrar.leave_all_at(ms(600));
            let mut left_at = None;
            for now in (510..=5000).step_by(10).map(ms) {
                registrar.handle_timeout(now);
                while registrar.poll_transmit().is_some() {}
                while let Some(event) = registrar.poll_event() {
                    if matches!(event, Registration::Left { .. }) {
                        left_at.get_or_insert(now);
                    }
                }
            }
            lefts.push(left_at.expect("taken off in the end"));
        }
        // The usual one is off within a second of the LeaveAll; the longer
        // keeps it past then, and is off by 3 s after it.
        assert!(lefts[0] <= ms(1500), "{lefts:?}");
        assert!(lefts[1] > ms(1500) && lefts[1] <= ms(3700), "{lefts:?}");
    }

    /// Every MRPDU `participant` sends from `from` to `to`, its timers run
    /// each 10 ms.
    fn sent_alone(participant: &mut Participant, from: u64, to: u64) -> Vec<mrpdu::Decoded> {
        let mut sent = Vec::new();
        for now in (from..=to).step_by(10).map(ms) {
            participant.handle_timeout(now);
            while let Some(pdu) = participant.poll_transmit() {
                sent.push(mrpdu::decode(&pdu, &msrp::FORMAT));
            }
        }
        sent
    }

    /// Whether `decoded` declares `value`, of a Listener.
    fn declares(decoded: &mrpdu::Decoded, value: &[u8]) -> bool {
        decoded.values.iter().any(|sent| {
            sent.attribute_type == msrp::attribute::LISTENER
                && sent.value == value
                && sent.event.declares()
        })
    }

    /// A participant beside the system's own on its port sends no
    /// LeaveAll, on its timer or asked to, however long it runs.
    #[test]
    fn a_participant_sharing_its_port_never_sends_leave_all() {
        let mut ours = Participant::new(msrp::FORMAT, ms(0), 21).sharing_port();
        let stream = advertise()[..8].to_vec();
        let ready = Some(ListenerState::Ready.number());
        ours.declare(ms(0), msrp::attribute::LISTENER, stream.clone(), ready);
        ours.leave_all_at(ms(100));
        let total = (LEAVE_ALL_TIME + LEAVE_ALL_SPREAD).as_millis() as u64 * 3;
        let sent = sent_alone(&mut ours, 0, total);
        assert!(sent.iter().any(|decoded| declares(decoded, &stream)));
        assert!(
            sent.iter().all(|decoded| decoded.leave_all.is_empty()),
            "a LeaveAll went"
        );
    }

    /// The system's own participant's LeaveAll has ours declare again
    /// within JoinTime, as the bridge takes it for the port's; and what it
    /// declares itself is not registered as a peer's.
    #[test]
    fn the_hosts_leave_all_has_ours_go_again_and_registers_nothing() {
        let mut ours = Participant::new(msrp::FORMAT, ms(0), 22).sharing_port();
        let stream = advertise()[..8].to_vec();
        let ready = Some(ListenerState::Ready.number());
        ours.declare(ms(0), msrp::attribute::LISTENER, stream.clone(), ready);
        sent_alone(&mut ours, 0, 500);
        // The host's LeaveAll, with a Talker Advertise of its own.
        let mut host = Participant::new(msrp::FORMAT, ms(0), 23);
        host.declare(ms(0), msrp::attribute::TALKER_ADVERTISE, advertise(), None);
        host.handle_timeout(LEAVE_ALL_TIME + LEAVE_ALL_SPREAD);
        let pdu = host.poll_transmit().expect("the host's LeaveAll");
        assert!(!mrpdu::decode(&pdu, &msrp::FORMAT).leave_all.is_empty());
        ours.handle_host_pdu(ms(600), &pdu);
        let again = sent_alone(&mut ours, 600, 800);
        assert!(again.iter().any(|decoded| declares(decoded, &stream)));
        assert_eq!(ours.registered().count(), 0);
        assert_eq!(ours.poll_event(), None);
    }

    /// The system's own participant's Leave of an attribute ours declares
    /// too, which the bridge would take off, has ours declare it again.
    #[test]
    fn the_hosts_leave_of_what_ours_declares_has_it_go_again() {
        let stream = advertise()[..8].to_vec();
        let ready = Some(ListenerState::Ready.number());
        let mut ours = Participant::new(msrp::FORMAT, ms(0), 24).sharing_port();
        ours.declare(ms(0), msrp::attribute::LISTENER, stream.clone(), ready);
        sent_alone(&mut ours, 0, 500);
        let mut host = Participant::new(msrp::FORMAT, ms(0), 25);
        host.declare(ms(0), msrp::attribute::LISTENER, stream.clone(), ready);
        sent_alone(&mut host, 0, 300);
        host.withdraw(ms(300), msrp::attribute::LISTENER, &stream);
        host.handle_timeout(ms(500));
        let pdu = host.poll_transmit().expect("the host's Leave");
        assert!(
            mrpdu::decode(&pdu, &msrp::FORMAT)
                .values
                .iter()
                .any(|sent| matches!(sent.event, Event::Lv))
        );
        ours.handle_host_pdu(ms(600), &pdu);
        let again = sent_alone(&mut ours, 600, 800);
        assert!(again.iter().any(|decoded| declares(decoded, &stream)));
    }

    /// What the system's own participant declares too, as a class's
    /// Domain, ours withdraws with no Leave, which would have the bridge
    /// take it off; its own talker, which only it declares, gets its
    /// Leave. Once the host's Leave of the Domain is seen, ours sends one
    /// for it too.
    #[test]
    fn ours_leaves_nothing_the_host_declares_too() {
        let domain = msrp::Domain::CLASS_A.value();
        let talker = advertise();
        let leaves = |sent: &[mrpdu::Decoded], kind: u8| {
            sent.iter()
                .flat_map(|decoded| &decoded.values)
                .filter(|sent| sent.attribute_type == kind && matches!(sent.event, Event::Lv))
                .count()
        };
        let mut ours = Participant::new(msrp::FORMAT, ms(0), 27).sharing_port();
        ours.declare(ms(0), msrp::attribute::DOMAIN, domain.clone(), None);
        ours.declare(
            ms(0),
            msrp::attribute::TALKER_ADVERTISE,
            talker.clone(),
            None,
        );
        sent_alone(&mut ours, 0, 500);
        let mut host = Participant::new(msrp::FORMAT, ms(0), 28);
        host.declare(ms(0), msrp::attribute::DOMAIN, domain.clone(), None);
        host.handle_timeout(ms(300));
        while let Some(pdu) = host.poll_transmit() {
            ours.handle_host_pdu(ms(600), &pdu);
        }

        ours.withdraw(ms(700), msrp::attribute::DOMAIN, &domain);
        ours.withdraw(ms(700), msrp::attribute::TALKER_ADVERTISE, &talker);
        let sent = sent_alone(&mut ours, 700, 3000);
        assert_eq!(leaves(&sent, msrp::attribute::DOMAIN), 0);
        assert_eq!(leaves(&sent, msrp::attribute::TALKER_ADVERTISE), 1);
        assert!(
            sent.iter()
                .flat_map(|decoded| &decoded.values)
                .all(|sent| sent.attribute_type != msrp::attribute::DOMAIN),
            "the Domain went on"
        );

        // The host leaves the Domain: ours, declaring it again, leaves it
        // with a Leave of its own.
        ours.declare(ms(3000), msrp::attribute::DOMAIN, domain.clone(), None);
        sent_alone(&mut ours, 3000, 3300);
        host.withdraw(ms(3300), msrp::attribute::DOMAIN, &domain);
        host.handle_timeout(ms(3600));
        while let Some(pdu) = host.poll_transmit() {
            ours.handle_host_pdu(ms(3600), &pdu);
        }
        ours.withdraw(ms(3700), msrp::attribute::DOMAIN, &domain);
        let sent = sent_alone(&mut ours, 3700, 4500);
        assert_eq!(leaves(&sent, msrp::attribute::DOMAIN), 1);
    }

    /// With a PeriodicTime of 200 ms, a declaration goes again well within
    /// a bridge's LeaveTime, with no LeaveAll to prompt it.
    #[test]
    fn a_shorter_periodic_time_declares_again_that_often() {
        let stream = advertise()[..8].to_vec();
        let ready = Some(ListenerState::Ready.number());
        let mut ours = Participant::new(msrp::FORMAT, ms(0), 26)
            .sharing_port()
            .with_periodic_time(ms(200));
        ours.declare(ms(0), msrp::attribute::LISTENER, stream.clone(), ready);
        let sent = sent_alone(&mut ours, 0, 3000);
        let times = sent
            .iter()
            .filter(|decoded| declares(decoded, &stream))
            .count();
        assert!(times >= 8, "declared {times} times in 3 s");
    }

    /// As the link comes up again, what the old peer declared is gone at
    /// once, and what is declared goes out as New at once; what was
    /// leaving goes no more.
    #[test]
    fn a_restart_forgets_the_peer_and_declares_anew() {
        let domain = msrp::Domain::CLASS_A.value();
        let stream = advertise()[..8].to_vec();
        let mut ours = Participant::new(msrp::FORMAT, ms(0), 29);
        let mut peer = Participant::new(msrp::FORMAT, ms(0), 30);
        ours.declare(ms(0), msrp::attribute::DOMAIN, domain.clone(), None);
        ours.declare(ms(0), msrp::attribute::LISTENER, stream.clone(), Some(2));
        ours.handle_timeout(ms(300));
        while ours.poll_transmit().is_some() {}
        peer.declare(ms(0), msrp::attribute::DOMAIN, domain.clone(), None);
        peer.handle_timeout(ms(300));
        while let Some(pdu) = peer.poll_transmit() {
            ours.handle_pdu(ms(300), &pdu);
        }
        while ours.poll_event().is_some() {}
        ours.withdraw(ms(400), msrp::attribute::LISTENER, &stream);

        ours.restart(ms(400));
        assert_eq!(
            ours.poll_event(),
            Some(Registration::Left {
                attribute_type: msrp::attribute::DOMAIN,
                value: domain.clone(),
            })
        );
        assert_eq!(ours.poll_event(), None);
        assert_eq!(ours.registered().count(), 0);
        ours.handle_timeout(ms(400));
        let pdu = ours.poll_transmit().expect("sent at once");
        let values = mrpdu::decode(&pdu, &msrp::FORMAT).values;
        assert_eq!(values.len(), 1, "{values:?}");
        assert_eq!(values[0].value, domain);
        assert_eq!(values[0].event, Event::New);

        // The new peer's same Domain is news again.
        peer.restart(ms(400));
        peer.handle_timeout(ms(400));
        while let Some(pdu) = peer.poll_transmit() {
            ours.handle_pdu(ms(500), &pdu);
        }
        assert!(matches!(
            ours.poll_event(),
            Some(Registration::Joined { .. })
        ));
    }

    /// A hurried Join leaves at the next `handle_timeout`.
    #[test]
    fn a_hurried_declaration_leaves_at_once() {
        let mut ours = Participant::new(msrp::FORMAT, ms(0), 31);
        ours.hurry(ms(10));
        ours.handle_timeout(ms(10));
        assert_eq!(ours.poll_transmit(), None);
        let domain = msrp::Domain::CLASS_A.value();
        ours.declare(ms(10), msrp::attribute::DOMAIN, domain, None);
        ours.hurry(ms(10));
        ours.handle_timeout(ms(10));
        assert!(ours.poll_transmit().is_some());
    }
}
