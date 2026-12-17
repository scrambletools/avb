//! The entity's side of calls ([`crate::call`]): an entity with calls set
//! answers Probe and Ring for its computer, and tells the program running
//! it of each new ring, which wakes the app that shows it. The rest of a
//! call goes between the apps' controllers.

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;
use core::time::Duration;

use avb_net::MacAddress;

use super::Entity;
use crate::aecp::VendorUniquePdu;
use crate::call::{
    CALL_PROTOCOL_ID, CallFlags, CallMessage, CallMessageType, CallStatus, ProbeAnswer, Ring,
    RingFlags, check_name,
};
use crate::id::EntityId;
use crate::time::Instant;

/// How long a ring is remembered, so a Ring sent again, its response
/// lost, gets the same answer and rings once.
const RING_KEPT: Duration = Duration::from_secs(30);
/// The least time between two new rings from one caller.
const CALLER_GAP: Duration = Duration::from_secs(2);
/// The least time between two new rings from anyone, as a controller's
/// ID is only what it says it is.
const RING_GAP: Duration = Duration::from_secs(1);
/// The most rings remembered.
const RINGS_KEPT: usize = 64;

/// How an entity takes calls.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallSettings {
    /// The name a Probe answers with, which [`check_name`] allows; one it
    /// refuses is answered as empty.
    pub name: String,
    /// Whether the app that shows calls is open, so a ring shows at once.
    pub app_open: bool,
    /// Whether that app supports call preview, which a Probe answer says.
    pub previews: bool,
}

/// What happened with calls that the program running the entity acts on.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CallEvent {
    /// A controller asked who takes calls: a time to see whether the app
    /// is open. Probes in a row before the program looks are one event.
    Probed,
    /// A new call rings, to be shown: from the controller `controller`,
    /// whose frames come from `source`, with what its Ring says of it.
    Ring {
        controller: EntityId,
        source: MacAddress,
        call_id: u64,
        name: String,
        flags: RingFlags,
    },
}

/// The entity's calls: how it takes them, and the rings it answered.
#[derive(Debug, Clone, Default)]
pub(super) struct Calls {
    settings: Option<CallSettings>,
    /// Rings answered as new, oldest first: who, which call, when.
    rings: VecDeque<(EntityId, u64, Instant)>,
    events: VecDeque<CallEvent>,
}

impl Entity {
    /// Takes calls as `settings` say, answering Probe and Ring, or with
    /// `None` takes none, answering them NOT_IMPLEMENTED as any entity
    /// without calls does.
    pub fn set_call(&mut self, settings: Option<CallSettings>) {
        if settings.is_none() {
            self.calls.rings.clear();
            self.calls.events.clear();
        }
        self.calls.settings = settings;
    }

    /// How the entity takes calls, if it does.
    pub fn call(&self) -> Option<&CallSettings> {
        self.calls.settings.as_ref()
    }

    /// The next call event, if any.
    pub fn poll_call_event(&mut self) -> Option<CallEvent> {
        self.calls.events.pop_front()
    }

    /// The status and payload answering `command` from `source`, if it
    /// is a call message and the entity takes calls.
    pub(super) fn answer_call(
        &mut self,
        now: Instant,
        source: MacAddress,
        command: &VendorUniquePdu<'_>,
    ) -> Option<(u8, Vec<u8>)> {
        if command.protocol_id != CALL_PROTOCOL_ID {
            return None;
        }
        let settings = self.calls.settings.as_ref()?;
        let Ok(message) = CallMessage::from_pdu(command) else {
            return Some((CallStatus::BAD_ARGUMENTS.0, command.payload.to_vec()));
        };
        let mut fields = [0; ProbeAnswer::MAX_LEN];
        let mut length = 0;
        let status = match message.message {
            CallMessageType::PROBE => {
                let mut flags = CallFlags::TAKES_CALLS;
                flags.set(CallFlags::APP_OPEN, settings.app_open);
                flags.set(CallFlags::PREVIEW, settings.previews);
                let name = if check_name(&settings.name).is_ok() {
                    settings.name.as_str()
                } else {
                    ""
                };
                length = ProbeAnswer { flags, name }.encode(&mut fields).unwrap_or(0);
                if self.calls.events.back() != Some(&CallEvent::Probed) {
                    self.calls.events.push_back(CallEvent::Probed);
                }
                CallStatus::SUCCESS
            }
            CallMessageType::RING => match Ring::decode(message.data) {
                Ok(ring) => self.ring(
                    now,
                    source,
                    command.header.controller_entity_id,
                    message.call_id,
                    ring,
                ),
                Err(_) => CallStatus::BAD_ARGUMENTS,
            },
            _ => CallStatus::NOT_IMPLEMENTED,
        };
        let reply = CallMessage {
            data: &fields[..length],
            ..CallMessage::new(message.message, message.call_id)
        };
        let mut payload = [0; crate::call::COMMON_LEN + ProbeAnswer::MAX_LEN];
        let length = reply.encode_payload(&mut payload).ok()?;
        Some((status.0, payload[..length].to_vec()))
    }

    /// Answers a Ring: SUCCESS for a new call, which rings, or for one
    /// rung already, which doesn't again; NO_RESOURCES for a new call
    /// sooner than the gaps allow.
    fn ring(
        &mut self,
        now: Instant,
        source: MacAddress,
        controller: EntityId,
        call_id: u64,
        ring: Ring<'_>,
    ) -> CallStatus {
        let calls = &mut self.calls;
        let since = |at: Instant| now.saturating_duration_since(at);
        calls.rings.retain(|&(_, _, at)| since(at) < RING_KEPT);
        if calls
            .rings
            .iter()
            .any(|&(from, call, _)| from == controller && call == call_id)
        {
            return CallStatus::SUCCESS;
        }
        let too_soon = calls
            .rings
            .iter()
            .any(|&(from, _, at)| from == controller && since(at) < CALLER_GAP)
            || calls
                .rings
                .back()
                .is_some_and(|&(_, _, at)| since(at) < RING_GAP);
        if too_soon {
            return CallStatus::NO_RESOURCES;
        }
        if calls.rings.len() == RINGS_KEPT {
            calls.rings.pop_front();
        }
        calls.rings.push_back((controller, call_id, now));
        calls.events.push_back(CallEvent::Ring {
            controller,
            source,
            call_id,
            name: ring.name.into(),
            flags: ring.flags,
        });
        CallStatus::SUCCESS
    }
}
