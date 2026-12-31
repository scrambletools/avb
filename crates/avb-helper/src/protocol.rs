use std::ffi::CStr;

#[cfg(any(feature = "server", test))]
use avb_net::MacAddress;
use avb_net::broker::Kind;

use crate::xpc::Message;

/// Raised for a change either side cannot do without.
pub const VERSION: u64 = 1;
/// In the team's app group, which a sandboxed app needs to look it up.
pub const SERVICE: &CStr = c"8EN7PJ4532.run.scramble.avb.helper";

#[cfg(not(feature = "any-signature"))]
pub const HELPER_SIGNATURE: Option<&CStr> = Some(
    c"anchor apple generic and certificate leaf[subject.OU] = \"8EN7PJ4532\" and identifier \"run.scramble.avb-helper\"",
);
/// The team's own signature, or the App Store's on an app of the team.
#[cfg(all(feature = "server", not(feature = "any-signature")))]
pub const APP_SIGNATURE: Option<&CStr> = Some(
    c"anchor apple generic and (certificate leaf[subject.OU] = \"8EN7PJ4532\" or (certificate leaf[field.1.2.840.113635.100.6.1.9] exists and entitlement[\"com.apple.application-identifier\"] = \"8EN7PJ4532.\"*))",
);
#[cfg(feature = "any-signature")]
pub const HELPER_SIGNATURE: Option<&CStr> = None;
#[cfg(all(feature = "server", feature = "any-signature"))]
pub const APP_SIGNATURE: Option<&CStr> = None;

pub const ASK: &CStr = c"ask";
pub const ERROR: &CStr = c"error";
pub const PROTOCOL: &CStr = c"protocol";
pub const INTERFACE: &CStr = c"interface";
pub const DEVICE: &CStr = c"device";
pub const NUMBER: &CStr = c"number";
pub const BUFFER: &CStr = c"buffer";
pub const FIRST: &CStr = c"first";
pub const LAST: &CStr = c"last";
pub const DROPPED: &CStr = c"dropped";
pub const UPTIME: &CStr = c"uptime";
pub const GPTP: &CStr = c"gptp";
pub const RATE: &CStr = c"rate";
pub const GRANDMASTER: &CStr = c"grandmaster";
const KIND: &CStr = c"kind";
const ETHERTYPE: &CStr = c"ethertype";
const SUBTYPE: &CStr = c"subtype";
const DESTINATIONS: &CStr = c"destinations";

pub const HELLO: u64 = 1;
pub const OPEN: u64 = 2;
pub const KEEP: u64 = 3;
pub const COUNT: u64 = 4;
pub const CLOSE: u64 = 5;
pub const CLOCK: u64 = 6;

/// AVTP, MSRP, MVRP and gPTP.
#[cfg(any(feature = "server", test))]
const ETHERTYPES: [u16; 4] = [0x22f0, 0x22ea, 0x88f5, 0x88f7];

pub fn write_kind(message: &Message, kind: Kind) {
    match kind {
        Kind::Payloads { ethertype } => {
            message.set_number(KIND, 1);
            message.set_number(ETHERTYPE, ethertype.into());
        }
        Kind::Stream {
            subtype,
            destinations: [first, second],
        } => {
            message.set_number(KIND, 2);
            message.set_number(SUBTYPE, subtype.into());
            message.set_bytes(DESTINATIONS, &[first.0, second.0].concat());
        }
        Kind::Send => message.set_number(KIND, 3),
    }
}

/// The kind asked for, where it is one the helper serves.
#[cfg(any(feature = "server", test))]
pub fn read_kind(message: &Message) -> Option<Kind> {
    match message.number(KIND) {
        1 => {
            let ethertype = u16::try_from(message.number(ETHERTYPE)).ok()?;
            ETHERTYPES
                .contains(&ethertype)
                .then_some(Kind::Payloads { ethertype })
        }
        2 => {
            let subtype = u8::try_from(message.number(SUBTYPE)).ok()?;
            let bytes: [u8; 12] = message.bytes(DESTINATIONS).try_into().ok()?;
            let (first, second) = bytes.split_at(6);
            Some(Kind::Stream {
                subtype,
                destinations: [
                    MacAddress(first.try_into().ok()?),
                    MacAddress(second.try_into().ok()?),
                ],
            })
        }
        3 => Some(Kind::Send),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds_survive_a_message() {
        let kinds = [
            Kind::Payloads { ethertype: 0x88f7 },
            Kind::Stream {
                subtype: 2,
                destinations: [
                    MacAddress([1, 2, 3, 4, 5, 6]),
                    MacAddress([7, 8, 9, 10, 11, 12]),
                ],
            },
            Kind::Send,
        ];
        for kind in kinds {
            let message = Message::new();
            write_kind(&message, kind);
            assert_eq!(read_kind(&message), Some(kind));
        }
    }

    #[test]
    fn other_traffic_is_refused() {
        for ethertype in [0x0800, 0x86dd, 0x0806] {
            let message = Message::new();
            write_kind(&message, Kind::Payloads { ethertype });
            assert_eq!(read_kind(&message), None);
        }
        assert_eq!(read_kind(&Message::new()), None);
    }
}
