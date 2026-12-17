//! Calls between computers: who can be called, and ringing them, as AECP
//! vendor unique messages under Scramble Tools' MA-S `8C-1F-64-36-C`,
//! sub-protocol `0x009`.
//!
//! Every message starts with the same fields after the protocol ID:
//!
//! | Offset | Length | Field |
//! |--------|--------|-------|
//! | 0 | 2 | `u` (bit 15), always 0; the message (bits 14–0) |
//! | 2 | 2 | `version`, the sender's: [`CALL_VERSION`] |
//! | 4 | 8 | `call_id`, the caller's for the call; 0 in a Probe |
//!
//! then the message's own fields: a Ring command's [`Ring`], a Probe
//! response's [`ProbeAnswer`], and from version 2 a side's
//! [`CallStreams`] in the caller's response to Ringing and in the
//! callee's Accept. Version 3 proposes a Ring's [`RingFlags`], the
//! Probe flags from [`CallFlags::PICTURES`] on and
//! [`CallMessageType::PREVIEW`]; this crate sends them at version 2, and
//! reads a Ring's flags wherever they are there. A response echoes the
//! command's message and
//! `call_id` with its sender's version. A receiver takes any version from
//! 1, ignoring fields after those it knows, so later versions only add
//! fields at the end; a peer of version 1 sends no streams.
//!
//! A computer's call entity, the entity that has calls set, answers Probe
//! and Ring; the apps' controllers send and answer the rest of a call
//! between them.

use crate::aecp::{AecpHeader, AecpMessageType, VendorUniquePdu};
use crate::avtp::{read_u16, read_u64};
use crate::error::{DecodeError, EncodeError};
use crate::id::EntityId;
use crate::macros::{code, flags};
use crate::stream_format::StreamFormat;
use core::fmt;

/// Scramble Tools' MA-S `8C-1F-64-36-C` with the sub-protocol `0x009`.
pub const CALL_PROTOCOL_ID: [u8; 6] = [0x8c, 0x1f, 0x64, 0x36, 0xc0, 0x09];

/// The version this crate sends: 2, which carries a side's streams.
pub const CALL_VERSION: u16 = 2;

/// The most octets of UTF-8 a name has.
pub const NAME_MAX: usize = 64;

/// Octets of the common fields: the message, the version and `call_id`.
pub const COMMON_LEN: usize = 12;

code! {
    /// A call message.
    pub struct CallMessageType(u16) {
        /// Who answers, and with what name; to a call entity.
        const PROBE = 1;
        /// A call starts; to a call entity, with the caller's name.
        const RING = 2;
        /// The callee's app shows the call; to the caller's controller.
        const RINGING = 3;
        const ACCEPT = 4;
        const DECLINE = 5;
        /// The callee is in another call.
        const BUSY = 6;
        /// The caller gives up before the call is answered.
        const CANCEL = 7;
        const HANG_UP = 8;
        /// A call goes on, every 2 s from each side.
        const ALIVE = 9;
        /// The callee asks to see and hear the caller before it answers, a
        /// call preview; to the caller's controller, with the common fields
        /// alone both ways (protocol version 3, proposed).
        const PREVIEW = 0x000a;
    }
}

code! {
    /// A response's status: IEEE 1722.1-2021 Table 7-141's values by the
    /// same names.
    pub struct CallStatus(u8) {
        const SUCCESS = 0;
        /// Calls are off, or the receiver answers no such message.
        const NOT_IMPLEMENTED = 1;
        /// A field is short or out of range, or the version is 0.
        const BAD_ARGUMENTS = 7;
        /// Rung too often: try again later.
        const NO_RESOURCES = 8;
        /// The caller doesn't permit a preview of the call, or no longer
        /// does, or doesn't know the call.
        const NOT_SUPPORTED = 11;
    }
}

flags! {
    /// What a Probe response says of the computer.
    pub struct CallFlags(u8) {
        /// It takes calls.
        const TAKES_CALLS = 0x01;
        /// Its app is open, so a ring shows at once.
        const APP_OPEN = 0x02;
        /// It can send or show pictures in a call (protocol version 3).
        const PICTURES = 0x04;
        /// It answers calls without a person (protocol version 3).
        const AUTO_ANSWER = 0x08;
        /// It can send and receive its call streams in Class A (protocol
        /// version 3).
        const CLASS_A = 0x10;
        /// It supports call preview (protocol version 3).
        const PREVIEW = 0x20;
    }
}

flags! {
    /// What a Ring says of the call, in the octet after the name
    /// (protocol version 3, proposed); a Ring without it says none.
    pub struct RingFlags(u8) {
        /// The caller wants sound alone.
        const AUDIO_ONLY = 0x01;
        /// The caller permits a preview of the call.
        const PREVIEW_OK = 0x02;
    }
}

/// Why a call message could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CallError {
    /// Short, or not a call message.
    Decode(DecodeError),
    /// Version 0.
    Version,
    /// A name of more than [`NAME_MAX`] octets.
    NameTooLong(usize),
    /// A name that is not UTF-8.
    NameNotUtf8,
    /// A name with a control character, such as a line break.
    NameControl,
}

impl From<DecodeError> for CallError {
    fn from(error: DecodeError) -> Self {
        Self::Decode(error)
    }
}

impl fmt::Display for CallError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Decode(error) => error.fmt(formatter),
            Self::Version => formatter.write_str("call version 0"),
            Self::NameTooLong(length) => {
                write!(formatter, "a name of {length} octets, over {NAME_MAX}")
            }
            Self::NameNotUtf8 => formatter.write_str("a name that is not UTF-8"),
            Self::NameControl => formatter.write_str("a name with a control character"),
        }
    }
}

impl core::error::Error for CallError {}

/// The call part of a vendor unique PDU: the common fields, then the
/// message's own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CallMessage<'a> {
    pub unsolicited: bool,
    pub message: CallMessageType,
    pub version: u16,
    pub call_id: u64,
    /// The fields after `call_id`.
    pub data: &'a [u8],
}

impl<'a> CallMessage<'a> {
    /// A message of this version with no fields of its own, as most are.
    pub const fn new(message: CallMessageType, call_id: u64) -> Self {
        Self {
            unsolicited: false,
            message,
            version: CALL_VERSION,
            call_id,
            data: &[],
        }
    }

    /// The call message in a vendor unique PDU, if it is one.
    pub fn from_pdu(pdu: &VendorUniquePdu<'a>) -> Result<Self, CallError> {
        if pdu.protocol_id != CALL_PROTOCOL_ID {
            return Err(DecodeError::WrongProtocol.into());
        }
        let payload = pdu.payload;
        if payload.len() < COMMON_LEN {
            return Err(DecodeError::Truncated {
                needed: COMMON_LEN,
                available: payload.len(),
            }
            .into());
        }
        let word = read_u16(payload, 0);
        let version = read_u16(payload, 2);
        if version == 0 {
            return Err(CallError::Version);
        }
        Ok(Self {
            unsolicited: word & 0x8000 != 0,
            message: CallMessageType(word & 0x7fff),
            version,
            call_id: read_u64(payload, 4),
            data: &payload[COMMON_LEN..],
        })
    }

    /// Encodes it with `header`, which says whether it is a command or a
    /// response, its status, and to and from whom.
    pub fn encode(&self, header: &AecpHeader, out: &mut [u8]) -> Result<usize, EncodeError> {
        let common = self.common()?;
        header.encode(&[&CALL_PROTOCOL_ID, &common, self.data], out)
    }

    /// Encodes the vendor unique payload alone: what follows the protocol
    /// ID.
    pub fn encode_payload(&self, out: &mut [u8]) -> Result<usize, EncodeError> {
        let common = self.common()?;
        let needed = COMMON_LEN + self.data.len();
        let Some(out) = out.get_mut(..needed) else {
            return Err(EncodeError::BufferTooSmall {
                needed,
                available: out.len(),
            });
        };
        out[..COMMON_LEN].copy_from_slice(&common);
        out[COMMON_LEN..].copy_from_slice(self.data);
        Ok(needed)
    }

    fn common(&self) -> Result<[u8; COMMON_LEN], EncodeError> {
        if self.message.0 > 0x7fff {
            return Err(EncodeError::OutOfRange("message"));
        }
        let word = self.message.0 | if self.unsolicited { 0x8000 } else { 0 };
        let mut common = [0; COMMON_LEN];
        common[..2].copy_from_slice(&word.to_be_bytes());
        common[2..4].copy_from_slice(&self.version.to_be_bytes());
        common[4..].copy_from_slice(&self.call_id.to_be_bytes());
        Ok(common)
    }
}

/// Encodes a command from the controller `controller` to the entity
/// `target`.
pub fn encode_command(
    target: EntityId,
    controller: EntityId,
    sequence_id: u16,
    message: &CallMessage<'_>,
    out: &mut [u8],
) -> Result<usize, EncodeError> {
    let header = AecpHeader {
        message_type: AecpMessageType::VENDOR_UNIQUE_COMMAND,
        status: 0,
        target_entity_id: target,
        controller_entity_id: controller,
        sequence_id,
    };
    message.encode(&header, out)
}

/// Encodes the response to `command`, the header of the command answered,
/// with `status` and `message`: the command's message and `call_id`, and
/// the response's own fields.
pub fn encode_response(
    command: &AecpHeader,
    status: CallStatus,
    message: &CallMessage<'_>,
    out: &mut [u8],
) -> Result<usize, EncodeError> {
    let header = AecpHeader {
        message_type: AecpMessageType::VENDOR_UNIQUE_RESPONSE,
        status: status.0,
        ..*command
    };
    message.encode(&header, out)
}

/// A Ring command's fields: the caller's name, then its flags, which
/// an earlier peer's Ring lacks and its reader ignores.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ring<'a> {
    pub name: &'a str,
    pub flags: RingFlags,
}

impl<'a> Ring<'a> {
    /// The most octets its fields take.
    pub const MAX_LEN: usize = 2 + NAME_MAX;

    pub fn decode(data: &'a [u8]) -> Result<Self, CallError> {
        let (name, length) = decode_name(data)?;
        let flags = data
            .get(length)
            .copied()
            .map_or(RingFlags::empty(), RingFlags);
        Ok(Self { name, flags })
    }

    /// Encodes its fields into `out`, giving their length.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, EncodeError> {
        let length = encode_name(self.name, out)?;
        let Some(flags) = out.get_mut(length) else {
            return Err(EncodeError::BufferTooSmall {
                needed: length + 1,
                available: out.len(),
            });
        };
        *flags = self.flags.0;
        Ok(length + 1)
    }
}

/// A Probe response's fields: what the computer says of itself, and its
/// name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProbeAnswer<'a> {
    pub flags: CallFlags,
    pub name: &'a str,
}

impl<'a> ProbeAnswer<'a> {
    /// The most octets its fields take.
    pub const MAX_LEN: usize = 2 + NAME_MAX;

    pub fn decode(data: &'a [u8]) -> Result<Self, CallError> {
        let Some((&flags, rest)) = data.split_first() else {
            return Err(DecodeError::Truncated {
                needed: 2,
                available: 0,
            }
            .into());
        };
        let (name, _) = decode_name(rest)?;
        Ok(Self {
            flags: CallFlags(flags),
            name,
        })
    }

    /// Encodes its fields into `out`, giving their length.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, EncodeError> {
        let Some((flags, rest)) = out.split_first_mut() else {
            return Err(EncodeError::BufferTooSmall {
                needed: 2 + self.name.len(),
                available: 0,
            });
        };
        *flags = self.flags.0;
        Ok(1 + encode_name(self.name, rest)?)
    }
}

/// One of a side's stream outputs in a call: its index among its
/// entity's STREAM_OUTPUTs, and its current format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CallStream {
    pub output: u16,
    pub format: StreamFormat,
}

/// A side's streams for a call, which the other side binds its own
/// inputs to: in the caller's response to Ringing, and in the callee's
/// Accept, from version 2.
///
/// | Offset | Length | Field |
/// |--------|--------|-------|
/// | 0 | 8 | `entity`, the side's entity with the outputs |
/// | 8 | 2 | the video output, `0xFFFF` for none |
/// | 10 | 8 | its format, 0 for none |
/// | 18 | 2 | the sound output, `0xFFFF` for none |
/// | 20 | 8 | its format, 0 for none |
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CallStreams {
    pub entity: EntityId,
    pub video: Option<CallStream>,
    pub audio: Option<CallStream>,
}

impl CallStreams {
    /// The octets its fields take.
    pub const LEN: usize = 28;
    /// The output index that says there is none.
    const NONE: u16 = 0xffff;

    pub fn decode(data: &[u8]) -> Result<Self, CallError> {
        if data.len() < Self::LEN {
            return Err(DecodeError::Truncated {
                needed: Self::LEN,
                available: data.len(),
            }
            .into());
        }
        let stream = |at: usize| {
            let output = read_u16(data, at);
            (output != Self::NONE).then(|| CallStream {
                output,
                format: StreamFormat(read_u64(data, at + 2)),
            })
        };
        Ok(Self {
            entity: EntityId(read_u64(data, 0)),
            video: stream(8),
            audio: stream(18),
        })
    }

    /// Encodes its fields into `out`, giving their length. An output
    /// numbered `0xFFFF`, which says there is none, can't be sent.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, EncodeError> {
        let Some(out) = out.get_mut(..Self::LEN) else {
            return Err(EncodeError::BufferTooSmall {
                needed: Self::LEN,
                available: out.len(),
            });
        };
        out[..8].copy_from_slice(&self.entity.0.to_be_bytes());
        for (at, stream) in [(8, self.video), (18, self.audio)] {
            let (output, format) = match stream {
                Some(stream) if stream.output == Self::NONE => {
                    return Err(EncodeError::OutOfRange("output"));
                }
                Some(stream) => (stream.output, stream.format.0),
                None => (Self::NONE, 0),
            };
            out[at..at + 2].copy_from_slice(&output.to_be_bytes());
            out[at + 2..at + 10].copy_from_slice(&format.to_be_bytes());
        }
        Ok(Self::LEN)
    }
}

/// Whether `name` may be sent as a name: at most [`NAME_MAX`] octets,
/// with no control characters.
pub fn check_name(name: &str) -> Result<(), CallError> {
    if name.len() > NAME_MAX {
        return Err(CallError::NameTooLong(name.len()));
    }
    if name.chars().any(char::is_control) {
        return Err(CallError::NameControl);
    }
    Ok(())
}

/// A name's length octet and UTF-8, and the octets they take.
fn decode_name(data: &[u8]) -> Result<(&str, usize), CallError> {
    let Some((&length, rest)) = data.split_first() else {
        return Err(DecodeError::Truncated {
            needed: 1,
            available: 0,
        }
        .into());
    };
    let length = usize::from(length);
    if length > NAME_MAX {
        return Err(CallError::NameTooLong(length));
    }
    let Some(bytes) = rest.get(..length) else {
        return Err(DecodeError::Truncated {
            needed: 1 + length,
            available: data.len(),
        }
        .into());
    };
    let name = core::str::from_utf8(bytes).map_err(|_| CallError::NameNotUtf8)?;
    check_name(name)?;
    Ok((name, 1 + length))
}

fn encode_name(name: &str, out: &mut [u8]) -> Result<usize, EncodeError> {
    if check_name(name).is_err() {
        return Err(EncodeError::OutOfRange("name"));
    }
    let needed = 1 + name.len();
    let Some(out) = out.get_mut(..needed) else {
        return Err(EncodeError::BufferTooSmall {
            needed,
            available: out.len(),
        });
    };
    out[0] = name.len() as u8;
    out[1..].copy_from_slice(name.as_bytes());
    Ok(needed)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CALLER: EntityId = EntityId(0x8c1f_6436_c1a0_00fc);
    const CALLEE: EntityId = EntityId(0xa010_a3ff_70a8_113f);

    #[test]
    fn a_ring_keeps_its_fields() {
        let mut fields = [0; Ring::MAX_LEN];
        let ring = Ring {
            name: "Kitchen Pi",
            flags: RingFlags::PREVIEW_OK,
        };
        let length = ring.encode(&mut fields).unwrap();
        assert_eq!(&fields[length - 2..length], &[b'i', 0x02]);
        let mut message = CallMessage::new(CallMessageType::RING, 0x0123_4567_89ab_cdef);
        message.data = &fields[..length];
        let mut out = [0; 128];
        let length = encode_command(CALLEE, CALLER, 7, &message, &mut out).unwrap();
        let pdu = VendorUniquePdu::decode(&out[..length]).unwrap();
        assert_eq!(
            pdu.header.message_type,
            AecpMessageType::VENDOR_UNIQUE_COMMAND
        );
        assert_eq!(pdu.header.target_entity_id, CALLEE);
        assert_eq!(pdu.header.controller_entity_id, CALLER);
        assert_eq!(pdu.header.sequence_id, 7);
        assert_eq!(
            &pdu.payload[..COMMON_LEN],
            &[0, 2, 0, 2, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef]
        );
        let decoded = CallMessage::from_pdu(&pdu).unwrap();
        assert_eq!(decoded, message);
        assert_eq!(Ring::decode(decoded.data), Ok(ring));
    }

    #[test]
    fn a_ring_without_flags_says_none() {
        let ring = Ring::decode(&[3, b'M', b'a', b'c']).unwrap();
        assert_eq!(ring.name, "Mac");
        assert_eq!(ring.flags, RingFlags::empty());
    }

    /// The numbers AV Calling §3.2, §3.4 and §4.4 give the version 3
    /// proposals.
    #[test]
    fn preview_has_the_profile_s_numbers() {
        assert_eq!(CallMessageType::PREVIEW.0, 0x000a);
        assert_eq!(CallStatus::NOT_SUPPORTED.0, 11);
        let flags = [
            CallFlags::PICTURES,
            CallFlags::AUTO_ANSWER,
            CallFlags::CLASS_A,
            CallFlags::PREVIEW,
        ];
        assert_eq!(flags.map(CallFlags::bits), [0x04, 0x08, 0x10, 0x20]);
        assert_eq!(RingFlags::AUDIO_ONLY.bits(), 0x01);
        assert_eq!(RingFlags::PREVIEW_OK.bits(), 0x02);
    }

    #[test]
    fn a_probe_answer_keeps_its_fields() {
        let answer = ProbeAnswer {
            flags: CallFlags::TAKES_CALLS
                .union(CallFlags::APP_OPEN)
                .union(CallFlags::PREVIEW),
            name: "Desk — studio",
        };
        let mut fields = [0; ProbeAnswer::MAX_LEN];
        let length = answer.encode(&mut fields).unwrap();
        let command = AecpHeader {
            message_type: AecpMessageType::VENDOR_UNIQUE_COMMAND,
            status: 0,
            target_entity_id: CALLEE,
            controller_entity_id: CALLER,
            sequence_id: 9,
        };
        let mut message = CallMessage::new(CallMessageType::PROBE, 0);
        message.data = &fields[..length];
        let mut out = [0; 128];
        let length = encode_response(&command, CallStatus::SUCCESS, &message, &mut out).unwrap();
        let pdu = VendorUniquePdu::decode(&out[..length]).unwrap();
        assert_eq!(
            pdu.header.message_type,
            AecpMessageType::VENDOR_UNIQUE_RESPONSE
        );
        assert_eq!(pdu.header.status, 0);
        assert_eq!(pdu.header.target_entity_id, CALLEE);
        assert_eq!(pdu.header.sequence_id, 9);
        let decoded = CallMessage::from_pdu(&pdu).unwrap();
        assert_eq!(ProbeAnswer::decode(decoded.data).unwrap(), answer);
    }

    /// The ID Scramble Tools' EUI registry gives calls.
    #[test]
    fn calls_go_under_the_registry_s_protocol_id() {
        assert_eq!(CALL_PROTOCOL_ID, [0x8c, 0x1f, 0x64, 0x36, 0xc0, 0x09]);
    }

    #[test]
    fn a_later_version_is_read_and_its_new_fields_ignored() {
        let mut payload = vec![0, 2, 0, 3, 0, 0, 0, 0, 0, 0, 0, 1, 2, b'P', b'i'];
        payload.extend_from_slice(&[0xee; 6]);
        let pdu = VendorUniquePdu {
            header: AecpHeader {
                message_type: AecpMessageType::VENDOR_UNIQUE_COMMAND,
                status: 0,
                target_entity_id: CALLEE,
                controller_entity_id: CALLER,
                sequence_id: 1,
            },
            protocol_id: CALL_PROTOCOL_ID,
            payload: &payload,
        };
        let message = CallMessage::from_pdu(&pdu).unwrap();
        assert_eq!(message.version, 3);
        let ring = Ring::decode(message.data).unwrap();
        assert_eq!(ring.name, "Pi");
        assert_eq!(ring.flags.bits(), 0xee);
    }

    #[test]
    fn bad_messages_and_names_are_refused() {
        let header = AecpHeader {
            message_type: AecpMessageType::VENDOR_UNIQUE_COMMAND,
            status: 0,
            target_entity_id: CALLEE,
            controller_entity_id: CALLER,
            sequence_id: 1,
        };
        let short = [0, 1, 0, 1, 0, 0];
        let version_0 = [0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        fn pdu<'a>(
            header: AecpHeader,
            protocol_id: [u8; 6],
            payload: &'a [u8],
        ) -> VendorUniquePdu<'a> {
            VendorUniquePdu {
                header,
                protocol_id,
                payload,
            }
        }
        assert!(matches!(
            CallMessage::from_pdu(&pdu(header, CALL_PROTOCOL_ID, &short)),
            Err(CallError::Decode(DecodeError::Truncated { .. }))
        ));
        assert_eq!(
            CallMessage::from_pdu(&pdu(header, CALL_PROTOCOL_ID, &version_0)),
            Err(CallError::Version)
        );
        assert_eq!(
            CallMessage::from_pdu(&pdu(
                header,
                [0x8c, 0x1f, 0x64, 0x36, 0xc0, 0x07],
                &version_0
            )),
            Err(CallError::Decode(DecodeError::WrongProtocol))
        );
        // C0:CA, which calls used before the registry gave them C0:09.
        assert_eq!(
            CallMessage::from_pdu(&pdu(
                header,
                [0x8c, 0x1f, 0x64, 0x36, 0xc0, 0xca],
                &version_0
            )),
            Err(CallError::Decode(DecodeError::WrongProtocol))
        );
        assert!(matches!(
            Ring::decode(&[3, b'a']),
            Err(CallError::Decode(_))
        ));
        assert_eq!(Ring::decode(&[65]), Err(CallError::NameTooLong(65)));
        assert_eq!(Ring::decode(&[2, 0xc3, 0x28]), Err(CallError::NameNotUtf8));
        assert_eq!(Ring::decode(&[2, b'a', b'\n']), Err(CallError::NameControl));
        assert_eq!(Ring::decode(&[0]).unwrap().name, "");
        let mut out = [0; 128];
        let long = "x".repeat(NAME_MAX + 1);
        let ring = |name| Ring {
            name,
            flags: RingFlags::empty(),
        };
        assert_eq!(
            ring(&long).encode(&mut out),
            Err(EncodeError::OutOfRange("name"))
        );
        assert_eq!(
            ring("a\tb").encode(&mut out),
            Err(EncodeError::OutOfRange("name"))
        );
        assert_eq!(
            ring("abc").encode(&mut out[..3]),
            Err(EncodeError::BufferTooSmall {
                needed: 4,
                available: 3
            })
        );
        assert_eq!(
            ring("abc").encode(&mut out[..4]),
            Err(EncodeError::BufferTooSmall {
                needed: 5,
                available: 4
            })
        );
        let mut longest = [0; Ring::MAX_LEN];
        let name = "x".repeat(NAME_MAX);
        assert_eq!(ring(&name).encode(&mut longest), Ok(Ring::MAX_LEN));
    }

    #[test]
    fn streams_keep_their_fields_and_none_is_0xffff() {
        let streams = CallStreams {
            entity: CALLEE,
            video: Some(CallStream {
                output: 2,
                format: StreamFormat(0x0302_0080_0001_f087),
            }),
            audio: None,
        };
        let mut out = [0; CallStreams::LEN + 4];
        assert_eq!(streams.encode(&mut out), Ok(CallStreams::LEN));
        assert_eq!(&out[..8], &CALLEE.0.to_be_bytes());
        assert_eq!(&out[8..10], &[0, 2]);
        assert_eq!(&out[18..28], &[0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(CallStreams::decode(&out[..CallStreams::LEN]), Ok(streams));
        // Accept's fields after a name-less version 2 message: the streams.
        let mut fields = [0; CallStreams::LEN];
        streams.encode(&mut fields).unwrap();
        let message = CallMessage {
            data: &fields,
            ..CallMessage::new(CallMessageType::ACCEPT, 9)
        };
        let mut frame = [0; 128];
        let length = encode_command(CALLER, CALLEE, 3, &message, &mut frame).unwrap();
        let pdu = VendorUniquePdu::decode(&frame[..length]).unwrap();
        let decoded = CallMessage::from_pdu(&pdu).unwrap();
        assert_eq!(decoded.version, CALL_VERSION);
        assert_eq!(CallStreams::decode(decoded.data), Ok(streams));
        assert!(matches!(
            CallStreams::decode(&out[..27]),
            Err(CallError::Decode(DecodeError::Truncated { .. }))
        ));
        let none = CallStreams {
            audio: Some(CallStream {
                output: 0xffff,
                format: StreamFormat(0),
            }),
            ..streams
        };
        assert_eq!(
            none.encode(&mut out),
            Err(EncodeError::OutOfRange("output"))
        );
        assert!(matches!(
            streams.encode(&mut out[..27]),
            Err(EncodeError::BufferTooSmall { .. })
        ));
    }
}
