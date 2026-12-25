//! MRPDUs (IEEE 802.1Q-2022, 10.8): messages of vector attributes, each a
//! first value and the events of the values counted on from it.

use alloc::vec::Vec;

/// The version every MRPDU carries (10.8.1.2).
pub const PROTOCOL_VERSION: u8 = 0;

/// The VectorHeader's LeaveAllEvent, in place (10.8.2.6): set, or none; its other values are undefined.
const LEAVE_ALL: u16 = 0x2000;
const LEAVE_ALL_EVENT: u16 = 0xe000;
const NUMBER_OF_VALUES: u16 = 0x1fff;

/// An attribute event (10.8.2.10).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Event {
    New,
    JoinIn,
    In,
    JoinMt,
    Mt,
    /// The declaration is withdrawn.
    Lv,
}

impl Event {
    pub(crate) fn from_number(number: u8) -> Option<Self> {
        Some(match number {
            0 => Event::New,
            1 => Event::JoinIn,
            2 => Event::In,
            3 => Event::JoinMt,
            4 => Event::Mt,
            5 => Event::Lv,
            _ => return None,
        })
    }

    fn number(self) -> u8 {
        match self {
            Event::New => 0,
            Event::JoinIn => 1,
            Event::In => 2,
            Event::JoinMt => 3,
            Event::Mt => 4,
            Event::Lv => 5,
        }
    }

    /// Whether the sender declares the attribute with this event.
    pub fn declares(self) -> bool {
        matches!(self, Event::New | Event::JoinIn | Event::JoinMt)
    }
}

/// What sets one MRP application's messages apart from another's.
#[derive(Clone, Copy)]
pub struct Format {
    /// MSRP's messages carry an AttributeListLength; MVRP's do not.
    pub list_length: bool,
    /// The octets of an attribute type's first value, `None` for a type
    /// the application does not know.
    pub first_value_length: fn(u8) -> Option<usize>,
    /// The leading octets of a value that name the attribute; the rest
    /// may change while it stays the same attribute.
    pub key_length: fn(u8) -> usize,
    /// Whether an attribute type's values carry a four-packed event too,
    /// as MSRP's Listener declarations do.
    pub four_packed: fn(u8) -> bool,
    /// The value `index` places after `first` in a vector.
    pub nth_value: fn(u8, &[u8], u16) -> Vec<u8>,
}

/// One value a received MRPDU holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Value {
    pub attribute_type: u8,
    pub value: Vec<u8>,
    pub event: Event,
    /// The four-packed event, for the types that carry one.
    pub four_packed: Option<u8>,
}

/// What a received MRPDU holds: the attribute types it asks to declare
/// again (LeaveAll), then its values, in order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Decoded {
    pub leave_all: Vec<u8>,
    pub values: Vec<Value>,
}

/// Decodes an MRPDU from its ProtocolVersion on, up to the first part that doesn't decode.
pub fn decode(pdu: &[u8], format: &Format) -> Decoded {
    let mut decoded = Decoded::default();
    let Some((&_version, mut rest)) = pdu.split_first() else {
        return decoded;
    };
    // An EndMark, or nothing left, ends the messages.
    while let [attribute_type, attribute_length, after @ ..] = rest {
        if *attribute_type == 0 {
            break;
        }
        let (list, next) = if format.list_length {
            let [high, low, list @ ..] = after else {
                break;
            };
            let length = usize::from(u16::from_be_bytes([*high, *low]));
            if length > list.len() {
                break;
            }
            (&list[..length], &list[length..])
        } else {
            (after, &[][..])
        };
        let length = usize::from(*attribute_length);
        let expected = (format.first_value_length)(*attribute_type);
        if expected.is_some_and(|expected| expected != length) {
            break;
        }
        let known = expected.is_some();
        if !known && format.list_length {
            rest = next;
            continue;
        }
        let four = (format.four_packed)(*attribute_type);
        let used = vectors(
            list,
            length,
            four,
            |leave_all, first, events, fours, count| {
                if !known {
                    return;
                }
                if leave_all && !decoded.leave_all.contains(attribute_type) {
                    decoded.leave_all.push(*attribute_type);
                }
                for index in 0..count {
                    let packed = events[usize::from(index / 3)];
                    let number = packed / [36, 6, 1][usize::from(index % 3)] % 6;
                    let Some(event) = Event::from_number(number) else {
                        continue;
                    };
                    let four_packed = four.then(|| {
                        let packed = fours[usize::from(index / 4)];
                        (packed >> (6 - 2 * (index % 4))) & 0x3
                    });
                    decoded.values.push(Value {
                        attribute_type: *attribute_type,
                        value: (format.nth_value)(*attribute_type, first, index),
                        event,
                        four_packed,
                    });
                }
            },
        );
        rest = match used {
            ListEnd::Invalid => break,
            ListEnd::At(used) if !format.list_length => &list[used..],
            ListEnd::At(_) => next,
        };
    }
    decoded
}

/// The lowest octet no three events make, 6 * 6 * 6 (10.8.2.10).
const THREE_PACKED_END: u8 = 216;

/// How an attribute list ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ListEnd {
    /// At its EndMark, or where its octets did, after this many octets.
    At(usize),
    /// At an invalid field, which ends the MRPDU (AVB Core CORE-11): a vector past the list's end, an undefined LeaveAllEvent, or a ThreePackedEvent no three events make.
    Invalid,
}

/// Calls `each(leave_all, first_value, three_packed, four_packed, count)` for every vector.
fn vectors(
    mut list: &[u8],
    length: usize,
    four: bool,
    mut each: impl FnMut(bool, &[u8], &[u8], &[u8], u16),
) -> ListEnd {
    let total = list.len();
    loop {
        let [high, low, rest @ ..] = list else {
            // Without an EndMark the list ends where its octets do.
            return if list.is_empty() {
                ListEnd::At(total)
            } else {
                ListEnd::Invalid
            };
        };
        let header = u16::from_be_bytes([*high, *low]);
        if header == 0 {
            return ListEnd::At(total - rest.len());
        }
        if header & LEAVE_ALL_EVENT & !LEAVE_ALL != 0 {
            return ListEnd::Invalid;
        }
        let count = header & NUMBER_OF_VALUES;
        let threes = usize::from(count).div_ceil(3);
        let fours = if four {
            usize::from(count).div_ceil(4)
        } else {
            0
        };
        let size = length + threes + fours;
        if rest.len() < size {
            return ListEnd::Invalid;
        }
        let (first, packed) = rest[..size].split_at(length);
        let (events, four_events) = packed.split_at(threes);
        if events.iter().any(|&packed| packed >= THREE_PACKED_END) {
            return ListEnd::Invalid;
        }
        each(header & LEAVE_ALL != 0, first, events, four_events, count);
        list = &rest[size..];
    }
}

/// A message to encode: one attribute type's values, each sent as a
/// vector of its own, and whether it asks to declare them all again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub attribute_type: u8,
    pub leave_all: bool,
    /// Each value with its event and, for the types that carry one, its
    /// four-packed event.
    pub values: Vec<(Vec<u8>, Event, Option<u8>)>,
}

/// Encodes an MRPDU's payload, from its ProtocolVersion on. A message
/// with LeaveAll and no values still carries a vector, with a first
/// value of zeros, as bridges send it.
pub fn encode(messages: &[Message], format: &Format) -> Vec<u8> {
    let mut pdu = Vec::from([PROTOCOL_VERSION]);
    for message in messages {
        let Some(length) = (format.first_value_length)(message.attribute_type) else {
            continue;
        };
        pdu.push(message.attribute_type);
        pdu.push(length as u8);
        let list_at = pdu.len();
        if format.list_length {
            pdu.extend_from_slice(&[0, 0]);
        }
        let mut leave_all = message.leave_all;
        let mut vector = |pdu: &mut Vec<u8>, value: &[u8], event: Option<(Event, Option<u8>)>| {
            let count = u16::from(event.is_some());
            let flag = if leave_all { LEAVE_ALL } else { 0 };
            leave_all = false;
            pdu.extend_from_slice(&(flag | count).to_be_bytes());
            let mut first = Vec::from(value);
            first.resize(length, 0);
            pdu.extend_from_slice(&first);
            if let Some((event, four_packed)) = event {
                pdu.push(event.number() * 36);
                if let Some(four_packed) = four_packed {
                    pdu.push((four_packed & 0x3) << 6);
                }
            }
        };
        if message.values.is_empty() {
            vector(&mut pdu, &[], None);
        }
        for (value, event, four_packed) in &message.values {
            vector(&mut pdu, value, Some((*event, *four_packed)));
        }
        pdu.extend_from_slice(&[0, 0]);
        if format.list_length {
            let list = (pdu.len() - list_at - 2) as u16;
            pdu[list_at..list_at + 2].copy_from_slice(&list.to_be_bytes());
        }
    }
    pdu.extend_from_slice(&[0, 0]);
    pdu
}

/// The most octets an MRPDU takes, from its ProtocolVersion on: an
/// untagged frame's payload.
pub const MAX_LENGTH: usize = 1500;

/// Encodes `messages` as MRPDUs of at most `max_length` octets each, in
/// order. A message that does not fit goes on in the next MRPDU, its
/// LeaveAll with its first part only, as LeaveAll applies to the
/// attribute type and would take back the values sent before it. What
/// fits in one MRPDU comes out as [`encode`] has it.
pub fn encode_within(messages: &[Message], format: &Format, max_length: usize) -> Vec<Vec<u8>> {
    // The ProtocolVersion and the EndMark after the messages.
    const MRPDU_OVERHEAD: usize = 3;
    // AttributeType, AttributeLength, the AttributeListLength where the
    // application has one, and the EndMark after the vectors.
    let message_overhead = if format.list_length { 6 } else { 4 };
    let mut parts: Vec<Vec<Message>> = Vec::new();
    let mut part: Vec<Message> = Vec::new();
    let mut part_length = MRPDU_OVERHEAD;
    for message in messages {
        let Some(length) = (format.first_value_length)(message.attribute_type) else {
            continue;
        };
        let mut piece = Message {
            attribute_type: message.attribute_type,
            leave_all: message.leave_all,
            values: Vec::new(),
        };
        // A LeaveAll with no values still takes a vector of zeros.
        let mut piece_length = message_overhead;
        if message.values.is_empty() {
            piece_length += 2 + length;
        }
        for (value, event, four_packed) in &message.values {
            let vector = 2 + length + 1 + usize::from(four_packed.is_some());
            let starts_empty = part.is_empty() && piece.values.is_empty();
            if part_length + piece_length + vector > max_length && !starts_empty {
                if !piece.values.is_empty() {
                    let rest = Message {
                        attribute_type: message.attribute_type,
                        leave_all: false,
                        values: Vec::new(),
                    };
                    part.push(core::mem::replace(&mut piece, rest));
                }
                parts.push(core::mem::take(&mut part));
                part_length = MRPDU_OVERHEAD;
                piece_length = message_overhead;
            }
            piece.values.push((value.clone(), *event, *four_packed));
            piece_length += vector;
        }
        if part_length + piece_length > max_length && !part.is_empty() {
            parts.push(core::mem::take(&mut part));
            part_length = MRPDU_OVERHEAD;
        }
        part.push(piece);
        part_length += piece_length;
    }
    if !part.is_empty() {
        parts.push(part);
    }
    parts.iter().map(|part| encode(part, format)).collect()
}

/// Adds `index` to the big-endian number in `octets`, in place.
pub(crate) fn add(octets: &mut [u8], index: u16) {
    let mut carry = u32::from(index);
    for octet in octets.iter_mut().rev() {
        if carry == 0 {
            break;
        }
        let sum = u32::from(*octet) + carry;
        *octet = sum as u8;
        carry = sum >> 8;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{msrp, mvrp};

    #[test]
    fn msrp_messages_round_trip() {
        let talker = Vec::from([0x11u8; 25]);
        let messages = [
            Message {
                attribute_type: msrp::attribute::TALKER_ADVERTISE,
                leave_all: true,
                values: Vec::from([(talker.clone(), Event::New, None)]),
            },
            Message {
                attribute_type: msrp::attribute::LISTENER,
                leave_all: false,
                values: Vec::from([(Vec::from([0x22; 8]), Event::JoinMt, Some(2))]),
            },
        ];
        let pdu = encode(&messages, &msrp::FORMAT);
        let decoded = decode(&pdu, &msrp::FORMAT);
        assert_eq!(decoded.leave_all, [msrp::attribute::TALKER_ADVERTISE]);
        assert_eq!(
            decoded.values,
            [
                Value {
                    attribute_type: msrp::attribute::TALKER_ADVERTISE,
                    value: talker,
                    event: Event::New,
                    four_packed: None,
                },
                Value {
                    attribute_type: msrp::attribute::LISTENER,
                    value: Vec::from([0x22; 8]),
                    event: Event::JoinMt,
                    four_packed: Some(2),
                },
            ]
        );
    }

    #[test]
    fn a_leave_all_without_values_decodes_as_bridges_send_it() {
        // A Domain message with only LeaveAll, its first value zeroed.
        let pdu = [0, 4, 4, 0, 8, 0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let decoded = decode(&pdu, &msrp::FORMAT);
        assert_eq!(decoded.leave_all, [msrp::attribute::DOMAIN]);
        assert!(decoded.values.is_empty());
        let message = Message {
            attribute_type: msrp::attribute::DOMAIN,
            leave_all: true,
            values: Vec::new(),
        };
        assert_eq!(encode(&[message], &msrp::FORMAT), pdu);
    }

    /// Classes B and A in one vector, as 802.1Q 35.2.2.9's example and
    /// bridges send them: the VLAN stays, class and priority count on.
    #[test]
    fn a_domain_vector_keeps_its_vlan() {
        let pdu = [0, 4, 4, 0, 9, 0x00, 0x02, 5, 2, 0, 2, 36 + 6, 0, 0];
        let decoded = decode(&pdu, &msrp::FORMAT);
        let domains: Vec<Option<msrp::Domain>> = decoded
            .values
            .iter()
            .map(|value| msrp::Domain::decode(&value.value))
            .collect();
        assert_eq!(
            domains,
            [Some(msrp::Domain::CLASS_B), Some(msrp::Domain::CLASS_A)]
        );
    }

    #[test]
    fn vectors_count_values_on_from_the_first() {
        // Two listeners in one vector: Ready, then AskingFailed.
        let mut pdu = Vec::from([0, msrp::attribute::LISTENER, 8, 0, 0]);
        pdu.extend_from_slice(&[0x00, 0x02]);
        pdu.extend_from_slice(&0x0001_0203_0405_06ffu64.to_be_bytes());
        pdu.push(36 + 6); // JoinIn, JoinIn
        pdu.push((2 << 6) | (1 << 4));
        pdu.extend_from_slice(&[0, 0]);
        let list = (pdu.len() - 5) as u16;
        pdu[3..5].copy_from_slice(&list.to_be_bytes());
        pdu.extend_from_slice(&[0, 0]);
        let decoded = decode(&pdu, &msrp::FORMAT);
        assert_eq!(decoded.values.len(), 2);
        assert_eq!(decoded.values[0].four_packed, Some(2));
        assert_eq!(
            decoded.values[1].value,
            0x0001_0203_0405_0700u64.to_be_bytes()
        );
        assert_eq!(decoded.values[1].four_packed, Some(1));
    }

    fn listener_vector(stream: u64, three: u8, four: u8) -> Vec<u8> {
        let mut vector = Vec::from([0x00, 0x01]);
        vector.extend_from_slice(&stream.to_be_bytes());
        vector.extend_from_slice(&[three, four]);
        vector
    }

    fn listeners_then_a_talker(vectors: &[Vec<u8>]) -> Vec<u8> {
        let mut list: Vec<u8> = vectors.concat();
        list.extend_from_slice(&[0, 0]);
        let mut pdu = Vec::from([0, msrp::attribute::LISTENER, 8]);
        pdu.extend_from_slice(&(list.len() as u16).to_be_bytes());
        pdu.extend_from_slice(&list);
        let talker = Message {
            attribute_type: msrp::attribute::TALKER_ADVERTISE,
            leave_all: false,
            values: Vec::from([(Vec::from([0x11u8; 25]), Event::JoinIn, None)]),
        };
        pdu.extend_from_slice(&encode(&[talker], &msrp::FORMAT)[1..]);
        pdu
    }

    /// The conformance test's MRPDU: a ThreePackedEvent of 255, then a valid Listener Ready.
    #[test]
    fn an_invalid_three_packed_event_ends_the_mrpdu() {
        let stream = 0x0001_0203_0405_0607u64;
        let pdu = listeners_then_a_talker(&[
            listener_vector(stream ^ 0x5a5a, 0xff, 0x80),
            listener_vector(stream, 36, 0x80),
        ]);
        assert!(decode(&pdu, &msrp::FORMAT).values.is_empty());
        // Octets from 216 on are invalid; 215 is the last valid one (Lv, Lv, Lv).
        for three in [216, 217, 254] {
            let pdu = listeners_then_a_talker(&[listener_vector(stream, three, 0x80)]);
            assert!(decode(&pdu, &msrp::FORMAT).values.is_empty(), "{three}");
        }
        let pdu = listeners_then_a_talker(&[listener_vector(stream, 215, 0x80)]);
        let decoded = decode(&pdu, &msrp::FORMAT);
        assert_eq!(decoded.values[0].event, Event::Lv);
        assert_eq!(decoded.values.len(), 2);
    }

    #[test]
    fn values_before_an_invalid_vector_stay() {
        let pdu = listeners_then_a_talker(&[
            listener_vector(1, 36, 0x80),
            listener_vector(2, 0xff, 0x80),
            listener_vector(3, 36, 0x80),
        ]);
        let decoded = decode(&pdu, &msrp::FORMAT);
        assert_eq!(decoded.values.len(), 1);
        assert_eq!(decoded.values[0].value, 1u64.to_be_bytes());
        assert_eq!(decoded.values[0].event, Event::JoinIn);
        assert_eq!(decoded.values[0].four_packed, Some(2));
        // Without the invalid one, both listeners and the talker are taken.
        let pdu =
            listeners_then_a_talker(&[listener_vector(1, 36, 0x80), listener_vector(3, 36, 0x80)]);
        assert_eq!(decode(&pdu, &msrp::FORMAT).values.len(), 3);
    }

    #[test]
    fn an_invalid_field_ends_the_mrpdu() {
        let valid = listeners_then_a_talker(&[listener_vector(1, 36, 0x80)]);
        assert_eq!(decode(&valid, &msrp::FORMAT).values.len(), 2);
        // The talker's message after each of these is discarded too.
        let mut long_vector = valid.clone();
        long_vector[6] = 9;
        let mut wrong_length = valid.clone();
        wrong_length[2] = 7;
        let mut leave_all_event = valid;
        leave_all_event[5] = 0x40;
        for pdu in [long_vector, wrong_length, leave_all_event] {
            assert_eq!(decode(&pdu, &msrp::FORMAT), Decoded::default(), "{pdu:?}");
        }
    }

    /// A type the application doesn't know is skipped, as a later version may add one.
    #[test]
    fn an_unknown_attribute_type_is_skipped() {
        let mut pdu = listeners_then_a_talker(&[listener_vector(1, 36, 0x80)]);
        pdu[1] = 9;
        assert_eq!(decode(&pdu, &msrp::FORMAT).values.len(), 1);
    }

    /// MVRP has no AttributeListLength: an invalid vector ends it too.
    #[test]
    fn an_invalid_mvrp_vector_ends_the_mrpdu() {
        // VID 7 with 250, then a message with VID 2 JoinIn.
        let pdu = [
            0, 1, 2, 0, 1, 0, 7, 250, 0, 0, 1, 2, 0, 1, 0, 2, 36, 0, 0, 0, 0,
        ];
        assert!(decode(&pdu, &mvrp::FORMAT).values.is_empty());
        let mut valid = pdu;
        valid[7] = 36;
        assert_eq!(decode(&valid, &mvrp::FORMAT).values.len(), 2);
    }

    #[test]
    fn mvrp_messages_have_no_list_length() {
        let message = Message {
            attribute_type: mvrp::VID,
            leave_all: false,
            values: Vec::from([(mvrp::value(2), Event::JoinIn, None)]),
        };
        let pdu = encode(&[message], &mvrp::FORMAT);
        assert_eq!(pdu, [0, 1, 2, 0, 1, 0, 2, 36, 0, 0, 0, 0]);
        let decoded = decode(&pdu, &mvrp::FORMAT);
        assert_eq!(decoded.values[0].value, [0, 2]);
        assert_eq!(decoded.values[0].event, Event::JoinIn);
    }

    #[test]
    fn short_or_strange_pdus_decode_to_what_they_hold() {
        assert_eq!(decode(&[], &msrp::FORMAT), Decoded::default());
        assert_eq!(
            decode(&[0, 1, 25, 0, 99], &msrp::FORMAT),
            Decoded::default()
        );
        assert_eq!(
            decode(&[0, 9, 3, 0, 0, 0, 0], &msrp::FORMAT),
            Decoded::default()
        );
    }

    fn talkers(count: u8) -> Vec<(Vec<u8>, Event, Option<u8>)> {
        (0..count)
            .map(|index| (Vec::from([index; 25]), Event::JoinIn, None))
            .collect()
    }

    #[test]
    fn messages_that_fit_make_one_mrpdu_as_encode_has_it() {
        let messages = [
            Message {
                attribute_type: msrp::attribute::TALKER_ADVERTISE,
                leave_all: true,
                values: talkers(3),
            },
            Message {
                attribute_type: msrp::attribute::DOMAIN,
                leave_all: true,
                values: Vec::new(),
            },
        ];
        assert_eq!(
            encode_within(&messages, &msrp::FORMAT, MAX_LENGTH),
            [encode(&messages, &msrp::FORMAT)]
        );
        assert!(encode_within(&[], &msrp::FORMAT, MAX_LENGTH).is_empty());
    }

    /// The 26 talkers a bridge declared at once on 2026-12-07, as Talker
    /// Failed leaving and Talker Advertise new, took ~1.7 KB in one.
    #[test]
    fn a_long_message_goes_on_in_the_next_mrpdu() {
        let failed: Vec<_> = (0..26u8)
            .map(|index| (Vec::from([index; 34]), Event::Lv, None))
            .collect();
        let messages = [
            Message {
                attribute_type: msrp::attribute::TALKER_ADVERTISE,
                leave_all: true,
                values: talkers(26),
            },
            Message {
                attribute_type: msrp::attribute::TALKER_FAILED,
                leave_all: true,
                values: failed.clone(),
            },
            Message {
                attribute_type: msrp::attribute::DOMAIN,
                leave_all: true,
                values: Vec::new(),
            },
        ];
        assert!(encode(&messages, &msrp::FORMAT).len() > MAX_LENGTH);
        let pdus = encode_within(&messages, &msrp::FORMAT, MAX_LENGTH);
        assert_eq!(pdus.len(), 2);
        assert!(pdus.iter().all(|pdu| pdu.len() <= MAX_LENGTH));
        let decoded: Vec<Decoded> = pdus.iter().map(|pdu| decode(pdu, &msrp::FORMAT)).collect();
        // Each type's LeaveAll once, before any of its values.
        assert_eq!(
            decoded[0].leave_all,
            [
                msrp::attribute::TALKER_ADVERTISE,
                msrp::attribute::TALKER_FAILED
            ]
        );
        assert_eq!(decoded[1].leave_all, [msrp::attribute::DOMAIN]);
        let values: Vec<_> = decoded
            .into_iter()
            .flat_map(|decoded| decoded.values)
            .map(|value| (value.attribute_type, value.value, value.event))
            .collect();
        let sent: Vec<_> = talkers(26)
            .into_iter()
            .map(|(value, event, _)| (msrp::attribute::TALKER_ADVERTISE, value, event))
            .chain(
                failed
                    .into_iter()
                    .map(|(value, event, _)| (msrp::attribute::TALKER_FAILED, value, event)),
            )
            .collect();
        assert_eq!(values, sent);
    }

    #[test]
    fn mvrp_and_listener_vectors_split_too() {
        let vlans: Vec<_> = (1..=400u16)
            .map(|vid| (Vec::from(vid.to_be_bytes()), Event::JoinMt, None))
            .collect();
        let messages = [Message {
            attribute_type: mvrp::VID,
            leave_all: false,
            values: vlans.clone(),
        }];
        let pdus = encode_within(&messages, &mvrp::FORMAT, MAX_LENGTH);
        assert!(pdus.len() > 1 && pdus.iter().all(|pdu| pdu.len() <= MAX_LENGTH));
        let heard: Vec<_> = pdus
            .iter()
            .flat_map(|pdu| decode(pdu, &mvrp::FORMAT).values)
            .map(|value| value.value)
            .collect();
        assert_eq!(
            heard,
            vlans
                .into_iter()
                .map(|(value, ..)| value)
                .collect::<Vec<_>>()
        );
        let listeners: Vec<_> = (0..150u8)
            .map(|index| (Vec::from([index; 8]), Event::JoinIn, Some(2)))
            .collect();
        let messages = [Message {
            attribute_type: msrp::attribute::LISTENER,
            leave_all: false,
            values: listeners.clone(),
        }];
        let pdus = encode_within(&messages, &msrp::FORMAT, MAX_LENGTH);
        assert!(pdus.len() > 1 && pdus.iter().all(|pdu| pdu.len() <= MAX_LENGTH));
        let heard: Vec<_> = pdus
            .iter()
            .flat_map(|pdu| decode(pdu, &msrp::FORMAT).values)
            .map(|value| (value.value, value.four_packed))
            .collect();
        let sent: Vec<_> = listeners
            .into_iter()
            .map(|(value, _, four_packed)| (value, four_packed))
            .collect();
        assert_eq!(heard, sent);
    }
}
