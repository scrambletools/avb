//! The tsLAN profiles query (AVB Core profile, 5.5): GET_PROFILES, which
//! lists the profiles an entity follows. It is an AECP vendor unique
//! message under the AVB Lite MA-S OUI `8C-1F-64-36-C`.

use crate::aecp::{AecpHeader, AecpMessageType, VendorUniquePdu};
use crate::avtp::read_u16;
use crate::descriptor::DescriptorType;
use crate::error::{DecodeError, EncodeError};
use crate::id::EntityId;
use crate::macros::{code, flags};

/// The profiles query, sub-protocol `0x00B`.
pub const PROFILES_PROTOCOL_ID: [u8; 6] = [0x8c, 0x1f, 0x64, 0x36, 0xc0, 0x0b];
/// The version of the query this crate answers.
pub const PROFILES_VERSION: u8 = 1;

code! {
    /// The profiles query's command_type.
    pub struct ProfilesCommandType(u16) {
        const GET_PROFILES = 0x0000;
    }
}

code! {
    /// A tsLAN profile's number, from the profiles' README.
    pub struct ProfileNumber(u8) {
        const AVB_CORE = 1;
        const AVB_LITE = 2;
        const AVB_WIRELESS = 3;
        const BASIC_AUDIO = 4;
        const EXTENDED_AUDIO = 5;
        const BASIC_VIDEO = 6;
        const EXTENDED_VIDEO = 7;
        const VOICE_ASSISTANT = 8;
        const AV_CALLING = 9;
        const ROBOTICS = 10;
        const ROBOTICS_TSCF = 11;
    }
}

flags! {
    /// The roles an entity follows a profile in, and whether that version
    /// of the profile was a draft.
    pub struct ProfileFlags(u8) {
        const TALKER = 0x01;
        const LISTENER = 0x02;
        const CONTROLLER = 0x04;
        const BRIDGE = 0x08;
        const DRAFT = 0x80;
    }
}

/// A profile an entity follows: it meets every mandatory requirement the
/// profile has for the roles flagged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Profile {
    pub number: ProfileNumber,
    /// The version of the profile the entity was built to.
    pub version_major: u8,
    pub version_minor: u8,
    pub flags: ProfileFlags,
}

impl Profile {
    /// An entry's octets in the version of the query this crate answers.
    pub const LEN: usize = 4;

    /// The entry as a response carries it.
    pub fn to_bytes(&self) -> [u8; Self::LEN] {
        [
            self.number.0,
            self.version_major,
            self.version_minor,
            self.flags.0,
        ]
    }
}

/// A GET_PROFILES response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProfilesResponse<'a> {
    pub protocol_version: u8,
    entry_length: usize,
    entries: &'a [u8],
}

impl<'a> ProfilesResponse<'a> {
    /// The octets before the entries, from the command_type on.
    const FIXED: usize = 10;

    /// The successful response in a vendor unique PDU, if it is one.
    pub fn from_pdu(pdu: &VendorUniquePdu<'a>) -> Result<Self, DecodeError> {
        if pdu.protocol_id != PROFILES_PROTOCOL_ID {
            return Err(DecodeError::WrongProtocol);
        }
        let truncated = |needed| DecodeError::Truncated {
            needed,
            available: pdu.payload.len(),
        };
        let Some(fixed) = pdu.payload.get(..Self::FIXED) else {
            return Err(truncated(Self::FIXED));
        };
        // A later version only makes entries longer.
        let entry_length = usize::from(fixed[7]);
        let count = usize::from(fixed[8]);
        if count > 0 && entry_length < Profile::LEN {
            return Err(truncated(Self::FIXED + count * Profile::LEN));
        }
        let end = Self::FIXED + count * entry_length;
        let Some(entries) = pdu.payload.get(Self::FIXED..end) else {
            return Err(truncated(end));
        };
        Ok(Self {
            protocol_version: fixed[6],
            entry_length: entry_length.max(1),
            entries,
        })
    }

    /// The profiles listed, those with numbers this crate does not know
    /// among them.
    pub fn profiles(&self) -> impl Iterator<Item = Profile> + 'a {
        self.entries
            .chunks_exact(self.entry_length)
            .map(|entry| Profile {
                number: ProfileNumber(entry[0]),
                version_major: entry[1],
                version_minor: entry[2],
                flags: ProfileFlags(entry[3]),
            })
    }
}

/// Encodes a GET_PROFILES command.
pub fn encode_get_profiles(
    target: EntityId,
    controller: EntityId,
    sequence_id: u16,
    out: &mut [u8],
) -> Result<usize, EncodeError> {
    let header = AecpHeader {
        message_type: AecpMessageType::VENDOR_UNIQUE_COMMAND,
        status: 0,
        target_entity_id: target,
        controller_entity_id: controller,
        sequence_id,
    };
    let command = ProfilesCommandType::GET_PROFILES.0.to_be_bytes();
    let descriptor = DescriptorType::ENTITY.0.to_be_bytes();
    header.encode(
        &[&PROFILES_PROTOCOL_ID, &command, &descriptor, &[0, 0]],
        out,
    )
}

/// The status and payload that answer the profiles query's command
/// `payload` with `profiles`.
#[cfg(feature = "alloc")]
pub(crate) fn answer(payload: &[u8], profiles: &[Profile]) -> (u8, alloc::vec::Vec<u8>) {
    use crate::aecp::AemStatus;

    let mut data = payload.to_vec();
    let command = payload.get(..2).map(|word| read_u16(word, 0) & 0x7fff);
    if command != Some(ProfilesCommandType::GET_PROFILES.0) {
        return (AemStatus::NOT_IMPLEMENTED.0, data);
    }
    if payload.len() < 6 {
        return (AemStatus::BAD_ARGUMENTS.0, data);
    }
    if read_u16(payload, 2) != DescriptorType::ENTITY.0 || read_u16(payload, 4) != 0 {
        return (AemStatus::NO_SUCH_DESCRIPTOR.0, data);
    }
    data.truncate(6);
    data[0] &= 0x7f;
    data.extend_from_slice(&[
        PROFILES_VERSION,
        Profile::LEN as u8,
        profiles.len() as u8,
        0,
    ]);
    for profile in profiles {
        data.extend_from_slice(&profile.to_bytes());
    }
    (AemStatus::SUCCESS.0, data)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pdu(payload: &[u8]) -> VendorUniquePdu<'_> {
        VendorUniquePdu {
            header: AecpHeader {
                message_type: AecpMessageType::VENDOR_UNIQUE_RESPONSE,
                status: 0,
                target_entity_id: EntityId(1),
                controller_entity_id: EntityId(2),
                sequence_id: 3,
            },
            protocol_id: PROFILES_PROTOCOL_ID,
            payload,
        }
    }

    #[test]
    fn longer_entries_and_unknown_profiles_still_read() {
        // A later version: six octets an entry, and a profile not known here.
        let payload = [
            0, 0, 0, 0, 0, 0, 2, 6, 2, 0, 1, 1, 0, 3, 9, 9, 200, 2, 1, 1, 9, 9,
        ];
        let response = ProfilesResponse::from_pdu(&pdu(&payload)).unwrap();
        assert_eq!(response.protocol_version, 2);
        let profiles: Vec<Profile> = response.profiles().collect();
        assert_eq!(profiles.len(), 2);
        assert_eq!(profiles[0].number, ProfileNumber::AVB_CORE);
        assert_eq!(
            profiles[0].flags,
            ProfileFlags::TALKER.union(ProfileFlags::LISTENER)
        );
        assert_eq!(profiles[1].number, ProfileNumber(200));
        assert_eq!(profiles[1].version_major, 2);
    }

    #[test]
    fn responses_cut_short_are_refused() {
        let payload = [0, 0, 0, 0, 0, 0, 1, 4, 1, 0, 1, 1, 0, 0x83];
        assert!(ProfilesResponse::from_pdu(&pdu(&payload)).is_ok());
        for length in 0..payload.len() {
            assert!(ProfilesResponse::from_pdu(&pdu(&payload[..length])).is_err());
        }
        // Entries too short to hold a profile.
        let short = [0, 0, 0, 0, 0, 0, 1, 3, 1, 0, 1, 1, 0];
        assert!(ProfilesResponse::from_pdu(&pdu(&short)).is_err());
        // No entries is an answer, whatever their length says.
        let none = [0, 0, 0, 0, 0, 0, 1, 0, 0, 0];
        let response = ProfilesResponse::from_pdu(&pdu(&none)).unwrap();
        assert_eq!(response.profiles().count(), 0);
    }
}
