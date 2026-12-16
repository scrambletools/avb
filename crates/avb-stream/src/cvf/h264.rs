//! H.264 over compressed video frames, as RFC 6184 packs it in
//! non-interleaved mode (8.5): single NAL units, STAP-A aggregates and
//! FU-A fragments, a picture's last frame marked. A picture comes out as
//! an Annex B access unit, each NAL unit after a start code, as FFmpeg's
//! decoder takes it.

/// NAL unit types (H.264, Table 7-1; RFC 6184, 5.2).
const IDR: u8 = 5;
const SPS: u8 = 7;
const PPS: u8 = 8;
const STAP_A: u8 = 24;
const FU_A: u8 = 28;
const FU_B: u8 = 29;

const START_CODE: [u8; 4] = [0, 0, 0, 1];

use super::MAX_PICTURE;

/// A picture taken whole from its frames.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unit {
    /// Its NAL units, each after a start code.
    pub data: Vec<u8>,
    /// It decodes without the pictures before it: an IDR picture, with
    /// the parameter sets it needs.
    pub key: bool,
}

/// Puts pictures back together from their frames' payloads. A picture
/// that lost a frame is left out, and so is each after it until an IDR
/// picture, which needs none before it, rather than decoding pictures
/// that refer to one that went missing. Where frames went missing
/// between pictures, as a talker that leaves out a picture it cannot
/// send in time skips its frames' numbers, whole pictures did: the
/// picture after them is kept if it is an IDR picture that begins at its
/// first macroblock, as the one such a talker sends to start again. An
/// IDR picture that comes without its sequence and picture parameter
/// sets gets the last ones seen, as a talker that sends them once, as it
/// starts, leaves one tuning in later without them, but not after missing
/// frames, which may have been its own. A change of picture time ends a
/// picture whose last frame went missing, which is left out.
#[derive(Debug, Default)]
pub struct Depacketizer {
    unit: Vec<u8>,
    /// The picture being read has an IDR slice, an SPS, a PPS.
    idr: bool,
    has_sps: bool,
    has_pps: bool,
    /// The last parameter sets seen.
    sps: Option<Vec<u8>>,
    pps: Option<Vec<u8>>,
    /// A NAL unit's fragments so far, by FU-A.
    fragment: Option<Vec<u8>>,
    /// The picture being read lost a frame.
    damaged: bool,
    /// A picture was lost, and the next IDR starts again.
    waiting: bool,
    /// Frames went missing just before the picture being read, which
    /// is whole only if its first slice begins it.
    resumed: bool,
    /// Frames went missing just before the picture being read.
    after_gap: bool,
    /// The picture time of the picture being read.
    time: Option<u32>,
    last: Option<u8>,
    /// Pictures left out.
    pub dropped: u64,
}

impl Depacketizer {
    pub fn new() -> Self {
        Self {
            // Until the first IDR picture, as one tuning in mid-stream.
            waiting: true,
            ..Self::default()
        }
    }

    /// Takes a frame's payload, numbered `sequence`: the picture it ends,
    /// where `marker` says it does and it came whole.
    pub fn push(&mut self, sequence: u8, payload: &[u8], marker: bool) -> Option<Unit> {
        self.push_timed(sequence, payload, marker, None)
    }

    /// As [`push`](Self::push), with the frame's picture time, its `h264_timestamp` or else its AVTP time.
    pub fn push_timed(
        &mut self,
        sequence: u8,
        payload: &[u8],
        marker: bool,
        time: Option<u32>,
    ) -> Option<Unit> {
        if let Some(time) = time {
            if self.time.is_some_and(|current| current != time) && self.reading() {
                self.damaged = true;
                // Left out, as it lost its last frame.
                let _ = self.finish();
            }
            self.time = Some(time);
        }
        if let Some(last) = self.last
            && sequence != last.wrapping_add(1)
        {
            if !self.reading() && starts_unit(payload) {
                // Between pictures: those after the missing ones wait
                // for an IDR picture, which this may be.
                self.waiting = true;
                self.resumed = true;
                self.after_gap = true;
            } else {
                self.damaged = true;
                self.fragment = None;
            }
        }
        self.last = Some(sequence);
        self.take(payload);
        if self.unit.len() + self.fragment.as_ref().map_or(0, Vec::len) > MAX_PICTURE {
            self.damaged = true;
            self.unit.clear();
            self.fragment = None;
        }
        if !marker {
            return None;
        }
        self.time = None;
        self.finish()
    }

    /// A picture is part read.
    fn reading(&self) -> bool {
        !self.unit.is_empty() || self.fragment.is_some() || self.damaged
    }

    fn take(&mut self, payload: &[u8]) {
        let Some(&header) = payload.first() else {
            return;
        };
        match header & 0x1f {
            1..=23 => self.nal(payload),
            STAP_A => {
                let mut rest = &payload[1..];
                while rest.len() >= 2 {
                    let size = usize::from(u16::from_be_bytes([rest[0], rest[1]]));
                    let Some(nal) = rest.get(2..2 + size) else {
                        self.damaged = true;
                        return;
                    };
                    self.nal(nal);
                    rest = &rest[2 + size..];
                }
            }
            FU_A => {
                let Some(&fu) = payload.get(1) else {
                    self.damaged = true;
                    return;
                };
                let (start, end) = (fu & 0x80 != 0, fu & 0x40 != 0);
                if start {
                    // The NAL unit's own header: F and NRI from the
                    // indicator, its type from the fragment header.
                    self.fragment = Some(vec![(header & 0xe0) | (fu & 0x1f)]);
                }
                match &mut self.fragment {
                    Some(fragment) => fragment.extend_from_slice(&payload[2..]),
                    // Its start went missing.
                    None => {
                        self.damaged = true;
                        return;
                    }
                }
                if end && let Some(nal) = self.fragment.take() {
                    self.nal(&nal);
                }
            }
            // STAP-B, MTAP and FU-B are interleaved mode's, which CVF
            // does not use; 0 and 30-31 are not NAL units.
            _ => self.damaged = true,
        }
    }

    fn nal(&mut self, nal: &[u8]) {
        if nal.is_empty() {
            return;
        }
        let kind = nal[0] & 0x1f;
        // A slice begins its picture where its first_mb_in_slice, the
        // first field of its header, is 0: a lone 1 bit.
        if self.resumed && matches!(kind, 1 | 2 | IDR) {
            self.resumed = false;
            if nal.get(1).is_none_or(|first| first & 0x80 == 0) {
                self.damaged = true;
            }
        }
        match kind {
            IDR => self.idr = true,
            SPS => {
                self.has_sps = true;
                self.sps = Some(nal.to_vec());
            }
            PPS => {
                self.has_pps = true;
                self.pps = Some(nal.to_vec());
            }
            _ => {}
        }
        self.unit.extend_from_slice(&START_CODE);
        self.unit.extend_from_slice(nal);
    }

    fn finish(&mut self) -> Option<Unit> {
        self.resumed = false;
        let after_gap = std::mem::take(&mut self.after_gap);
        let idr = std::mem::take(&mut self.idr);
        let (has_sps, has_pps) = (
            std::mem::take(&mut self.has_sps),
            std::mem::take(&mut self.has_pps),
        );
        let mut data = std::mem::take(&mut self.unit);
        let key = if after_gap {
            idr && has_sps && has_pps
        } else {
            idr && (has_sps || self.sps.is_some()) && (has_pps || self.pps.is_some())
        };
        if key && !(has_sps && has_pps) {
            let mut sets = Vec::new();
            for (has, set) in [(has_sps, &self.sps), (has_pps, &self.pps)] {
                if let (false, Some(set)) = (has, set) {
                    sets.extend_from_slice(&START_CODE);
                    sets.extend_from_slice(set);
                }
            }
            sets.append(&mut data);
            data = sets;
        }
        let unit = Unit { data, key };
        let damaged = std::mem::take(&mut self.damaged) || self.fragment.take().is_some();
        if damaged {
            self.waiting = true;
        }
        if self.waiting && (damaged || !unit.key) {
            if damaged || !unit.data.is_empty() {
                self.dropped += 1;
            }
            return None;
        }
        self.waiting = false;
        (!unit.data.is_empty()).then_some(unit)
    }
}

/// A frame's payload starts a NAL unit: a whole one, an aggregate, or a
/// fragmented one's first fragment.
fn starts_unit(payload: &[u8]) -> bool {
    match payload.first().map(|header| header & 0x1f) {
        Some(1..=23 | STAP_A) => true,
        Some(FU_A) => payload.get(1).is_some_and(|fu| fu & 0x80 != 0),
        _ => false,
    }
}

/// Splits an Annex B access unit into its NAL units.
pub fn nal_units(access_unit: &[u8]) -> Vec<&[u8]> {
    let mut starts = Vec::new();
    let mut at = 0;
    while at + 3 <= access_unit.len() {
        if access_unit[at] == 0 && access_unit[at + 1] == 0 && access_unit[at + 2] == 1 {
            starts.push(at + 3);
            at += 3;
        } else {
            at += 1;
        }
    }
    let mut units = Vec::new();
    for (index, &start) in starts.iter().enumerate() {
        let mut end = starts
            .get(index + 1)
            .map_or(access_unit.len(), |next| next - 3);
        // A four-octet start code's leading zero belongs to it, as do
        // trailing zeros.
        while end > start && access_unit[end - 1] == 0 {
            end -= 1;
        }
        if end > start {
            units.push(&access_unit[start..end]);
        }
    }
    units
}

/// Whether a payload ends a NAL unit: a whole one, STAP-A, or the last FU-A or FU-B fragment.
pub fn ends_nal_unit(payload: &[u8]) -> bool {
    match payload.first().map(|indicator| indicator & 0x1f) {
        Some(FU_A | FU_B) => payload.get(1).is_some_and(|header| header & 0x40 != 0),
        Some(_) => true,
        None => false,
    }
}

/// Packs an access unit's NAL units into payloads of at most `room`
/// octets: each whole where it fits, else in FU-A fragments.
pub fn packetize(access_unit: &[u8], room: usize) -> Vec<Vec<u8>> {
    let mut payloads = Vec::new();
    for nal in nal_units(access_unit) {
        if nal.len() <= room {
            payloads.push(nal.to_vec());
            continue;
        }
        let indicator = (nal[0] & 0xe0) | FU_A;
        let kind = nal[0] & 0x1f;
        let chunks: Vec<&[u8]> = nal[1..].chunks(room.saturating_sub(2).max(1)).collect();
        for (index, chunk) in chunks.iter().enumerate() {
            let start = if index == 0 { 0x80 } else { 0 };
            let end = if index + 1 == chunks.len() { 0x40 } else { 0 };
            let mut payload = vec![indicator, start | end | kind];
            payload.extend_from_slice(chunk);
            payloads.push(payload);
        }
    }
    payloads
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unit(nals: &[&[u8]]) -> Vec<u8> {
        nals.iter()
            .flat_map(|nal| START_CODE.iter().chain(nal.iter()).copied())
            .collect()
    }

    fn send(
        depacketizer: &mut Depacketizer,
        sequence: &mut u8,
        payloads: &[Vec<u8>],
    ) -> Option<Unit> {
        let mut out = None;
        for (index, payload) in payloads.iter().enumerate() {
            out = depacketizer.push(*sequence, payload, index + 1 == payloads.len());
            *sequence = sequence.wrapping_add(1);
        }
        out
    }

    #[test]
    fn pictures_come_back_whole_through_fragments() {
        let sps = [0x67, 0x42, 0, 0x1f];
        let pps = [0x68, 0xce, 0x3c, 0x80];
        let idr: Vec<u8> = std::iter::once(0x65)
            .chain((0..3000).map(|i| (i % 251) as u8 + 1))
            .collect();
        let key = unit(&[&sps, &pps, &idr]);
        let payloads = packetize(&key, 1400);
        // SPS and PPS whole, the IDR slice in three fragments.
        assert_eq!(payloads.len(), 5);
        assert_eq!(payloads[2][0], 0x60 | FU_A);
        let mut depacketizer = Depacketizer::new();
        let mut sequence = 250;
        let got = send(&mut depacketizer, &mut sequence, &payloads).unwrap();
        assert_eq!(
            got,
            Unit {
                data: key,
                key: true
            }
        );
        // A picture after it.
        let p = unit(&[&[0x41, 9, 8, 7]]);
        let got = send(&mut depacketizer, &mut sequence, &packetize(&p, 1400)).unwrap();
        assert!(!got.key);
        assert_eq!(got.data, p);
    }

    #[test]
    fn an_aggregate_gives_each_of_its_units() {
        let mut stap = vec![STAP_A | 0x60];
        for nal in [[0x67u8, 1, 2].as_slice(), &[0x68, 3], &[0x65, 4, 5, 6]] {
            stap.extend_from_slice(&(nal.len() as u16).to_be_bytes());
            stap.extend_from_slice(nal);
        }
        let mut depacketizer = Depacketizer::new();
        let got = depacketizer.push(0, &stap, true).unwrap();
        assert_eq!(
            got.data,
            unit(&[&[0x67, 1, 2], &[0x68, 3], &[0x65, 4, 5, 6]])
        );
        assert!(got.key);
    }

    /// An IDR picture without its parameter sets takes the last ones
    /// seen, and is no key picture before any were.
    #[test]
    fn an_idr_picture_takes_the_parameter_sets_seen_before() {
        let idr = unit(&[&[0x65, 3]]);
        let mut depacketizer = Depacketizer::new();
        let mut sequence = 0;
        assert_eq!(
            send(&mut depacketizer, &mut sequence, &packetize(&idr, 1400)),
            None
        );
        let first = unit(&[&[0x67, 1], &[0x68, 2], &[0x65, 3]]);
        assert!(send(&mut depacketizer, &mut sequence, &packetize(&first, 1400)).is_some());
        let got = send(&mut depacketizer, &mut sequence, &packetize(&idr, 1400)).unwrap();
        assert_eq!(
            got,
            Unit {
                data: first,
                key: true
            }
        );
    }

    /// A lost frame drops its picture and those after it, up to the next
    /// IDR picture; nothing shows before the first.
    #[test]
    fn a_lost_frame_waits_for_the_next_idr() {
        let idr = unit(&[&[0x67, 1], &[0x68, 2], &[0x65, 3]]);
        let p = unit(&[&[0x41, 4]]);
        let mut depacketizer = Depacketizer::new();
        let mut sequence = 0;
        assert_eq!(
            send(&mut depacketizer, &mut sequence, &packetize(&p, 1400)),
            None
        );
        assert!(send(&mut depacketizer, &mut sequence, &packetize(&idr, 1400)).is_some());
        assert!(send(&mut depacketizer, &mut sequence, &packetize(&p, 1400)).is_some());
        // A frame goes missing.
        sequence = sequence.wrapping_add(1);
        assert_eq!(
            send(&mut depacketizer, &mut sequence, &packetize(&p, 1400)),
            None
        );
        assert_eq!(
            send(&mut depacketizer, &mut sequence, &packetize(&p, 1400)),
            None
        );
        assert!(send(&mut depacketizer, &mut sequence, &packetize(&idr, 1400)).is_some());
        assert_eq!(depacketizer.dropped, 3);
    }

    /// Where whole pictures went missing, their frames' numbers skipped
    /// by a talker that could not send them in time, the IDR picture it
    /// sends next is kept, and other pictures wait for one.
    #[test]
    fn an_idr_picture_after_missing_pictures_is_kept() {
        // Slices that begin their pictures, the IDR one in fragments.
        let idr_slice: Vec<u8> = [0x65, 0x88]
            .into_iter()
            .chain((0..2000).map(|i| (i % 251) as u8 + 1))
            .collect();
        let idr = unit(&[&[0x67, 1], &[0x68, 2], &idr_slice]);
        let p = unit(&[&[0x41, 0x9a, 4]]);
        let mut depacketizer = Depacketizer::new();
        let mut sequence = 0;
        assert!(send(&mut depacketizer, &mut sequence, &packetize(&idr, 1400)).is_some());
        // A picture left out, then the IDR picture that starts again.
        sequence = sequence.wrapping_add(3);
        let got = send(&mut depacketizer, &mut sequence, &packetize(&idr, 1400)).unwrap();
        assert!(got.key);
        assert_eq!(got.data, idr);
        assert!(send(&mut depacketizer, &mut sequence, &packetize(&p, 1400)).is_some());
        // Another left out: the pictures after it wait for an IDR.
        sequence = sequence.wrapping_add(2);
        assert_eq!(
            send(&mut depacketizer, &mut sequence, &packetize(&p, 1400)),
            None
        );
        assert!(send(&mut depacketizer, &mut sequence, &packetize(&idr, 1400)).is_some());
        assert_eq!(depacketizer.dropped, 1);
    }

    /// A picture that lost a frame is left out, IDR picture or not: one
    /// whose first slice went missing with the frames before it, and one
    /// cut off in its middle.
    #[test]
    fn a_picture_missing_a_frame_is_left_out() {
        let first: &[u8] = &[0x65, 0x88, 3];
        // first_mb_in_slice 1, as 010.
        let second: &[u8] = &[0x65, 0x40, 4];
        let whole = unit(&[&[0x67, 1], &[0x68, 2], first, second]);
        let payloads = packetize(&whole, 1400);
        assert_eq!(payloads.len(), 4);
        let mut depacketizer = Depacketizer::new();
        let mut sequence = 0;
        assert!(send(&mut depacketizer, &mut sequence, &payloads).is_some());
        // Its parameter sets' and first slice's frames go missing: the
        // second slice begins no picture.
        sequence = sequence.wrapping_add(3);
        assert_eq!(send(&mut depacketizer, &mut sequence, &payloads[3..]), None);
        // Its third frame, the first slice's, goes missing.
        for (index, payload) in payloads.iter().enumerate() {
            if index != 2 {
                assert_eq!(depacketizer.push(sequence, payload, index == 3), None);
            }
            sequence = sequence.wrapping_add(1);
        }
        assert!(send(&mut depacketizer, &mut sequence, &payloads).is_some());
        assert_eq!(depacketizer.dropped, 2);
    }

    /// A picture whose last frame went missing ends when the picture time changes, and the IDR picture after it is kept.
    #[test]
    fn a_new_picture_time_ends_a_picture_missing_its_end() {
        let idr = unit(&[&[0x67, 1], &[0x68, 2], &[0x65, 0x88, 3]]);
        let p = unit(&[&[0x41, 0x9a, 4], &[0x41, 0x40, 5]]);
        let mut depacketizer = Depacketizer::new();
        let mut sequence = 0;
        let mut send_at =
            |depacketizer: &mut Depacketizer, payloads: &[Vec<u8>], time: u32, lose_last: bool| {
                let mut out = None;
                for (index, payload) in payloads.iter().enumerate() {
                    let last = index + 1 == payloads.len();
                    if !(last && lose_last) {
                        out = depacketizer.push_timed(sequence, payload, last, Some(time));
                    }
                    sequence = sequence.wrapping_add(1);
                }
                out
            };
        assert!(send_at(&mut depacketizer, &packetize(&idr, 1400), 0, false).is_some());
        assert_eq!(
            send_at(&mut depacketizer, &packetize(&p, 1400), 3000, true),
            None
        );
        let got = send_at(&mut depacketizer, &packetize(&idr, 1400), 6000, false).unwrap();
        assert!(got.key);
        assert_eq!(depacketizer.dropped, 1);
    }

    /// After missing frames, an IDR picture without its own parameter sets may have lost them, and is left out.
    #[test]
    fn an_idr_picture_after_a_gap_needs_its_own_parameter_sets() {
        let first = unit(&[&[0x67, 1], &[0x68, 2], &[0x65, 0x88, 3]]);
        let bare = unit(&[&[0x65, 0x88, 3]]);
        let mut depacketizer = Depacketizer::new();
        let mut sequence = 0;
        assert!(send(&mut depacketizer, &mut sequence, &packetize(&first, 1400)).is_some());
        sequence = sequence.wrapping_add(2);
        assert_eq!(
            send(&mut depacketizer, &mut sequence, &packetize(&bare, 1400)),
            None
        );
        assert!(send(&mut depacketizer, &mut sequence, &packetize(&first, 1400)).is_some());
    }

    #[test]
    fn a_picture_too_big_is_left_out() {
        let mut depacketizer = Depacketizer::new();
        let mut big = vec![0x65, 0x88];
        big.resize(MAX_PICTURE + 10, 7);
        let mut sequence = 0;
        assert_eq!(
            send(
                &mut depacketizer,
                &mut sequence,
                &packetize(&unit(&[&[0x67, 1], &[0x68, 2], &big]), 1400)
            ),
            None
        );
        assert_eq!(depacketizer.dropped, 1);
    }

    #[test]
    fn annex_b_splits_on_either_start_code() {
        let data = [
            0, 0, 0, 1, 0x67, 1, 0, 0, 1, 0x68, 2, 0, 0, 0, 1, 0x65, 3, 0,
        ];
        assert_eq!(
            nal_units(&data),
            vec![&[0x67, 1][..], &[0x68, 2], &[0x65, 3]]
        );
    }
}
