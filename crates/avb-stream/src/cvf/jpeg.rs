//! Motion JPEG over compressed video frames, as RFC 2435 packs it (8.4):
//! each picture's scan in fragments after a small header, its tables left
//! out, the quantization tables given in its first fragment or by a
//! quality from 1 to 99. A picture comes out as a whole baseline JPEG,
//! its headers made again, as FFmpeg's decoder takes it.

/// The quality that says the tables come in the first fragment.
const TABLES_GIVEN: u8 = 128;

/// The highest quality that says the suggested tables are scaled.
const QUALITY_MAX: u8 = 99;

use super::MAX_PICTURE;

/// RFC 2435's types with restart markers have 64 added.
const RESTARTS: u8 = 64;

/// Markers.
const SOI: u8 = 0xd8;
const EOI: u8 = 0xd9;
const SOF0: u8 = 0xc0;
const DHT: u8 = 0xc4;
const DQT: u8 = 0xdb;
const DRI: u8 = 0xdd;
const SOS: u8 = 0xda;

/// The quantization tables JPEG suggests (ITU T.81, K.1), in zigzag
/// order, as DQT and RFC 2435 give tables: luminance, then chrominance.
const QUANTIZERS: [[u8; 64]; 2] = [
    [
        16, 11, 12, 14, 12, 10, 16, 14, 13, 14, 18, 17, 16, 19, 24, 40, 26, 24, 22, 22, 24, 49, 35,
        37, 29, 40, 58, 51, 61, 60, 57, 51, 56, 55, 64, 72, 92, 78, 64, 68, 87, 69, 55, 56, 80,
        109, 81, 87, 95, 98, 103, 104, 103, 62, 77, 113, 121, 112, 100, 120, 92, 101, 103, 99,
    ],
    [
        17, 18, 18, 24, 21, 24, 47, 26, 26, 47, 99, 66, 56, 66, 99, 99, 99, 99, 99, 99, 99, 99, 99,
        99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99,
        99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99,
    ],
];

/// The Huffman tables JPEG suggests (T.81, K.3), which RFC 2435's
/// pictures are coded with: for each, how many codes of each length
/// from 1 to 16, and the values in order.
const DC_COUNTS: [[u8; 16]; 2] = [
    [0, 1, 5, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0],
    [0, 3, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0],
];
const DC_VALUES: [u8; 12] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];
const AC_COUNTS: [[u8; 16]; 2] = [
    [0, 2, 1, 3, 3, 2, 4, 3, 5, 5, 4, 4, 0, 0, 1, 0x7d],
    [0, 2, 1, 2, 4, 4, 3, 4, 7, 5, 4, 4, 0, 1, 2, 0x77],
];
const AC_VALUES: [[u8; 162]; 2] = [
    [
        0x01, 0x02, 0x03, 0x00, 0x04, 0x11, 0x05, 0x12, 0x21, 0x31, 0x41, 0x06, 0x13, 0x51, 0x61,
        0x07, 0x22, 0x71, 0x14, 0x32, 0x81, 0x91, 0xa1, 0x08, 0x23, 0x42, 0xb1, 0xc1, 0x15, 0x52,
        0xd1, 0xf0, 0x24, 0x33, 0x62, 0x72, 0x82, 0x09, 0x0a, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x25,
        0x26, 0x27, 0x28, 0x29, 0x2a, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x43, 0x44, 0x45,
        0x46, 0x47, 0x48, 0x49, 0x4a, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x63, 0x64,
        0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a, 0x83,
        0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99,
        0x9a, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6,
        0xb7, 0xb8, 0xb9, 0xba, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xd2, 0xd3,
        0xd4, 0xd5, 0xd6, 0xd7, 0xd8, 0xd9, 0xda, 0xe1, 0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7, 0xe8,
        0xe9, 0xea, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa,
    ],
    [
        0x00, 0x01, 0x02, 0x03, 0x11, 0x04, 0x05, 0x21, 0x31, 0x06, 0x12, 0x41, 0x51, 0x07, 0x61,
        0x71, 0x13, 0x22, 0x32, 0x81, 0x08, 0x14, 0x42, 0x91, 0xa1, 0xb1, 0xc1, 0x09, 0x23, 0x33,
        0x52, 0xf0, 0x15, 0x62, 0x72, 0xd1, 0x0a, 0x16, 0x24, 0x34, 0xe1, 0x25, 0xf1, 0x17, 0x18,
        0x19, 0x1a, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x43, 0x44,
        0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x63,
        0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a,
        0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97,
        0x98, 0x99, 0x9a, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xb2, 0xb3, 0xb4,
        0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xca,
        0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8, 0xd9, 0xda, 0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7,
        0xe8, 0xe9, 0xea, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa,
    ],
];

/// The quantization tables of quality `quality`, 1 to 99, as RFC 2435
/// scales JPEG's suggested ones (Appendix A).
fn scaled_tables(quality: u8) -> Vec<u8> {
    let factor = u32::from(quality.clamp(1, 99));
    let scale = if factor < 50 {
        5000 / factor
    } else {
        200 - factor * 2
    };
    QUANTIZERS
        .iter()
        .flatten()
        .map(|&value| ((u32::from(value) * scale + 50) / 100).clamp(1, 255) as u8)
        .collect()
}

/// What a picture's first fragment says of it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Picture {
    kind: u8,
    width: u16,
    height: u16,
    restart_interval: u16,
    /// Its quantization tables, 64 octets each, 8-bit.
    tables: Vec<u8>,
    /// Its headers, then its scan as it comes.
    data: Vec<u8>,
    /// Where the scan starts in `data`.
    scan: usize,
}

/// Puts pictures back together from their frames' payloads; a picture
/// that lost a fragment is left out.
#[derive(Debug, Default)]
pub struct Depacketizer {
    picture: Option<Picture>,
    /// The only picture size taken, in pixels, where one is set.
    size: Option<(u16, u16)>,
    /// The only RFC 2435 type taken, where one is set.
    only_kind: Option<u8>,
    /// The tables of each quality from 128 to 254, as they came once.
    known: Vec<Option<Vec<u8>>>,
    last: Option<u8>,
    /// Pictures left out.
    pub dropped: u64,
}

impl Depacketizer {
    pub fn new() -> Self {
        Self {
            known: vec![None; 127],
            ..Self::default()
        }
    }

    /// Leaves out pictures of any size but `width` by `height` pixels, as a listener that lists only that one.
    pub fn only_size(&mut self, width: u32, height: u32) {
        self.size = u16::try_from(width).ok().zip(u16::try_from(height).ok());
    }

    /// Leaves out pictures of any type but `kind`: 0 for 4:2:2, 1 for 4:2:0.
    pub fn only_kind(&mut self, kind: u8) {
        self.only_kind = Some(kind);
    }

    /// Takes a frame's payload, numbered `sequence`: the picture it ends,
    /// where `marker` says it does and it came whole.
    pub fn push(&mut self, sequence: u8, payload: &[u8], marker: bool) -> Option<Vec<u8>> {
        if let Some(last) = self.last
            && sequence != last.wrapping_add(1)
        {
            self.lose();
        }
        self.last = Some(sequence);
        if self.take(payload).is_none() {
            self.lose();
        }
        if !marker {
            return None;
        }
        let mut picture = self.picture.take()?;
        picture.data.extend_from_slice(&[0xff, EOI]);
        Some(picture.data)
    }

    fn lose(&mut self) {
        if self.picture.take().is_some() {
            self.dropped += 1;
        }
    }

    /// Reads one fragment; `None` where it cannot belong to the picture.
    fn take(&mut self, payload: &[u8]) -> Option<()> {
        let header = payload.get(..8)?;
        let offset = u32::from_be_bytes([0, header[1], header[2], header[3]]) as usize;
        let (mut kind, quality, width, height) = (header[4], header[5], header[6], header[7]);
        let mut rest = &payload[8..];
        let mut restart_interval = 0;
        if (RESTARTS..RESTARTS * 2).contains(&kind) {
            let marker = rest.get(..4)?;
            restart_interval = u16::from_be_bytes([marker[0], marker[1]]);
            rest = &rest[4..];
            kind -= RESTARTS;
        }
        // Types 0 and 1: 4:2:2 and 4:2:0, three components.
        if kind > 1 {
            return None;
        }
        // 0 and 100 to 127 are reserved.
        if quality == 0 || (QUALITY_MAX + 1..TABLES_GIVEN).contains(&quality) {
            return None;
        }
        if offset == 0 {
            if self.picture.take().is_some() {
                // The last picture's end went missing.
                self.dropped += 1;
            }
            let size = (u16::from(width) * 8, u16::from(height) * 8);
            if self.size.is_some_and(|only| only != size)
                || self.only_kind.is_some_and(|only| only != kind)
            {
                self.dropped += 1;
                return Some(());
            }
            let tables = if quality >= TABLES_GIVEN {
                let given = rest.get(..4)?;
                let precision = given[1];
                let length = usize::from(u16::from_be_bytes([given[2], given[3]]));
                rest = &rest[4..];
                // 16-bit tables are rare, and none are taken here.
                if precision != 0 {
                    return None;
                }
                let slot = usize::from(quality - TABLES_GIVEN);
                if length > 0 {
                    let tables = rest.get(..length)?.to_vec();
                    rest = &rest[length..];
                    if quality < u8::MAX
                        && let Some(known) = self.known.get_mut(slot)
                    {
                        *known = Some(tables.clone());
                    }
                    tables
                } else {
                    self.known.get(slot)?.clone()?
                }
            } else {
                scaled_tables(quality)
            };
            if tables.is_empty() || tables.len() % 64 != 0 || tables.len() > 128 {
                return None;
            }
            let mut picture = Picture {
                kind,
                width: u16::from(width) * 8,
                height: u16::from(height) * 8,
                restart_interval,
                tables,
                data: Vec::with_capacity(256 * 1024),
                scan: 0,
            };
            headers(&mut picture);
            picture.scan = picture.data.len();
            self.picture = Some(picture);
        }
        let picture = self.picture.as_mut()?;
        if picture.data.len() - picture.scan != offset
            || picture.data.len() + rest.len() > MAX_PICTURE
        {
            self.picture = None;
            self.dropped += 1;
            return Some(());
        }
        picture.data.extend_from_slice(rest);
        Some(())
    }
}

fn marker(out: &mut Vec<u8>, code: u8, body: &[u8]) {
    out.extend_from_slice(&[0xff, code]);
    out.extend_from_slice(
        &u16::try_from(body.len() + 2)
            .unwrap_or(u16::MAX)
            .to_be_bytes(),
    );
    out.extend_from_slice(body);
}

/// Writes a baseline JPEG's headers for `picture`, ahead of its scan.
fn headers(picture: &mut Picture) {
    let out = &mut picture.data;
    out.extend_from_slice(&[0xff, SOI]);
    let mut tables = Vec::new();
    for (index, table) in picture.tables.chunks(64).enumerate() {
        tables.push(index as u8);
        tables.extend_from_slice(table);
    }
    marker(out, DQT, &tables);
    if picture.restart_interval > 0 {
        marker(out, DRI, &picture.restart_interval.to_be_bytes());
    }
    // Luminance's samples at 2 by 1 for 4:2:2, 2 by 2 for 4:2:0; one
    // table of each kind for luminance, the other for both chrominances,
    // or the same where only one quantization table came.
    let chroma_table = u8::from(picture.tables.len() > 64);
    let mut frame = vec![8];
    frame.extend_from_slice(&picture.height.to_be_bytes());
    frame.extend_from_slice(&picture.width.to_be_bytes());
    frame.extend_from_slice(&[3, 1, 0x20 | (picture.kind + 1), 0]);
    frame.extend_from_slice(&[2, 0x11, chroma_table, 3, 0x11, chroma_table]);
    marker(out, SOF0, &frame);
    let mut huffman = Vec::new();
    for (class, counts, values) in [
        (0x00, &DC_COUNTS[0], &DC_VALUES[..]),
        (0x01, &DC_COUNTS[1], &DC_VALUES[..]),
        (0x10, &AC_COUNTS[0], &AC_VALUES[0][..]),
        (0x11, &AC_COUNTS[1], &AC_VALUES[1][..]),
    ] {
        let used: usize = counts.iter().map(|&count| usize::from(count)).sum();
        huffman.push(class);
        huffman.extend_from_slice(counts);
        huffman.extend_from_slice(&values[..used]);
    }
    marker(out, DHT, &huffman);
    marker(out, SOS, &[3, 1, 0x00, 2, 0x11, 3, 0x11, 0, 63, 0]);
}

/// A baseline JPEG's parts that RFC 2435 sends: its type, size, restart
/// interval, quantization tables and scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Parts<'a> {
    pub kind: u8,
    pub width: u16,
    pub height: u16,
    pub restart_interval: u16,
    pub tables: Vec<u8>,
    pub scan: &'a [u8],
}

/// Reads a JPEG made with JPEG's suggested Huffman tables and three
/// components, luminance at 2 by 1 or 2 by 2 and each chrominance at 1
/// by 1, its own quantization tables, no restart markers, and a size in
/// whole blocks of eight up to 2040: what RFC 2435 can send as type 0 or 1.
pub fn parts(jpeg: &[u8]) -> Option<Parts<'_>> {
    if jpeg.get(..2)? != [0xff, SOI] {
        return None;
    }
    let mut at = 2;
    let mut parts = Parts {
        kind: 0,
        width: 0,
        height: 0,
        restart_interval: 0,
        tables: vec![0; 128],
        scan: &[],
    };
    let mut tables = 0;
    loop {
        if *jpeg.get(at)? != 0xff {
            return None;
        }
        let code = *jpeg.get(at + 1)?;
        let length = usize::from(u16::from_be_bytes([*jpeg.get(at + 2)?, *jpeg.get(at + 3)?]));
        let body = jpeg.get(at + 4..at + 2 + length)?;
        match code {
            DQT => {
                let mut rest = body;
                while let Some((&id, table)) = rest.split_first() {
                    // 8-bit only.
                    if id >> 4 != 0 || id > 1 || table.len() < 64 {
                        return None;
                    }
                    let id = usize::from(id);
                    parts.tables[id * 64..id * 64 + 64].copy_from_slice(&table[..64]);
                    tables = tables.max(id + 1);
                    rest = &table[64..];
                }
            }
            SOF0 => {
                parts.height = u16::from_be_bytes([*body.get(1)?, *body.get(2)?]);
                parts.width = u16::from_be_bytes([*body.get(3)?, *body.get(4)?]);
                if *body.get(5)? != 3 {
                    return None;
                }
                parts.kind = match *body.get(7)? {
                    0x21 => 0,
                    0x22 => 1,
                    _ => return None,
                };
                // Each chrominance at 1 by 1, as RFC 2435's types have it,
                // not FFmpeg's 4:2:2 of 1 by 2 under luminance at 2 by 2.
                if *body.get(10)? != 0x11 || *body.get(13)? != 0x11 {
                    return None;
                }
            }
            // Types 64 and 65 carry restart markers, which Basic Video's talkers leave out.
            DRI if u16::from_be_bytes([*body.first()?, *body.get(1)?]) > 0 => return None,
            DHT if !suggested_huffman(body) => return None,
            SOS => {
                let carried =
                    |pixels: u16| pixels > 0 && pixels <= 2040 && pixels.is_multiple_of(8);
                if tables == 0 || !carried(parts.width) || !carried(parts.height) {
                    return None;
                }
                let start = at + 2 + length;
                let mut end = jpeg.len();
                if jpeg.ends_with(&[0xff, EOI]) {
                    end -= 2;
                }
                parts.scan = jpeg.get(start..end)?;
                parts.tables.truncate(tables.max(1) * 64);
                return Some(parts);
            }
            _ => {}
        }
        at += 2 + length;
    }
}

/// A DHT segment's tables are JPEG's suggested ones (T.81, K.3), each where its class and number put it.
fn suggested_huffman(mut body: &[u8]) -> bool {
    while let Some((&id, rest)) = body.split_first() {
        let (counts, values): (&[u8; 16], &[u8]) = match id {
            0x00 => (&DC_COUNTS[0], &DC_VALUES),
            0x01 => (&DC_COUNTS[1], &DC_VALUES),
            0x10 => (&AC_COUNTS[0], &AC_VALUES[0]),
            0x11 => (&AC_COUNTS[1], &AC_VALUES[1]),
            _ => return false,
        };
        let used: usize = counts.iter().map(|&count| usize::from(count)).sum();
        if rest.get(..16) != Some(counts) || rest.get(16..16 + used) != Some(&values[..used]) {
            return false;
        }
        body = &rest[16 + used..];
    }
    true
}

/// Packs a JPEG into RFC 2435 payloads of at most `room` octets, its
/// tables in the first.
pub fn packetize(jpeg: &[u8], room: usize) -> Option<Vec<Vec<u8>>> {
    let parts = parts(jpeg)?;
    let blocks = |pixels: u16| u8::try_from(pixels.div_ceil(8)).ok();
    let (width, height) = (blocks(parts.width)?, blocks(parts.height)?);
    let kind = parts.kind
        + if parts.restart_interval > 0 {
            RESTARTS
        } else {
            0
        };
    let mut payloads = Vec::new();
    let mut offset = 0;
    while offset < parts.scan.len() || offset == 0 {
        let mut payload = vec![0];
        payload.extend_from_slice(&(offset as u32).to_be_bytes()[1..]);
        payload.extend_from_slice(&[kind, u8::MAX, width, height]);
        if parts.restart_interval > 0 {
            payload.extend_from_slice(&parts.restart_interval.to_be_bytes());
            // Whole picture, F and L both set, no restart count.
            payload.extend_from_slice(&[0xff, 0xff]);
        }
        if offset == 0 {
            payload.extend_from_slice(&[0, 0]);
            payload.extend_from_slice(&(parts.tables.len() as u16).to_be_bytes());
            payload.extend_from_slice(&parts.tables);
        }
        let take = room.saturating_sub(payload.len()).max(1);
        let end = (offset + take).min(parts.scan.len());
        payload.extend_from_slice(&parts.scan[offset..end]);
        payloads.push(payload);
        offset = end;
        if parts.scan.is_empty() {
            break;
        }
    }
    Some(payloads)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_huffman_tables_hold_their_codes() {
        for (counts, values) in [
            (DC_COUNTS[0], DC_VALUES.len()),
            (DC_COUNTS[1], DC_VALUES.len()),
            (AC_COUNTS[0], AC_VALUES[0].len()),
            (AC_COUNTS[1], AC_VALUES[1].len()),
        ] {
            let used: usize = counts.iter().map(|&count| usize::from(count)).sum();
            assert!(used <= values, "{used} codes, {values} values");
        }
        let used = |counts: [u8; 16]| counts.iter().map(|&c| usize::from(c)).sum::<usize>();
        assert_eq!(used(AC_COUNTS[0]), 162);
        assert_eq!(used(AC_COUNTS[1]), 162);
    }

    #[test]
    fn quality_scales_the_suggested_tables() {
        let fifty = scaled_tables(50);
        assert_eq!(&fifty[..64], &QUANTIZERS[0]);
        assert_eq!(&fifty[64..], &QUANTIZERS[1]);
        // Higher quality, finer steps, never under 1.
        assert!(
            scaled_tables(90)
                .iter()
                .zip(&fifty)
                .all(|(fine, coarse)| fine <= coarse)
        );
        assert!(scaled_tables(99).iter().all(|&step| step >= 1));
    }

    /// A picture made from its parts, sent, and taken back whole.
    #[test]
    fn a_picture_comes_back_through_its_fragments() {
        let tables = scaled_tables(75);
        let scan: Vec<u8> = (0..5000).map(|i| (i % 200) as u8).collect();
        let mut picture = Picture {
            kind: 1,
            width: 1920,
            height: 1080,
            restart_interval: 0,
            tables: tables.clone(),
            data: Vec::new(),
            scan: 0,
        };
        headers(&mut picture);
        let mut jpeg = picture.data.clone();
        jpeg.extend_from_slice(&scan);
        jpeg.extend_from_slice(&[0xff, EOI]);
        let read = parts(&jpeg).unwrap();
        assert_eq!((read.kind, read.width, read.height), (1, 1920, 1080));
        assert_eq!(read.tables, tables);
        assert_eq!(read.scan, &scan[..]);
        let payloads = packetize(&jpeg, 1400).unwrap();
        assert_eq!(payloads.len(), 4);
        let mut depacketizer = Depacketizer::new();
        let mut got = None;
        for (index, payload) in payloads.iter().enumerate() {
            got = depacketizer.push(index as u8, payload, index + 1 == payloads.len());
        }
        assert_eq!(got, Some(jpeg.clone()));
        // A fragment lost: the picture is left out, the next comes whole.
        for (index, payload) in payloads.iter().enumerate().filter(|(index, _)| *index != 2) {
            assert_eq!(
                depacketizer.push(10 + index as u8, payload, index + 1 == payloads.len()),
                None
            );
        }
        assert_eq!(depacketizer.dropped, 1);
        for (index, payload) in payloads.iter().enumerate() {
            got = depacketizer.push(20 + index as u8, payload, index + 1 == payloads.len());
        }
        assert_eq!(got, Some(jpeg));
    }

    fn picture(width: u16, height: u16, restart_interval: u16) -> Vec<u8> {
        let mut picture = Picture {
            kind: 1,
            width,
            height,
            restart_interval,
            tables: scaled_tables(75),
            data: Vec::new(),
            scan: 0,
        };
        headers(&mut picture);
        picture.data.extend_from_slice(&[1, 2, 3, 0xff, EOI]);
        picture.data
    }

    /// Restart markers, other Huffman tables, no quantization tables, and sizes off the 8-pixel grid are not sent.
    #[test]
    fn only_what_basic_video_sends_is_read() {
        assert!(parts(&picture(1280, 720, 0)).is_some());
        assert_eq!(parts(&picture(1280, 720, 4)), None);
        assert_eq!(parts(&picture(1276, 720, 0)), None);
        assert_eq!(parts(&picture(2048, 1080, 0)), None);
        let mut other = picture(1280, 720, 0);
        let dht = other
            .windows(2)
            .position(|pair| pair == [0xff, DHT])
            .unwrap();
        other[dht + 6] ^= 1;
        assert_eq!(parts(&other), None);
        let mut bare = picture(1280, 720, 0);
        let dqt = bare
            .windows(2)
            .position(|pair| pair == [0xff, DQT])
            .unwrap();
        bare.drain(dqt..dqt + 2 + 2 + 130);
        assert_eq!(
            bare.windows(2).position(|pair| pair == [0xff, SOF0]),
            Some(dqt)
        );
        assert_eq!(parts(&bare), None);
    }

    /// Reserved qualities, and sizes a listener does not list, are left out.
    #[test]
    fn reserved_qualities_and_unlisted_sizes_are_left_out() {
        let payloads = packetize(&picture(320, 240, 0), 1400).unwrap();
        assert_eq!(payloads.len(), 1);
        let mut depacketizer = Depacketizer::new();
        for quality in [0, 100, 127] {
            let mut payload = payloads[0].clone();
            payload[5] = quality;
            assert_eq!(depacketizer.push(0, &payload, true), None);
        }
        let mut payload = payloads[0].clone();
        payload[5] = 99;
        payload.drain(8..8 + 4 + 128);
        assert!(depacketizer.push(1, &payload, true).is_some());
        depacketizer.only_size(1280, 720);
        assert_eq!(depacketizer.push(2, &payloads[0], true), None);
        depacketizer.only_size(320, 240);
        assert!(depacketizer.push(3, &payloads[0], true).is_some());
        depacketizer.only_kind(0);
        assert_eq!(depacketizer.push(4, &payloads[0], true), None);
        depacketizer.only_kind(1);
        assert!(depacketizer.push(5, &payloads[0], true).is_some());
    }
}
