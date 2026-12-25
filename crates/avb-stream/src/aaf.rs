//! AAF PDUs (IEEE 1722-2016, 7.2): the header and interleaved PCM
//! samples, big endian.

use atdecc::stream_format::{FormatKind, StreamFormat};

/// AAF's AVTP subtype.
pub const SUBTYPE: u8 = 0x02;
/// Octets of the AAF header.
pub const HEADER_LEN: usize = 24;

/// AAF sample formats (Table 9).
pub mod sample_format {
    pub const FLOAT_32: u8 = 1;
    pub const INT_32: u8 = 2;
    pub const INT_24: u8 = 3;
    pub const INT_16: u8 = 4;
}

/// What an AAF stream carries, from its stream format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Layout {
    pub nsr: u8,
    pub sample_rate: u32,
    pub sample_format: u8,
    pub bit_depth: u8,
    pub channels: u16,
    pub samples_per_frame: u16,
}

impl Layout {
    /// The layout of an AAF stream format, when it is one this crate can
    /// send and receive: 16, 24 or 32-bit integers or 32-bit floats.
    pub fn of(format: StreamFormat) -> Option<Self> {
        let FormatKind::Aaf(aaf) = format.kind() else {
            return None;
        };
        let sample_rate = atdecc::stream_format::nsr_hertz(aaf.nsr)?;
        if aaf.channels == 0 || aaf.samples_per_frame == 0 {
            return None;
        }
        matches!(
            aaf.sample_format,
            sample_format::FLOAT_32
                | sample_format::INT_32
                | sample_format::INT_24
                | sample_format::INT_16
        )
        .then_some(Layout {
            nsr: aaf.nsr,
            sample_rate,
            sample_format: aaf.sample_format,
            bit_depth: aaf.bit_depth,
            channels: aaf.channels,
            samples_per_frame: aaf.samples_per_frame,
        })
    }

    /// Octets of one sample.
    pub fn sample_octets(&self) -> usize {
        match self.sample_format {
            sample_format::INT_24 => 3,
            sample_format::INT_16 => 2,
            _ => 4,
        }
    }

    /// Octets of samples in each frame.
    pub fn data_length(&self) -> usize {
        usize::from(self.channels) * usize::from(self.samples_per_frame) * self.sample_octets()
    }

    /// The AVTPDU's octets: header and samples, as MSRP's MaxFrameSize
    /// counts them.
    pub fn pdu_length(&self) -> usize {
        HEADER_LEN + self.data_length()
    }

    /// How often a frame goes out, in nanoseconds.
    pub fn interval_nanos(&self) -> u64 {
        1_000_000_000 * u64::from(self.samples_per_frame) / u64::from(self.sample_rate)
    }
}

/// An AAF header's fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub sequence: u8,
    pub stream_id: u64,
    /// The presentation time: the low 32 bits of gPTP nanoseconds, when
    /// valid.
    pub timestamp: Option<u32>,
    pub media_reset: bool,
    pub nsr: u8,
    pub sample_format: u8,
    pub bit_depth: u8,
    pub channels: u16,
    pub data_length: u16,
}

impl Header {
    pub fn encode(&self, out: &mut [u8; HEADER_LEN]) {
        out[0] = SUBTYPE;
        // sv, version 0, mr, gv 0, tv.
        out[1] =
            0x80 | if self.media_reset { 0x08 } else { 0 } | u8::from(self.timestamp.is_some());
        out[2] = self.sequence;
        out[3] = 0;
        out[4..12].copy_from_slice(&self.stream_id.to_be_bytes());
        out[12..16].copy_from_slice(&self.timestamp.unwrap_or(0).to_be_bytes());
        out[16] = self.sample_format;
        out[17] = (self.nsr << 4) | ((self.channels >> 8) as u8 & 0x03);
        out[18] = self.channels as u8;
        out[19] = self.bit_depth;
        out[20..22].copy_from_slice(&self.data_length.to_be_bytes());
        out[22] = 0; // sp 0: normal packing; evt 0
        out[23] = 0;
    }

    /// Decodes an AAF PDU, returning its header and samples.
    pub fn decode(pdu: &[u8]) -> Option<(Header, &[u8])> {
        let header: &[u8; HEADER_LEN] = pdu.get(..HEADER_LEN)?.try_into().ok()?;
        if header[0] != SUBTYPE || header[1] & 0x80 == 0 {
            return None;
        }
        let data_length = u16::from_be_bytes([header[20], header[21]]);
        let samples = pdu.get(HEADER_LEN..HEADER_LEN + usize::from(data_length))?;
        let mut stream_id = [0; 8];
        stream_id.copy_from_slice(&header[4..12]);
        Some((
            Header {
                sequence: header[2],
                stream_id: u64::from_be_bytes(stream_id),
                timestamp: (header[1] & 0x01 != 0)
                    .then(|| u32::from_be_bytes([header[12], header[13], header[14], header[15]])),
                media_reset: header[1] & 0x08 != 0,
                nsr: header[17] >> 4,
                sample_format: header[16],
                bit_depth: header[19],
                channels: (u16::from(header[17] & 0x03) << 8) | u16::from(header[18]),
                data_length,
            },
            samples,
        ))
    }

    /// Whether the frame carries what `layout` describes: as many samples, of no more bits (1722-2016 7.3.4).
    pub fn matches(&self, layout: &Layout) -> bool {
        self.nsr == layout.nsr
            && self.sample_format == layout.sample_format
            && self.channels == layout.channels
            && self.bit_depth <= layout.bit_depth
            && usize::from(self.data_length) == layout.data_length()
    }
}

/// Writes `samples`, interleaved and from -1 to 1, as `layout`'s sample
/// format into `out`.
pub fn write_samples(samples: &[f32], layout: &Layout, out: &mut [u8]) {
    let octets = layout.sample_octets();
    for (sample, slot) in samples.iter().zip(out.chunks_exact_mut(octets)) {
        let clamped = sample.clamp(-1.0, 1.0);
        match layout.sample_format {
            sample_format::FLOAT_32 => slot.copy_from_slice(&clamped.to_be_bytes()),
            sample_format::INT_16 => {
                let value = (clamped * 32767.0) as i16;
                slot.copy_from_slice(&value.to_be_bytes());
            }
            sample_format::INT_24 => {
                let value = (f64::from(clamped) * 8_388_607.0) as i32;
                slot.copy_from_slice(&value.to_be_bytes()[1..]);
            }
            _ => {
                // A float holds 24 bits, so its samples go out in 24 or the bit depth if fewer, the rest zero (1722-2016 7.3.4; Basic Audio §1).
                let depth = u32::from(layout.bit_depth.clamp(1, 24));
                let full = f64::from((1u32 << (depth - 1)) - 1);
                let value = ((f64::from(clamped) * full) as i32) << (32 - depth);
                slot.copy_from_slice(&value.to_be_bytes());
            }
        }
    }
}

/// The bits of a 32-bit sample below `layout`'s bit depth, which go out zero (1722-2016 7.3.4).
fn unused_bits(layout: &Layout) -> i32 {
    match layout.bit_depth {
        1..32 => (1i32 << (32 - u32::from(layout.bit_depth))) - 1,
        _ => 0,
    }
}

/// Reads `layout`'s samples from `data` into `out`, from -1 to 1.
pub fn read_samples(data: &[u8], layout: &Layout, out: &mut Vec<f32>) {
    let octets = layout.sample_octets();
    out.extend(
        data.chunks_exact(octets)
            .map(|slot| match layout.sample_format {
                sample_format::FLOAT_32 => f32::from_be_bytes([slot[0], slot[1], slot[2], slot[3]]),
                sample_format::INT_16 => {
                    f32::from(i16::from_be_bytes([slot[0], slot[1]])) / 32768.0
                }
                sample_format::INT_24 => {
                    let value = i32::from_be_bytes([slot[0], slot[1], slot[2], 0]) >> 8;
                    value as f32 / 8_388_608.0
                }
                _ => {
                    let value = i32::from_be_bytes([slot[0], slot[1], slot[2], slot[3]]);
                    (f64::from(value) / 2_147_483_648.0) as f32
                }
            }),
    );
}

/// Writes `words`, interleaved samples as 32-bit words, as `layout`'s
/// sample format into `out`: a 32-bit integer format's exactly to its bit
/// depth, the bits below zero, a narrower one's from their high bits, a
/// float's scaled from the full range.
pub fn write_words(words: &[i32], layout: &Layout, out: &mut [u8]) {
    let octets = layout.sample_octets();
    let unused = unused_bits(layout);
    for (word, slot) in words.iter().zip(out.chunks_exact_mut(octets)) {
        match layout.sample_format {
            sample_format::FLOAT_32 => {
                let value = (f64::from(*word) / 2_147_483_648.0) as f32;
                slot.copy_from_slice(&value.to_be_bytes());
            }
            sample_format::INT_32 => slot.copy_from_slice(&(word & !unused).to_be_bytes()),
            _ => slot.copy_from_slice(&word.to_be_bytes()[..octets]),
        }
    }
}

/// Reads `layout`'s samples from `data` into `out` as 32-bit words, as
/// [`write_words`] writes them.
pub fn read_words(data: &[u8], layout: &Layout, out: &mut Vec<i32>) {
    let octets = layout.sample_octets();
    out.extend(
        data.chunks_exact(octets)
            .map(|slot| match layout.sample_format {
                sample_format::FLOAT_32 => {
                    let value = f32::from_be_bytes([slot[0], slot[1], slot[2], slot[3]]);
                    (f64::from(value.clamp(-1.0, 1.0)) * 2_147_483_647.0) as i32
                }
                _ => {
                    let mut word = [0; 4];
                    word[..octets].copy_from_slice(slot);
                    i32::from_be_bytes(word)
                }
            }),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    const AAF_48K_8CH_32: StreamFormat = StreamFormat(0x0205_0220_0200_6000);

    /// The bits below the bit depth go out zero, and a float's below its 24 (1722-2016 7.3.4; Basic Audio §1).
    #[test]
    fn unused_sample_bits_are_zero() {
        let mut layout = Layout::of(AAF_48K_8CH_32).unwrap();
        let mut out = [0u8; 8];
        write_samples(&[0.5, -0.25], &layout, &mut out);
        assert_eq!((out[3], out[7]), (0, 0), "a float has 24 bits");
        assert_eq!(&out[..3], &[0x3f, 0xff, 0xff]);
        write_words(&[0x1234_5678, -1], &layout, &mut out);
        assert_eq!(&out[..4], &[0x12, 0x34, 0x56, 0x78], "32 bits kept");
        layout.bit_depth = 24;
        write_words(&[0x1234_5678, -1], &layout, &mut out);
        assert_eq!(out, [0x12, 0x34, 0x56, 0, 0xff, 0xff, 0xff, 0]);
        layout.bit_depth = 16;
        write_samples(&[0.5], &layout, &mut out);
        assert_eq!(&out[..4], &[0x3f, 0xff, 0, 0]);
    }

    #[test]
    fn the_bench_format_is_six_frames_of_eight_channels() {
        let layout = Layout::of(AAF_48K_8CH_32).unwrap();
        assert_eq!(layout.sample_rate, 48_000);
        assert_eq!((layout.channels, layout.samples_per_frame), (8, 6));
        assert_eq!(layout.data_length(), 192);
        assert_eq!(layout.pdu_length(), 216);
        assert_eq!(layout.interval_nanos(), 125_000);
    }

    #[test]
    fn headers_and_samples_round_trip() {
        let layout = Layout::of(AAF_48K_8CH_32).unwrap();
        let header = Header {
            sequence: 7,
            stream_id: 0x9c6b_0030_9a2b_0000,
            timestamp: Some(0x1234_5678),
            media_reset: false,
            nsr: layout.nsr,
            sample_format: layout.sample_format,
            bit_depth: 32,
            channels: 8,
            data_length: layout.data_length() as u16,
        };
        let mut pdu = vec![0; layout.pdu_length()];
        let mut first = [0; HEADER_LEN];
        header.encode(&mut first);
        pdu[..HEADER_LEN].copy_from_slice(&first);
        let samples: Vec<f32> = (0..48).map(|place| place as f32 / 64.0 - 0.3).collect();
        write_samples(&samples, &layout, &mut pdu[HEADER_LEN..]);
        let (decoded, data) = Header::decode(&pdu).unwrap();
        assert_eq!(decoded, header);
        assert!(decoded.matches(&layout));
        let mut back = Vec::new();
        read_samples(data, &layout, &mut back);
        for (sent, received) in samples.iter().zip(&back) {
            assert!((sent - received).abs() < 1e-6, "{sent} {received}");
        }
    }

    /// Frames of other samples than the format's are another format's.
    #[test]
    fn a_frame_of_another_size_or_depth_does_not_match() {
        let mut layout = Layout::of(AAF_48K_8CH_32).unwrap();
        layout.bit_depth = 24;
        let header = Header {
            sequence: 0,
            stream_id: 1,
            timestamp: None,
            media_reset: false,
            nsr: layout.nsr,
            sample_format: layout.sample_format,
            bit_depth: 24,
            channels: 8,
            data_length: 192,
        };
        assert!(header.matches(&layout));
        let fewer_bits = Header {
            bit_depth: 20,
            ..header
        };
        assert!(fewer_bits.matches(&layout));
        let more_bits = Header {
            bit_depth: 32,
            ..header
        };
        assert!(!more_bits.matches(&layout));
        let class_b = Header {
            data_length: 384,
            ..header
        };
        assert!(!class_b.matches(&layout));
    }

    /// Words pass a 32-bit format exactly, every bit, and a 24 or 16-bit
    /// one in their high bits.
    #[test]
    fn words_pass_as_they_are() {
        let words = [
            i32::MIN,
            -1,
            0,
            1,
            0x1234_5678,
            i32::MAX,
            0x0000_00ff,
            -0x0100,
        ];
        let mut layout = Layout::of(AAF_48K_8CH_32).unwrap();
        let mut data = vec![0; 32];
        write_words(&words, &layout, &mut data);
        let mut back = Vec::new();
        read_words(&data, &layout, &mut back);
        assert_eq!(back, words);

        layout.sample_format = sample_format::INT_24;
        let mut data = vec![0; 24];
        write_words(&words, &layout, &mut data);
        back.clear();
        read_words(&data, &layout, &mut back);
        let high: Vec<i32> = words.iter().map(|word| word & !0xff).collect();
        assert_eq!(back, high);

        layout.sample_format = sample_format::INT_16;
        let mut data = vec![0; 16];
        write_words(&words, &layout, &mut data);
        back.clear();
        read_words(&data, &layout, &mut back);
        let high: Vec<i32> = words.iter().map(|word| word & !0xffff).collect();
        assert_eq!(back, high);
    }

    #[test]
    fn other_pdus_do_not_decode() {
        assert!(Header::decode(&[0xfa; 40]).is_none());
        assert!(Header::decode(&[SUBTYPE, 0x81]).is_none());
        assert!(
            Layout::of(StreamFormat(0x0410_6001_0000_bb80)).is_none(),
            "CRF"
        );
    }
}
