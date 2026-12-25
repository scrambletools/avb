//! Stream formats (IEEE 1722-2016, Annex I; IEEE 1722.1-2021, 7.3.3):
//! the 64-bit description of what a stream carries, decoded for the
//! formats audio devices use and the video cameras send, and
//! whether a talker's stream suits a listener.

use core::fmt;

/// A stream format, kept as its 64 bits.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct StreamFormat(pub u64);

/// AVTP subtypes that appear in stream formats (IEEE 1722-2016, Table 6).
mod subtype {
    pub const IEC_61883_IIDC: u8 = 0x00;
    pub const AAF: u8 = 0x02;
    pub const CVF: u8 = 0x03;
    pub const CRF: u8 = 0x04;
    pub const SVF: u8 = 0x06;
    pub const RVF: u8 = 0x07;
}

/// A CVF stream format's format (IEEE 1722-2016, Table 19), and the
/// format subtypes of RFC payload formats (Table 20).
mod cvf {
    pub const RFC: u8 = 0x02;
    pub const MJPEG: u8 = 0x00;
    pub const H264: u8 = 0x01;
}

/// What a stream format describes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FormatKind {
    /// AVTP Audio Format (I.2.4).
    Aaf(Aaf),
    /// IEC 61883-6 audio and music data (I.2.2.3.3).
    Iec61883_6(Iec61883_6),
    /// Clock Reference Format (I.2.6).
    Crf(Crf),
    /// Compressed Video Format (I.2.5) in MJPEG or H.264. JPEG 2000, and
    /// formats 1722 reserves, are [`Other`](Self::Other).
    Cvf(Cvf),
    /// A vendor defined format (v set).
    Vendor,
    /// Another AVTP subtype, not decoded.
    Other { subtype: u8 },
}

/// An AAF stream format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Aaf {
    /// The source or sink can use fewer channels than `channels`.
    pub up_to: bool,
    /// The nominal sample rate code (IEEE 1722-2016, Table 11).
    pub nsr: u8,
    /// The sample format code (IEEE 1722-2016, Table 9).
    pub sample_format: u8,
    pub bit_depth: u8,
    pub channels: u16,
    pub samples_per_frame: u16,
}

/// An IEC 61883-6 stream format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Iec61883_6 {
    /// The packetization: AM824, 32-bit fixed point or 32-bit float.
    pub packing: Packing,
    /// The sampling frequency code of the FDF field.
    pub sfc: u8,
    /// Data block size: quadlets, so channels, per data block.
    pub dbs: u8,
    pub blocking: bool,
    pub non_blocking: bool,
    pub up_to: bool,
    pub synchronous: bool,
    /// For AM824: IEC 60958, multi-bit linear audio, MIDI and SMPTE quadlet
    /// counts.
    pub labels: [u8; 4],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Packing {
    Am824,
    Fixed32,
    Float32,
    Other(u8),
}

/// A CRF stream format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Crf {
    /// The clock type (IEEE 1722-2016, Table 26): 1 for audio samples.
    pub crf_type: u8,
    /// Events between timestamps.
    pub timestamp_interval: u16,
    pub timestamps_per_pdu: u8,
    pub pull: u8,
    pub base_frequency: u32,
}

/// A CVF stream format, by the RFC payload format its frames carry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cvf {
    /// Motion JPEG, RFC 2435 (8.4, I.2.5.2).
    Mjpeg(Mjpeg),
    /// H.264, RFC 6184 (8.5, I.2.5.3). Its pictures carry their own size
    /// and scan, so its format says no more.
    H264,
}

/// An MJPEG stream format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mjpeg {
    /// RFC 2435's type: 0 for 4:2:2, 1 for 4:2:0.
    pub jpeg_type: u8,
    /// Width and height in pixels, the format's fields of eight-pixel
    /// blocks times eight: 2040 at most, and 0 where a field is.
    pub width: u16,
    pub height: u16,
    /// Pictures are whole frames, not interlaced fields (the p flag).
    pub progressive: bool,
}

impl StreamFormat {
    fn octet(self, index: usize) -> u8 {
        self.0.to_be_bytes()[index]
    }

    pub fn kind(self) -> FormatKind {
        let first = self.octet(0);
        if first & 0x80 != 0 {
            return FormatKind::Vendor;
        }
        match first & 0x7f {
            subtype::AAF => {
                let low = self.0 as u32;
                FormatKind::Aaf(Aaf {
                    up_to: self.octet(1) & 0x80 != 0,
                    nsr: self.octet(1) & 0x0f,
                    sample_format: self.octet(2),
                    bit_depth: self.octet(3),
                    channels: (low >> 22) as u16,
                    samples_per_frame: ((low >> 12) & 0x3ff) as u16,
                })
            }
            subtype::IEC_61883_IIDC => {
                let sf = self.octet(1) & 0x80 != 0;
                let fmt = (self.octet(1) >> 1) & 0x3f;
                if !sf || fmt != 0x10 {
                    return FormatKind::Other {
                        subtype: subtype::IEC_61883_IIDC,
                    };
                }
                let fdf = self.octet(2);
                let flags = self.octet(4);
                FormatKind::Iec61883_6(Iec61883_6 {
                    packing: match fdf >> 3 {
                        0b00000 => Packing::Am824,
                        0b00110 => Packing::Fixed32,
                        0b00100 => Packing::Float32,
                        other => Packing::Other(other),
                    },
                    sfc: fdf & 0x07,
                    dbs: self.octet(3),
                    blocking: flags & 0x80 != 0,
                    non_blocking: flags & 0x40 != 0,
                    up_to: flags & 0x20 != 0,
                    synchronous: flags & 0x10 != 0,
                    labels: [
                        self.octet(5),
                        self.octet(6),
                        self.octet(7) >> 4,
                        self.octet(7) & 0x0f,
                    ],
                })
            }
            subtype::CRF => {
                let high = (self.0 >> 32) as u32;
                let low = self.0 as u32;
                FormatKind::Crf(Crf {
                    crf_type: ((high >> 20) & 0x0f) as u8,
                    timestamp_interval: ((high >> 8) & 0x0fff) as u16,
                    timestamps_per_pdu: high as u8,
                    pull: (low >> 29) as u8,
                    base_frequency: low & 0x1fff_ffff,
                })
            }
            // Format and format subtype, then MJPEG's p flag, a reserved
            // octet, its type, and its width and height in blocks of eight.
            subtype::CVF => match (self.octet(1), self.octet(2)) {
                (cvf::RFC, cvf::MJPEG) => FormatKind::Cvf(Cvf::Mjpeg(Mjpeg {
                    jpeg_type: self.octet(5),
                    width: u16::from(self.octet(6)) * 8,
                    height: u16::from(self.octet(7)) * 8,
                    progressive: self.octet(3) & 0x80 != 0,
                })),
                (cvf::RFC, cvf::H264) => FormatKind::Cvf(Cvf::H264),
                _ => FormatKind::Other {
                    subtype: subtype::CVF,
                },
            },
            other => FormatKind::Other { subtype: other },
        }
    }

    /// The nominal sample or clock rate in hertz, where the format gives
    /// one.
    pub fn sample_rate(self) -> Option<u32> {
        match self.kind() {
            FormatKind::Aaf(aaf) => nsr_hertz(aaf.nsr),
            FormatKind::Iec61883_6(iec) => sfc_hertz(iec.sfc),
            FormatKind::Crf(crf) => (crf.pull == 0).then_some(crf.base_frequency),
            _ => None,
        }
    }

    /// Audio channels, for audio formats.
    pub fn channels(self) -> Option<u16> {
        match self.kind() {
            FormatKind::Aaf(aaf) => Some(aaf.channels),
            FormatKind::Iec61883_6(iec) => Some(u16::from(iec.dbs)),
            _ => None,
        }
    }

    /// Whether a stream in it is SR class B's: AAF whose frames each hold
    /// a class B interval's samples, 4000 frames a second, and video, as
    /// Basic Video sends it (BV-01). Others go one frame each class A
    /// interval, as Milan's do, or slower, as a media clock's.
    pub fn is_class_b(self) -> bool {
        match self.kind() {
            FormatKind::Aaf(aaf) => nsr_hertz(aaf.nsr)
                .is_some_and(|rate| u32::from(aaf.samples_per_frame) * 4000 == rate),
            _ => self.is_video(),
        }
    }

    /// Whether the stream carries a media clock rather than audio.
    pub fn is_clock(self) -> bool {
        matches!(self.kind(), FormatKind::Crf(_))
    }

    /// Whether the stream carries video: compressed (CVF), SDI (SVF) or
    /// raw (RVF), in any codec, decoded here or not. A video stream
    /// [suits](Self::suits) a listener only in the very same format.
    pub fn is_video(self) -> bool {
        matches!(self.octet(0), subtype::CVF | subtype::SVF | subtype::RVF)
    }

    /// The bandwidth the stream takes on an Ethernet link in bits per
    /// second, frames counted with their preamble, VLAN tag, frame check
    /// and gap, as AVB Core 3.4 has it: AAF and AM824 sent 8000 times a second as class A sends
    /// them, CRF as often as its timestamps fill a frame. `None` for a
    /// format whose frame size is not known.
    pub fn wire_bandwidth(self) -> Option<u64> {
        // Header with a VLAN tag and frame check; the least such frame; then an octet for a media clock running fast, preamble and gap.
        const HEADER: u64 = 18 + 4;
        const LEAST: u64 = 68;
        const BEYOND: u64 = 1 + 8 + 12;
        const AVTP_HEADER: u64 = 24;
        let (payload, frames_per_second) = match self.kind() {
            FormatKind::Aaf(aaf) => {
                let octets = match aaf.sample_format {
                    // 32-bit float, 32-bit integer and AES3 subframes.
                    1 | 2 | 5 => 4,
                    3 => 3,
                    4 => 2,
                    _ => return None,
                };
                let samples = u64::from(aaf.samples_per_frame);
                if samples == 0 {
                    return None;
                }
                let payload = AVTP_HEADER + u64::from(aaf.channels) * samples * octets;
                (payload, u64::from(nsr_hertz(aaf.nsr)?) / samples)
            }
            FormatKind::Iec61883_6(iec) => {
                // Data blocks a frame carries 8000 times a second, each
                // after the CIP header.
                let blocks = u64::from(sfc_hertz(iec.sfc)?).div_ceil(8000);
                let payload = AVTP_HEADER + 8 + blocks * u64::from(iec.dbs) * 4;
                (payload, 8000)
            }
            FormatKind::Crf(crf) => {
                let per_frame =
                    u64::from(crf.timestamp_interval) * u64::from(crf.timestamps_per_pdu);
                if per_frame == 0 {
                    return None;
                }
                let payload = 20 + 8 * u64::from(crf.timestamps_per_pdu);
                (payload, u64::from(crf.base_frequency).div_ceil(per_frame))
            }
            _ => return None,
        };
        Some(((payload + HEADER).max(LEAST) + BEYOND) * 8 * frames_per_second)
    }

    /// Whether two audio formats pack samples alike but for their rate:
    /// the same AAF sample format, depth and channels sent as many frames
    /// a second, so in the same SR class, or the same IEC 61883-6
    /// packing, quadlets and labels. An entity changing its sampling rate
    /// moves its streams to the format that matches this way.
    pub fn same_but_rate(self, other: StreamFormat) -> bool {
        match (self.kind(), other.kind()) {
            (FormatKind::Aaf(one), FormatKind::Aaf(two)) => {
                let frames = |aaf: &Aaf, rate: Option<u32>| {
                    rate.map(|rate| u64::from(aaf.samples_per_frame) * u64::from(rate))
                };
                (one.up_to, one.sample_format, one.bit_depth, one.channels)
                    == (two.up_to, two.sample_format, two.bit_depth, two.channels)
                    && frames(&one, nsr_hertz(two.nsr)) == frames(&two, nsr_hertz(one.nsr))
            }
            (FormatKind::Iec61883_6(one), FormatKind::Iec61883_6(two)) => {
                one.packing == two.packing
                    && one.dbs == two.dbs
                    && one.labels == two.labels
                    && (one.blocking, one.non_blocking, one.up_to, one.synchronous)
                        == (two.blocking, two.non_blocking, two.up_to, two.synchronous)
            }
            _ => false,
        }
    }

    /// Whether two audio formats pack samples alike but for their rate
    /// and channels: as [`same_but_rate`](Self::same_but_rate) has it,
    /// whatever their channels, or their quadlets and labels in IEC
    /// 61883-6. An entity changing its sampling rate falls back on it for
    /// a stream whose channels take more than a frame at the new rate.
    pub fn same_but_rate_and_channels(self, other: StreamFormat) -> bool {
        match (self.kind(), other.kind()) {
            (FormatKind::Aaf(one), FormatKind::Aaf(two)) => {
                let frames = |aaf: &Aaf, rate: Option<u32>| {
                    rate.map(|rate| u64::from(aaf.samples_per_frame) * u64::from(rate))
                };
                (one.up_to, one.sample_format, one.bit_depth)
                    == (two.up_to, two.sample_format, two.bit_depth)
                    && frames(&one, nsr_hertz(two.nsr)) == frames(&two, nsr_hertz(one.nsr))
            }
            (FormatKind::Iec61883_6(one), FormatKind::Iec61883_6(two)) => {
                one.packing == two.packing
                    && (one.blocking, one.non_blocking, one.up_to, one.synchronous)
                        == (two.blocking, two.non_blocking, two.up_to, two.synchronous)
            }
            _ => false,
        }
    }

    /// An AAF format without its up-to flag and channel count, which may
    /// differ between a talker and a listener that takes fewer channels.
    fn aaf_without_channels(self) -> u64 {
        const UP_TO: u64 = 0x0080_0000_0000_0000;
        const CHANNELS: u64 = 0x3ff << 22;
        self.0 & !UP_TO & !CHANNELS
    }

    /// Whether a stream in `self`, a talker's current format, can be
    /// received by a stream input that supports `listener`: the same
    /// format, or one the listener takes with fewer channels. Video,
    /// clocks and the rest suit only the same format.
    pub fn suits(self, listener: StreamFormat) -> bool {
        if self == listener {
            return true;
        }
        match (self.kind(), listener.kind()) {
            (FormatKind::Aaf(talker), FormatKind::Aaf(sink)) => {
                self.aaf_without_channels() == listener.aaf_without_channels()
                    && (talker.channels == sink.channels
                        || sink.up_to && talker.channels <= sink.channels)
            }
            (FormatKind::Iec61883_6(talker), FormatKind::Iec61883_6(sink)) => {
                talker.packing == sink.packing
                    && talker.sfc == sink.sfc
                    && (talker.dbs == sink.dbs || sink.up_to && talker.dbs <= sink.dbs)
                    && (sink.blocking && talker.blocking
                        || sink.non_blocking && talker.non_blocking)
                    && (talker.packing != Packing::Am824
                        || talker.labels == sink.labels
                        || sink.up_to)
            }
            _ => false,
        }
    }

    /// The bits an up-to format's adaptations change: the up-to flag and
    /// the channels in AAF, the up-to flag, quadlets and labels in IEC
    /// 61883-6.
    fn adaptable_bits(self) -> u64 {
        match self.kind() {
            FormatKind::Aaf(_) => 0x0080_0000_0000_0000 | (0x3ff << 22),
            FormatKind::Iec61883_6(_) => (0xff << 32) | (0x20 << 24) | 0x00ff_ffff,
            _ => 0,
        }
    }

    /// Whether a stream may be set to `set` where `self` is one of its
    /// formats: `self` itself, or, `self` being an up-to format, `self`
    /// with as many channels or fewer, the up-to flag set or not, as a
    /// controller adapts it to a talker (IEEE 1722.1-2021, 7.3.3).
    pub fn admits(self, set: StreamFormat) -> bool {
        if self == set {
            return true;
        }
        let mask = self.adaptable_bits();
        if mask == 0 || self.0 & !mask != set.0 & !mask {
            return false;
        }
        let quadlets = |labels: [u8; 4]| labels.iter().map(|&count| u16::from(count)).sum::<u16>();
        match (self.kind(), set.kind()) {
            (FormatKind::Aaf(entry), FormatKind::Aaf(adapted)) => {
                entry.up_to && (1..=entry.channels).contains(&adapted.channels)
            }
            (FormatKind::Iec61883_6(entry), FormatKind::Iec61883_6(adapted)) => {
                entry.up_to
                    && (1..=entry.dbs).contains(&adapted.dbs)
                    && entry
                        .labels
                        .iter()
                        .zip(adapted.labels)
                        .all(|(&most, count)| count <= most)
                    // Labels that fill the entry's blocks fill the adapted ones.
                    && (quadlets(entry.labels) != u16::from(entry.dbs)
                        || quadlets(adapted.labels) == u16::from(adapted.dbs))
            }
            _ => false,
        }
    }

    /// `self` adapted as `like` is: its channels and up-to flag, and in IEC
    /// 61883-6 its quadlets and labels, the rest `self`'s.
    pub fn adapted(self, like: StreamFormat) -> StreamFormat {
        let mask = self.adaptable_bits();
        StreamFormat(self.0 & !mask | like.0 & mask)
    }
}

/// How a talker's stream fits a listener's stream input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fit {
    /// The input's current format is the talker's.
    Matches,
    /// The input supports the talker's format but is set to another.
    InputMustChange,
    /// The input does not support the talker's format.
    Incompatible,
}

/// How a talker's current format fits a stream input with `current`
/// format and `supported` formats.
pub fn fit(
    talker: StreamFormat,
    current: StreamFormat,
    supported: impl IntoIterator<Item = StreamFormat>,
) -> Fit {
    if talker.suits(current) {
        Fit::Matches
    } else if supported.into_iter().any(|format| talker.suits(format)) {
        Fit::InputMustChange
    } else {
        Fit::Incompatible
    }
}

/// The rate an AAF nsr code stands for (IEEE 1722-2016, Table 11).
pub fn nsr_hertz(nsr: u8) -> Option<u32> {
    Some(match nsr {
        1 => 8_000,
        2 => 16_000,
        3 => 32_000,
        4 => 44_100,
        5 => 48_000,
        6 => 88_200,
        7 => 96_000,
        8 => 176_400,
        9 => 192_000,
        10 => 24_000,
        _ => return None,
    })
}

/// The rate an IEC 61883-6 SFC code stands for.
pub fn sfc_hertz(sfc: u8) -> Option<u32> {
    Some(match sfc {
        0 => 32_000,
        1 => 44_100,
        2 => 48_000,
        3 => 88_200,
        4 => 96_000,
        5 => 176_400,
        6 => 192_000,
        _ => return None,
    })
}

/// "48 kHz", "44.1 kHz".
struct Rate(u32);

impl fmt::Display for Rate {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0 < 1000 {
            write!(formatter, "{} Hz", self.0)
        } else if self.0.is_multiple_of(1000) {
            write!(formatter, "{} kHz", self.0 / 1000)
        } else {
            write!(formatter, "{}.{} kHz", self.0 / 1000, self.0 % 1000 / 100)
        }
    }
}

impl fmt::Display for StreamFormat {
    /// A short description, such as "AAF 48 kHz, 8 ch, 32-bit (24 used)".
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let rate = self.sample_rate().map(Rate);
        match self.kind() {
            FormatKind::Aaf(aaf) => {
                formatter.write_str("AAF ")?;
                if let Some(rate) = rate {
                    write!(formatter, "{rate}, ")?;
                }
                write!(formatter, "{} ch", aaf.channels)?;
                if aaf.up_to {
                    formatter.write_str(" or fewer")?;
                }
                let size = match aaf.sample_format {
                    1 => Some((32, true)),
                    2 => Some((32, false)),
                    3 => Some((24, false)),
                    4 => Some((16, false)),
                    _ => None,
                };
                match size {
                    Some((bits, true)) => write!(formatter, ", {bits}-bit float")?,
                    Some((bits, false))
                        if aaf.bit_depth != 0 && u32::from(aaf.bit_depth) < bits =>
                    {
                        write!(formatter, ", {bits}-bit ({} used)", aaf.bit_depth)?
                    }
                    Some((bits, false)) => write!(formatter, ", {bits}-bit")?,
                    None => write!(formatter, ", sample format {}", aaf.sample_format)?,
                }
                // Milan's formats send a frame each class A interval, 8000
                // a second; one with clearly fewer, as class B's 4000, says
                // how many samples a frame holds.
                match self.sample_rate() {
                    Some(rate)
                        if aaf.samples_per_frame > 0
                            && rate / u32::from(aaf.samples_per_frame) < 6000 =>
                    {
                        write!(formatter, ", {} samples a frame", aaf.samples_per_frame)
                    }
                    _ => Ok(()),
                }
            }
            FormatKind::Iec61883_6(iec) => {
                let packing = match iec.packing {
                    Packing::Am824 => "AM824",
                    Packing::Fixed32 => "IEC 61883-6 32-bit",
                    Packing::Float32 => "IEC 61883-6 float",
                    Packing::Other(_) => "IEC 61883-6",
                };
                write!(formatter, "{packing} ")?;
                if let Some(rate) = rate {
                    write!(formatter, "{rate}, ")?;
                }
                write!(formatter, "{} ch", iec.dbs)?;
                if iec.up_to {
                    formatter.write_str(" or fewer")?;
                }
                // Non-blocking and asynchronous are what AVB streams use;
                // say so only when a format differs.
                if iec.blocking {
                    formatter.write_str(", blocking")?;
                }
                if iec.synchronous {
                    formatter.write_str(", synchronous")?;
                }
                Ok(())
            }
            FormatKind::Crf(crf) => {
                formatter.write_str("CRF ")?;
                let (kind, event) = match crf.crf_type {
                    1 => ("audio", "sample"),
                    2 => ("video frame", "frame"),
                    3 => ("video line", "line"),
                    4 => ("machine cycle", "cycle"),
                    _ => ("clock", "event"),
                };
                write!(formatter, "{kind} {}", Rate(crf.base_frequency))?;
                // The pull multiplies the base frequency (IEEE 1722-2016,
                // Table 27).
                match crf.pull {
                    0 => {}
                    1 => formatter.write_str(" × 1/1.001")?,
                    2 => formatter.write_str(" × 1.001")?,
                    3 => formatter.write_str(" × 24/25")?,
                    4 => formatter.write_str(" × 25/24")?,
                    5 => formatter.write_str(" × 1/8")?,
                    pull => write!(formatter, ", pull {pull}")?,
                }
                match crf.timestamp_interval {
                    1 => write!(formatter, ", every {event}"),
                    interval => write!(formatter, ", every {interval} {event}s"),
                }
            }
            // "MJPEG 1920×1080 progressive".
            FormatKind::Cvf(Cvf::Mjpeg(jpeg)) => {
                formatter.write_str("MJPEG")?;
                if jpeg.width > 0 && jpeg.height > 0 {
                    write!(formatter, " {}×{}", jpeg.width, jpeg.height)?;
                }
                formatter.write_str(if jpeg.progressive {
                    " progressive"
                } else {
                    " interlaced"
                })
            }
            FormatKind::Cvf(Cvf::H264) => formatter.write_str("H.264"),
            FormatKind::Vendor => write!(formatter, "vendor format 0x{:016x}", self.0),
            FormatKind::Other {
                subtype: subtype::RVF,
            } => self.raw_video(formatter),
            FormatKind::Other { subtype } => {
                write!(
                    formatter,
                    "subtype 0x{subtype:02x} format 0x{:016x}",
                    self.0
                )
            }
        }
    }
}

impl StreamFormat {
    /// Raw video written out (I.2.9), as "Raw video 320×240 progressive,
    /// 4:2:2 8-bit BT.709, 30 fps", leaving out what a code does not name.
    fn raw_video(self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let width = u16::from_be_bytes([self.octet(4), self.octet(5)]);
        let height = u16::from_be_bytes([self.octet(6), self.octet(7)]);
        formatter.write_str("Raw video")?;
        if width > 0 && height > 0 {
            write!(formatter, " {width}×{height}")?;
        }
        let flags = self.octet(1);
        formatter.write_str(if flags & 0x10 != 0 {
            " interlaced"
        } else {
            " progressive"
        })?;
        // Tables 41, 40 and 43 of IEEE 1722-2016.
        let sampling = match self.octet(2) & 0x0f {
            0x0 => "mono",
            0x1 => "4:1:1",
            0x2 => "4:2:0",
            0x3 => "4:2:2",
            0x4 => "4:4:4",
            0x6 => "4:2:2:4",
            0x7 => "4:4:4:4",
            0x8..=0xb => "Bayer",
            _ => "",
        };
        if !sampling.is_empty() {
            write!(formatter, ", {sampling}")?;
        }
        match self.octet(2) >> 4 {
            0x1 => formatter.write_str(" 8-bit")?,
            0x2 => formatter.write_str(" 10-bit")?,
            0x3 => formatter.write_str(" 12-bit")?,
            0x4 => formatter.write_str(" 16-bit")?,
            _ => {}
        }
        let colorspace = match flags & 0x0f {
            0x1 => "YCbCr",
            0x2 => "sRGB",
            0x3 => "YCgCo",
            0x4 => "gray",
            0x5 => "XYZ",
            0x6 => "YCM",
            0x7 => "BT.601",
            0x8 => "BT.709",
            0x9 => "BT.2020",
            _ => "",
        };
        if !colorspace.is_empty() {
            write!(formatter, " {colorspace}")?;
        }
        // Table 42: frames a second by code.
        let rate = match self.octet(3) {
            0x01 => 1,
            0x02 => 2,
            0x03 => 5,
            0x10 => 10,
            0x11 => 15,
            0x12 => 20,
            0x13 => 24,
            0x14 => 25,
            0x15 => 30,
            0x16 => 48,
            0x17 => 50,
            0x18 => 60,
            0x19 => 72,
            0x1a => 85,
            0x30 => 100,
            0x31 => 120,
            0x32 => 150,
            0x33 => 200,
            0x34 => 240,
            0x35 => 300,
            _ => return Ok(()),
        };
        if flags & 0x20 != 0 {
            let pulled = f64::from(rate) * 1000.0 / 1001.0;
            write!(formatter, ", {pulled:.2} fps")
        } else {
            write!(formatter, ", {rate} fps")
        }
    }
}

impl fmt::Debug for StreamFormat {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "StreamFormat(0x{:016x})", self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_compare_but_for_their_rate() {
        // AAF, 8 channels of 32-bit, at 48 and 96 kHz: 6 and 12 samples.
        let aaf_48 = StreamFormat(0x0205_0220_0200_6000);
        let aaf_96 = StreamFormat(0x0207_0220_0200_c000);
        let aaf_24_in_32 = StreamFormat(0x0205_0218_0200_6000);
        assert!(aaf_48.same_but_rate(aaf_96));
        assert!(!aaf_48.same_but_rate(aaf_24_in_32));
        // Nor do half the frames, SR class B's 12 samples at 48 kHz, pass
        // for class A's 12 at 96 kHz, but class B's 24 there do.
        let class_b_48 = StreamFormat(0x0205_0220_0200_c000);
        let class_b_96 = StreamFormat(0x0207_0220_0201_8000);
        assert!(!class_b_48.same_but_rate(aaf_96));
        assert!(class_b_48.same_but_rate(class_b_96));
        assert!(class_b_48.is_class_b() && class_b_96.is_class_b());
        assert!(!aaf_48.is_class_b() && !aaf_96.is_class_b());
        // AM824, 8 channels, at 48 and 96 kHz.
        let am824_48 = StreamFormat(0x00a0_0208_4000_0800);
        let am824_96 = StreamFormat(0x00a0_0408_4000_0800);
        assert!(am824_48.same_but_rate(am824_96));
        assert!(!am824_48.same_but_rate(aaf_48));
        // At other channels, too: 16 channels at 48 kHz, 8 at 96.
        let aaf_48_16 = StreamFormat(0x0205_0220_0400_6000);
        assert!(!aaf_48_16.same_but_rate(aaf_96));
        assert!(aaf_48_16.same_but_rate_and_channels(aaf_96));
        assert!(!aaf_48_16.same_but_rate_and_channels(class_b_96));
        assert!(!aaf_48_16.same_but_rate_and_channels(aaf_24_in_32));
        let am824_96_2 = StreamFormat(0x00a0_0402_4000_0200);
        assert!(am824_48.same_but_rate_and_channels(am824_96_2));
        assert!(!am824_48.same_but_rate_and_channels(aaf_96));
    }

    #[test]
    fn bandwidth_follows_the_frames_on_the_wire() {
        // AAF 48 kHz, 8 channels of 32 bits, 6 samples a frame: 216 octets
        // of payload 8000 times a second.
        assert_eq!(
            StreamFormat(0x0205_0220_0200_6000).wire_bandwidth(),
            Some((216 + 43) * 8 * 8000)
        );
        // AM824 48 kHz, 8 channels: 6 data blocks of 8 quadlets.
        assert_eq!(
            StreamFormat(0x00a0_0208_4000_0800).wire_bandwidth(),
            Some((24 + 8 + 192 + 43) * 8 * 8000)
        );
        // CRF 48 kHz, one timestamp each 96 samples: 500 frames a second, each of the least size.
        assert_eq!(
            StreamFormat(0x0410_6001_0000_bb80).wire_bandwidth(),
            Some((68 + 21) * 8 * 500)
        );
        assert_eq!(StreamFormat(0x8000_0000_0000_0000).wire_bandwidth(), None);
    }

    #[test]
    fn decodes_aaf_from_a_milan_endpoint() {
        let format = StreamFormat(0x0205_0218_0200_6000);
        let FormatKind::Aaf(aaf) = format.kind() else {
            panic!("{format:?}");
        };
        assert_eq!((aaf.nsr, aaf.sample_format, aaf.bit_depth), (5, 2, 24));
        assert_eq!((aaf.channels, aaf.samples_per_frame), (8, 6));
        assert_eq!(format.sample_rate(), Some(48_000));
        assert_eq!(format.to_string(), "AAF 48 kHz, 8 ch, 32-bit (24 used)");
        // A frame each class B interval, twice the samples, says so.
        assert_eq!(
            StreamFormat(0x0205_0220_0200_c000).to_string(),
            "AAF 48 kHz, 8 ch, 32-bit, 12 samples a frame"
        );
        assert_eq!(
            StreamFormat(0x0209_0218_0201_8000).to_string(),
            "AAF 192 kHz, 8 ch, 32-bit (24 used)"
        );
    }

    #[test]
    fn decodes_am824_from_macos() {
        let format = StreamFormat(0x00a0_0608_4000_0800);
        let FormatKind::Iec61883_6(iec) = format.kind() else {
            panic!("{format:?}");
        };
        assert_eq!(iec.packing, Packing::Am824);
        assert_eq!((iec.sfc, iec.dbs), (6, 8));
        assert!(iec.non_blocking && !iec.blocking);
        assert_eq!(iec.labels, [0, 8, 0, 0]);
        assert_eq!(format.to_string(), "AM824 192 kHz, 8 ch");
        // The same with the synchronous flag set reads apart.
        assert_eq!(
            StreamFormat(0x00a0_0608_5000_0800).to_string(),
            "AM824 192 kHz, 8 ch, synchronous"
        );
    }

    #[test]
    fn decodes_crf() {
        let format = StreamFormat(0x0410_6001_0000_bb80);
        let FormatKind::Crf(crf) = format.kind() else {
            panic!("{format:?}");
        };
        assert_eq!(
            (crf.crf_type, crf.timestamp_interval, crf.timestamps_per_pdu),
            (1, 96, 1)
        );
        assert_eq!(crf.base_frequency, 48_000);
        assert!(format.is_clock());
        assert_eq!(format.to_string(), "CRF audio 48 kHz, every 96 samples");
        // Video frame clocks run below a kilohertz, some pulled.
        assert_eq!(
            StreamFormat(0x0420_0101_0000_0018).to_string(),
            "CRF video frame 24 Hz, every frame"
        );
        assert_eq!(
            StreamFormat(0x0420_0101_2000_0018).to_string(),
            "CRF video frame 24 Hz × 1/1.001, every frame"
        );
    }

    #[test]
    fn decodes_compressed_video() {
        // esp-cam's two formats: 4:2:0 MJPEG at 1080p, and H.264.
        let mjpeg = StreamFormat(0x0302_0080_0001_f087);
        assert_eq!(
            mjpeg.kind(),
            FormatKind::Cvf(Cvf::Mjpeg(Mjpeg {
                jpeg_type: 1,
                width: 1920,
                height: 1080,
                progressive: true,
            }))
        );
        assert_eq!(mjpeg.to_string(), "MJPEG 1920×1080 progressive");
        let h264 = StreamFormat(0x0302_0100_0000_0000);
        assert_eq!(h264.kind(), FormatKind::Cvf(Cvf::H264));
        assert_eq!(h264.to_string(), "H.264");
        // Interlaced 4:2:2, the largest size, and no size.
        assert_eq!(
            StreamFormat(0x0302_0000_0000_5a48).to_string(),
            "MJPEG 720×576 interlaced"
        );
        assert_eq!(
            StreamFormat(0x0302_0080_0001_ffff).to_string(),
            "MJPEG 2040×2040 progressive"
        );
        assert_eq!(
            StreamFormat(0x0302_0080_0000_0000).to_string(),
            "MJPEG progressive"
        );
        // JPEG 2000, and a format and a format subtype 1722 reserves, are
        // left as they are.
        for other in [
            0x0302_0280_0000_0000,
            0x0301_0000_0000_0000,
            0x0302_0300_0000_0000,
        ] {
            assert_eq!(
                StreamFormat(other).kind(),
                FormatKind::Other { subtype: 0x03 }
            );
        }
        assert_eq!(
            StreamFormat(0x0302_0280_0000_0000).to_string(),
            "subtype 0x03 format 0x0302028000000000"
        );
        // A vendor's format is its own, whatever its subtype bits.
        assert_eq!(
            StreamFormat(0x8302_0100_0000_0000).kind(),
            FormatKind::Vendor
        );
        // Raw video: Basic Video's, an ESP32-P4 camera's, and one at
        // 29.97 frames a second that names no sampling or colour space.
        assert_eq!(
            StreamFormat(0x0708_1315_0140_00f0).to_string(),
            "Raw video 320×240 progressive, 4:2:2 8-bit BT.709, 30 fps"
        );
        assert_eq!(
            StreamFormat(0x0701_1215_0140_00f0).to_string(),
            "Raw video 320×240 progressive, 4:2:0 8-bit YCbCr, 30 fps"
        );
        assert_eq!(
            StreamFormat(0x0730_0f15_0780_0438).to_string(),
            "Raw video 1920×1080 interlaced, 29.97 fps"
        );
    }

    #[test]
    fn video_is_told_apart_and_suits_only_itself() {
        let mjpeg = StreamFormat(0x0302_0080_0001_f087);
        let mjpeg_422 = StreamFormat(0x0302_0080_0000_f087);
        let mjpeg_720p = StreamFormat(0x0302_0080_0001_a05a);
        let h264 = StreamFormat(0x0302_0100_0000_0000);
        let jpeg2000 = StreamFormat(0x0302_0280_0000_0000);
        // SDI and raw video, by their subtypes alone.
        let sdi = StreamFormat(0x0600_0000_0000_0000);
        let raw = StreamFormat(0x0700_0000_0000_0000);
        for video in [mjpeg, h264, jpeg2000, sdi, raw] {
            assert!(video.is_video(), "{video:?}");
            assert!(!video.is_clock() && video.is_class_b(), "{video:?}");
            assert_eq!(video.sample_rate(), None, "{video:?}");
            assert_eq!(video.channels(), None, "{video:?}");
            assert_eq!(video.wire_bandwidth(), None, "{video:?}");
        }
        for other in [
            StreamFormat(0x0205_0220_0200_6000),
            StreamFormat(0x00a0_0208_4000_0800),
            StreamFormat(0x0410_6001_0000_bb80),
            StreamFormat(0x8302_0100_0000_0000),
            StreamFormat(0x0500_0000_0000_0000),
        ] {
            assert!(!other.is_video(), "{other:?}");
        }
        // Only the very same format suits, admits or fits.
        assert!(mjpeg.suits(mjpeg));
        assert!(!mjpeg.suits(mjpeg_720p), "another size");
        assert!(!mjpeg.suits(mjpeg_422), "another sampling");
        assert!(!h264.suits(mjpeg));
        assert!(mjpeg.admits(mjpeg) && !mjpeg.admits(mjpeg_720p));
        assert_eq!(mjpeg.adapted(mjpeg_720p), mjpeg);
        assert!(!mjpeg.same_but_rate(mjpeg_720p));
        assert!(!mjpeg.same_but_rate_and_channels(mjpeg_720p));
        assert_eq!(fit(h264, h264, [h264]), Fit::Matches);
        assert_eq!(fit(h264, mjpeg, [mjpeg, h264]), Fit::InputMustChange);
        assert_eq!(fit(mjpeg_720p, mjpeg, [mjpeg, h264]), Fit::Incompatible);
    }

    #[test]
    fn fits_by_format_and_channels() {
        let eight = StreamFormat(0x0205_0220_0200_6000);
        let two = StreamFormat(0x0205_0220_0080_6000);
        let eight_up_to = StreamFormat(eight.0 | 0x0080_0000_0000_0000);
        let other_rate = StreamFormat(0x0207_0220_0200_c000);
        let clock = StreamFormat(0x0410_6001_0000_bb80);
        assert_eq!(fit(eight, eight, []), Fit::Matches);
        assert_eq!(fit(two, eight_up_to, []), Fit::Matches);
        assert_eq!(fit(two, eight, [two]), Fit::InputMustChange);
        assert_eq!(fit(eight, two, []), Fit::Incompatible);
        assert_eq!(fit(other_rate, eight, [eight, two]), Fit::Incompatible);
        assert_eq!(fit(clock, eight, [eight]), Fit::Incompatible);
    }

    #[test]
    fn an_up_to_format_admits_its_adaptations() {
        // AAF, 32-bit at 48 kHz, up to 8 channels.
        let aaf_up_to = StreamFormat(0x0285_0220_0200_6000);
        let aaf_eight = StreamFormat(0x0205_0220_0200_6000);
        let aaf_two = StreamFormat(0x0205_0220_0080_6000);
        assert!(aaf_up_to.admits(aaf_eight));
        assert!(aaf_up_to.admits(aaf_two));
        assert!(aaf_up_to.admits(StreamFormat(aaf_two.0 | 0x0080_0000_0000_0000)));
        assert!(
            !aaf_up_to.admits(StreamFormat(0x0205_0220_0000_6000)),
            "no channels"
        );
        assert!(
            !aaf_up_to.admits(StreamFormat(0x0205_0220_0400_6000)),
            "16 channels"
        );
        assert!(
            !aaf_up_to.admits(StreamFormat(0x0207_0220_0200_c000)),
            "96 kHz"
        );
        assert!(
            !aaf_up_to.admits(StreamFormat(0x0205_0218_0200_6000)),
            "24 bits"
        );
        assert!(
            !aaf_eight.admits(aaf_two),
            "an exact format admits itself alone"
        );

        // AM824 at 48 kHz, non-blocking, up to 8 multi-bit linear audio
        // quadlets, as MOTU's endpoints declare it, and the exact form.
        let am824_up_to = StreamFormat(0x00a0_0208_6000_0800);
        let am824_eight = StreamFormat(0x00a0_0208_4000_0800);
        let am824_two = StreamFormat(0x00a0_0202_4000_0200);
        assert!(am824_up_to.admits(am824_eight));
        assert!(am824_up_to.admits(am824_two));
        assert!(
            !am824_up_to.admits(StreamFormat(0x00a0_0608_4000_0800)),
            "192 kHz"
        );
        assert!(
            !am824_up_to.admits(StreamFormat(0x00a0_0208_8000_0800)),
            "blocking"
        );
        assert!(
            !am824_up_to.admits(StreamFormat(0x00a0_0202_4000_0800)),
            "8 labels in 2"
        );
        assert!(
            !am824_up_to.admits(StreamFormat(0x00a0_0209_4000_0900)),
            "9 quadlets"
        );
        assert!(!am824_eight.admits(am824_two));

        // At another rate, the same adaptation.
        assert_eq!(
            StreamFormat(0x00a0_0608_6000_0800).adapted(am824_two),
            StreamFormat(0x00a0_0602_4000_0200)
        );
        assert_eq!(
            StreamFormat(0x0289_0220_0201_8000).adapted(aaf_two),
            StreamFormat(0x0209_0220_0081_8000)
        );
    }
}
