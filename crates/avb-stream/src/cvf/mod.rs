//! IEEE 1722-2016's Compressed Video Format: the frames a video talker
//! sends (8), H.264 (8.5) and MJPEG (8.4) by their RTP payload formats,
//! and what their stream formats say of them (Annex I, as
//! [`FormatKind::Cvf`] decodes them).
//!
//! [`h264`] and [`jpeg`] put pictures back together from the frames'
//! payloads, and pack them for a talker. On Linux and macOS, `receive`
//! takes a stream's frames from the port, picture by picture, each with
//! the moment it is due, for a player to decode and show.

pub mod h264;
pub mod jpeg;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod receive;

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use atdecc::stream_format::{Cvf, FormatKind, StreamFormat};

/// The AVTP subtype of compressed video.
pub const SUBTYPE: u8 = 0x03;

/// The format field of an RFC payload type, the only one 1722-2016 gives.
const FORMAT_RFC: u8 = 0x02;

/// Format subtypes (8.4.2).
const MJPEG: u8 = 0x00;
const H264: u8 = 0x01;

/// Octets of the stream header, through `packet_info`.
const HEADER: usize = 24;

/// Octets of H.264's `h264_timestamp`, at the payload's start.
const H264_HEADER: usize = 4;

/// The rate of H.264's `h264_timestamp`, RFC 6184's 90 kHz clock.
pub const H264_CLOCK_HERTZ: u32 = 90_000;

/// The most octets a picture put back together may take.
pub(crate) const MAX_PICTURE: usize = 4 << 20;

/// The Ethernet type of AVTP, and of a VLAN tag.
const ETHERTYPE_AVTP: u16 = 0x22f0;
const ETHERTYPE_VLAN: u16 = 0x8100;

/// How a video stream is coded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Codec {
    /// H.264, RFC 6184.
    H264,
    /// Motion JPEG, RFC 2435.
    Mjpeg,
}

impl Codec {
    fn subtype(self) -> u8 {
        match self {
            Codec::H264 => H264,
            Codec::Mjpeg => MJPEG,
        }
    }

    fn of(subtype: u8) -> Option<Self> {
        match subtype {
            H264 => Some(Codec::H264),
            MJPEG => Some(Codec::Mjpeg),
            _ => None,
        }
    }
}

/// What a video stream format says: its codec, and for MJPEG, which
/// carries them, its pictures' size and scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VideoFormat {
    pub codec: Codec,
    /// Width and height in pixels, as MJPEG's format gives them in
    /// blocks of eight. H.264's say none: its pictures carry their size.
    pub size: Option<(u32, u32)>,
    /// MJPEG's pictures are whole frames, not fields.
    pub progressive: bool,
}

/// The video a stream format describes, where it is compressed video of
/// an RFC payload format read here: H.264 or MJPEG.
pub fn video_format(format: StreamFormat) -> Option<VideoFormat> {
    match format.kind() {
        FormatKind::Cvf(Cvf::H264) => Some(VideoFormat {
            codec: Codec::H264,
            size: None,
            progressive: true,
        }),
        FormatKind::Cvf(Cvf::Mjpeg(jpeg)) => Some(VideoFormat {
            codec: Codec::Mjpeg,
            size: (jpeg.width > 0 && jpeg.height > 0)
                .then(|| (u32::from(jpeg.width), u32::from(jpeg.height))),
            progressive: jpeg.progressive,
        }),
        _ => None,
    }
}

/// The stream format of H.264 video.
pub fn h264_format() -> StreamFormat {
    StreamFormat(u64::from_be_bytes([
        SUBTYPE, FORMAT_RFC, H264, 0, 0, 0, 0, 0,
    ]))
}

/// The stream format of progressive MJPEG of RFC 2435's `kind` (0 for
/// 4:2:2, 1 for 4:2:0) at `width` by `height` pixels, each a multiple
/// of eight up to 2040; [`try_mjpeg_format`] refuses other sizes.
pub fn mjpeg_format(kind: u8, width: u32, height: u32) -> StreamFormat {
    let blocks = |pixels: u32| u8::try_from(pixels / 8).unwrap_or(u8::MAX);
    StreamFormat(u64::from_be_bytes([
        SUBTYPE,
        FORMAT_RFC,
        MJPEG,
        0x80,
        0,
        kind,
        blocks(width),
        blocks(height),
    ]))
}

/// As [`mjpeg_format`], or none where RFC 2435 cannot carry the type or size.
pub fn try_mjpeg_format(kind: u8, width: u32, height: u32) -> Option<StreamFormat> {
    let carried = |pixels: u32| pixels > 0 && pixels <= 2040 && pixels.is_multiple_of(8);
    (kind <= 1 && carried(width) && carried(height)).then(|| mjpeg_format(kind, width, height))
}

/// RFC 6184's 90 kHz `h264_timestamp` of a picture captured at `nanoseconds` on any clock.
pub fn h264_timestamp(nanoseconds: u64) -> u32 {
    (u128::from(nanoseconds) * u128::from(H264_CLOCK_HERTZ) / 1_000_000_000) as u32
}

/// Whether a talker sets `tv` and the presentation time in the frame carrying `payload`: MJPEG's last frame of a picture, and each H.264 frame that ends a NAL unit (IEEE 1722-2016 §8.4.2.2, §8.5.2.2).
pub fn carries_time(codec: Codec, payload: &[u8], marker: bool) -> bool {
    match codec {
        Codec::Mjpeg => marker,
        Codec::H264 => h264::ends_nal_unit(payload),
    }
}

/// A compressed video frame's header and payload, as read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pdu<'a> {
    pub stream_id: u64,
    pub sequence: u8,
    /// `avtp_timestamp`, where `tv` says it is valid: the low 32 bits of
    /// gPTP time in nanoseconds at which the picture is due.
    pub timestamp: Option<u32>,
    /// H.264's `h264_timestamp`, where `ptv` says it is valid: RFC 6184's
    /// 90 kHz timestamp, the same in each frame of a picture.
    pub h264_timestamp: Option<u32>,
    pub codec: Codec,
    /// The `M` bit: the last frame of a picture.
    pub marker: bool,
    /// The RFC payload, after H.264's timestamp.
    pub payload: &'a [u8],
}

/// The AVTP data unit of an Ethernet frame, after its header and any
/// VLAN tag, where it is AVTP.
pub fn avtpdu(frame: &[u8]) -> Option<&[u8]> {
    let ethertype = |at: usize| Some(u16::from_be_bytes(frame.get(at..at + 2)?.try_into().ok()?));
    match ethertype(12)? {
        ETHERTYPE_AVTP => frame.get(14..),
        ETHERTYPE_VLAN if ethertype(16)? == ETHERTYPE_AVTP => frame.get(18..),
        _ => None,
    }
}

/// Reads a compressed video data unit: version 0, a stream ID, an RFC
/// payload format read here, and as long as it says.
pub fn parse(avtpdu: &[u8]) -> Option<Pdu<'_>> {
    if avtpdu.len() < HEADER || avtpdu[0] != SUBTYPE {
        return None;
    }
    let flags = avtpdu[1];
    // sv set, version 0.
    if flags & 0x80 == 0 || flags & 0x70 != 0 {
        return None;
    }
    if avtpdu[16] != FORMAT_RFC {
        return None;
    }
    let codec = Codec::of(avtpdu[17])?;
    let length = usize::from(u16::from_be_bytes([avtpdu[20], avtpdu[21]]));
    let data = avtpdu.get(HEADER..HEADER + length)?;
    let info = avtpdu[22];
    let word = |at: usize| u32::from_be_bytes([data[at], data[at + 1], data[at + 2], data[at + 3]]);
    let (h264_timestamp, payload) = match codec {
        Codec::H264 => {
            if data.len() < H264_HEADER {
                return None;
            }
            ((info & 0x20 != 0).then(|| word(0)), &data[H264_HEADER..])
        }
        Codec::Mjpeg => (None, data),
    };
    Some(Pdu {
        stream_id: u64::from_be_bytes(avtpdu[4..12].try_into().ok()?),
        sequence: avtpdu[2],
        timestamp: (flags & 0x01 != 0)
            .then(|| u32::from_be_bytes(avtpdu[12..16].try_into().unwrap_or_default())),
        h264_timestamp,
        codec,
        marker: info & 0x10 != 0,
        payload,
    })
}

/// Writes a compressed video data unit to `out`: what a talker sends,
/// and what tests read back.
pub fn build(out: &mut Vec<u8>, pdu: &Pdu<'_>) {
    out.clear();
    let h264 = pdu.codec == Codec::H264;
    let length = pdu.payload.len() + if h264 { H264_HEADER } else { 0 };
    out.push(SUBTYPE);
    out.push(0x80 | u8::from(pdu.timestamp.is_some()));
    out.push(pdu.sequence);
    out.push(0);
    out.extend_from_slice(&pdu.stream_id.to_be_bytes());
    out.extend_from_slice(&pdu.timestamp.unwrap_or(0).to_be_bytes());
    out.push(FORMAT_RFC);
    out.push(pdu.codec.subtype());
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(&u16::try_from(length).unwrap_or(u16::MAX).to_be_bytes());
    let ptv = if pdu.h264_timestamp.is_some() {
        0x20
    } else {
        0
    };
    out.push(ptv | if pdu.marker { 0x10 } else { 0 });
    out.push(0);
    if h264 {
        out.extend_from_slice(&pdu.h264_timestamp.unwrap_or(0).to_be_bytes());
    }
    out.extend_from_slice(pdu.payload);
}

/// A picture as it came, coded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Coded {
    pub codec: Codec,
    /// H.264's access unit in Annex B, or a whole JPEG.
    pub data: Vec<u8>,
    /// It needs no picture before it to decode.
    pub key: bool,
    /// When it is due on this computer's clock, by its presentation time
    /// on gPTP's; none where gPTP time is not kept here, when it shows as
    /// it comes.
    pub at: Option<Instant>,
}

/// How a stream received comes, counted from when it started.
#[derive(Debug, Default)]
pub struct Counts {
    /// Frames of the stream received.
    pub frames: AtomicU64,
    /// Frames missing, by their sequence numbers.
    pub lost: AtomicU64,
    /// Pictures put back together and handed on.
    pub pictures: AtomicU64,
    /// Pictures left out: they lost a frame, or followed one that did.
    pub dropped: AtomicU64,
    /// Pictures that came whole after they were due.
    pub late: AtomicU64,
    /// Pictures the player had no room for.
    pub skipped: AtomicU64,
}

impl Counts {
    /// Frames, lost, pictures, dropped, late and skipped, as they are now.
    pub fn read(&self) -> [u64; 6] {
        [
            &self.frames,
            &self.lost,
            &self.pictures,
            &self.dropped,
            &self.late,
            &self.skipped,
        ]
        .map(|count| count.load(Ordering::Relaxed))
    }
}

/// Where a 32-bit gPTP timestamp falls: the 64-bit time nearest `now`
/// whose low 32 bits are `timestamp`, as AVTP's timestamps wrap every 4.3
/// seconds.
pub fn unwrap_timestamp(timestamp: u32, now: i64) -> i64 {
    let low = now as u32;
    let ahead = i64::from(timestamp.wrapping_sub(low) as i32);
    now + ahead
}

#[cfg(test)]
mod tests {
    use super::*;

    /// esp-cam's two formats, as esp-devices encodes them.
    #[test]
    fn esp_cams_formats_are_read() {
        let h264 = StreamFormat(0x0302_0100_0000_0000);
        assert_eq!(h264, h264_format());
        assert_eq!(
            video_format(h264),
            Some(VideoFormat {
                codec: Codec::H264,
                size: None,
                progressive: true
            })
        );
        let mjpeg = StreamFormat(0x0302_0080_0001_f087);
        assert_eq!(mjpeg, mjpeg_format(1, 1920, 1080));
        assert_eq!(try_mjpeg_format(1, 1920, 1080), Some(mjpeg));
        // 2160p, a size off the 8-pixel grid and type 64 are none RFC 2435 carries.
        assert_eq!(try_mjpeg_format(1, 3840, 2160), None);
        assert_eq!(try_mjpeg_format(1, 1366, 768), None);
        assert_eq!(try_mjpeg_format(64, 1280, 720), None);
        assert_eq!(
            video_format(mjpeg),
            Some(VideoFormat {
                codec: Codec::Mjpeg,
                size: Some((1920, 1080)),
                progressive: true
            })
        );
        // Audio, JPEG 2000 and a vendor's format are not video read here.
        assert_eq!(video_format(StreamFormat(0x0205_0220_0080_6000)), None);
        assert_eq!(video_format(StreamFormat(0x0302_0280_0000_0000)), None);
        assert_eq!(video_format(StreamFormat(0x8302_0100_0000_0000)), None);
    }

    #[test]
    fn a_unit_reads_back_as_written() {
        let payload = [0x65, 1, 2, 3];
        let pdu = Pdu {
            stream_id: 0x8c1f_6436_c180_0000,
            sequence: 9,
            timestamp: Some(0x1234_5678),
            h264_timestamp: Some(0x1234_9999),
            codec: Codec::H264,
            marker: true,
            payload: &payload,
        };
        let mut out = Vec::new();
        build(&mut out, &pdu);
        assert_eq!(out.len(), 24 + 4 + payload.len());
        assert_eq!(out[22], 0x30);
        assert_eq!(parse(&out), Some(pdu.clone()));
        // In a frame, tagged or not.
        let mut frame = vec![0u8; 12];
        frame.extend_from_slice(&[0x81, 0x00, 0x40, 0x02, 0x22, 0xf0]);
        frame.extend_from_slice(&out);
        assert_eq!(avtpdu(&frame).and_then(parse), Some(pdu.clone()));
        // A JPEG unit has no H.264 timestamp, and here no marker.
        let jpeg = Pdu {
            codec: Codec::Mjpeg,
            h264_timestamp: None,
            marker: false,
            timestamp: None,
            ..pdu
        };
        build(&mut out, &jpeg);
        assert_eq!(out.len(), 24 + payload.len());
        assert_eq!(parse(&out), Some(jpeg));
        // Shorter than it says.
        out.pop();
        assert_eq!(parse(&out), None);
    }

    #[test]
    fn only_frames_that_end_a_picture_or_nal_unit_carry_time() {
        assert!(carries_time(Codec::Mjpeg, &[0; 8], true));
        assert!(!carries_time(Codec::Mjpeg, &[0; 8], false));
        assert!(
            carries_time(Codec::H264, &[0x65, 1, 2], false),
            "a whole NAL unit"
        );
        assert!(
            carries_time(Codec::H264, &[0x18, 0, 2, 0x67, 0], false),
            "STAP-A"
        );
        assert!(
            !carries_time(Codec::H264, &[0x7c, 0x85, 1], false),
            "FU-A start"
        );
        assert!(
            !carries_time(Codec::H264, &[0x7c, 0x05, 1], false),
            "FU-A middle"
        );
        assert!(
            carries_time(Codec::H264, &[0x7c, 0x45, 1], true),
            "FU-A end"
        );
    }

    #[test]
    fn h264_timestamps_count_at_90_khz() {
        assert_eq!(h264_timestamp(0), 0);
        assert_eq!(h264_timestamp(1_000_000_000), 90_000);
        assert_eq!(h264_timestamp(33_366_667), 3003);
        // It wraps as RTP's does.
        assert_eq!(
            h264_timestamp((1 << 32) * 1_000_000_000 / 90_000 + 11_112),
            1
        );
    }

    #[test]
    fn timestamps_unwrap_to_the_nearest_time() {
        let now = 0x0000_0012_ffff_ff00;
        // Just after the wrap, and just before now.
        assert_eq!(unwrap_timestamp(0x0000_0100, now), 0x0000_0013_0000_0100);
        assert_eq!(unwrap_timestamp(0xffff_fe00, now), 0x0000_0012_ffff_fe00);
        let now = 0x0000_0013_0000_0010;
        assert_eq!(unwrap_timestamp(0xffff_fff0, now), 0x0000_0012_ffff_fff0);
    }
}
