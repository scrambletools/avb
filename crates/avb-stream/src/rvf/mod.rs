//! IEEE 1722-2016's Raw Video Format (12): pictures sent line by line as
//! they are, and what their stream formats say of them (Annex I.2.9).
//!
//! Two packings are read here. One is TSLAN Basic Video's 8-bit 4:2:2, Cb
//! Y0 Cr Y1 for each two pixels (RFC 4175 4.3). The other is 8-bit 4:2:0
//! in pairs of lines, as the ESP32-P4 packs it, which no profile names.
//! [`Packer`] splits a talker's 4:2:2 pictures into frames as Basic Video
//! does (4.1); on Linux and macOS, `receive` takes a stream's frames from
//! the port and puts its pictures back together for a player to show.

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod receive;

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use atdecc::stream_format::StreamFormat;

/// The AVTP subtype of raw video.
pub const SUBTYPE: u8 = 0x07;

/// The most video payload a frame carries, as Basic Video splits lines.
pub const MAX_PAYLOAD: usize = 1468;

/// Octets of the stream header, through `packet_info`.
const HEADER: usize = 24;

/// Octets of the raw header at the payload's start.
const RAW_HEADER: usize = 8;

/// `pixel_depth` of 8 bits (Table 40).
const DEPTH_8: u8 = 0x1;

/// `pixel_format` of 4:2:0 and of 4:2:2 (Table 41).
const FORMAT_420: u8 = 0x2;
const FORMAT_422: u8 = 0x3;

/// `colorspace` of BT.709 (Table 43).
const BT709: u8 = 0x8;

/// `frame_rate` codes and their rates in frames a second (Table 42).
const RATES: [(u8, u32); 20] = [
    (0x01, 1),
    (0x02, 2),
    (0x03, 5),
    (0x10, 10),
    (0x11, 15),
    (0x12, 20),
    (0x13, 24),
    (0x14, 25),
    (0x15, 30),
    (0x16, 48),
    (0x17, 50),
    (0x18, 60),
    (0x19, 72),
    (0x1a, 85),
    (0x30, 100),
    (0x31, 120),
    (0x32, 150),
    (0x33, 200),
    (0x34, 240),
    (0x35, 300),
];

/// The `frame_rate` code of a rate in frames a second (Table 42).
pub fn rate_code(hertz: u16) -> Option<u8> {
    RATES
        .iter()
        .find(|(_, rate)| *rate == u32::from(hertz))
        .map(|(code, _)| *code)
}

/// What a raw video stream format, or a frame's header, says of the video.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RawFormat {
    /// Active pixels in a line.
    pub width: u16,
    /// Lines in a picture, any of vertical blanking among them.
    pub height: u16,
    /// Table 42's code.
    pub frame_rate: u8,
    /// The rate is 1000/1001 of `frame_rate`'s.
    pub pull_down: bool,
    pub interlaced: bool,
    /// Table 43's code.
    pub colorspace: u8,
    /// Table 40's code.
    pub pixel_depth: u8,
    /// Table 41's code.
    pub pixel_format: u8,
}

impl RawFormat {
    /// The stream format that says this (Annex I.2.9).
    pub fn stream_format(&self) -> StreamFormat {
        let [width_high, width_low] = self.width.to_be_bytes();
        let [height_high, height_low] = self.height.to_be_bytes();
        StreamFormat(u64::from_be_bytes([
            SUBTYPE,
            u8::from(self.pull_down) << 5 | u8::from(self.interlaced) << 4 | self.colorspace & 0x0f,
            self.pixel_depth << 4 | self.pixel_format & 0x0f,
            self.frame_rate,
            width_high,
            width_low,
            height_high,
            height_low,
        ]))
    }

    /// How its lines' samples are packed, where read here.
    pub fn packing(&self) -> Option<Packing> {
        match (self.pixel_depth, self.pixel_format) {
            (DEPTH_8, FORMAT_422) => Some(Packing::Uyvy),
            (DEPTH_8, FORMAT_420) => Some(Packing::Yuv420Pairs),
            _ => None,
        }
    }

    /// Frames a second, the pull-down's 1000/1001 applied.
    pub fn frames_per_second(&self) -> Option<f64> {
        let (rate, scale) = self.rate()?;
        Some(f64::from(rate) * scale.0 as f64 / scale.1 as f64)
    }

    /// Nanoseconds from one picture to the next.
    pub fn frame_period_ns(&self) -> Option<u64> {
        let (rate, (numerator, denominator)) = self.rate()?;
        Some(1_000_000_000 * denominator / (u64::from(rate) * numerator))
    }

    /// The rate in frames a second, and the pull-down's ratio over it.
    fn rate(&self) -> Option<(u32, (u64, u64))> {
        let (_, rate) = RATES.iter().find(|(code, _)| *code == self.frame_rate)?;
        let scale = if self.pull_down { (1000, 1001) } else { (1, 1) };
        Some((*rate, scale))
    }

    /// Whether `pdu`'s header says the same of the video.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn matches(&self, pdu: &Pdu<'_>) -> bool {
        (
            pdu.active_pixels,
            pdu.total_lines,
            pdu.frame_rate,
            pdu.pull_down,
            pdu.interlaced,
            pdu.colorspace,
            pdu.pixel_depth,
            pdu.pixel_format,
        ) == (
            self.width,
            self.height,
            self.frame_rate,
            self.pull_down,
            self.interlaced,
            self.colorspace,
            self.pixel_depth,
            self.pixel_format,
        )
    }
}

/// The raw video a stream format describes (Annex I.2.9).
pub fn raw_format(format: StreamFormat) -> Option<RawFormat> {
    let octets = format.0.to_be_bytes();
    if octets[0] != SUBTYPE {
        return None;
    }
    Some(RawFormat {
        width: u16::from_be_bytes([octets[4], octets[5]]),
        height: u16::from_be_bytes([octets[6], octets[7]]),
        frame_rate: octets[3],
        pull_down: octets[1] & 0x20 != 0,
        interlaced: octets[1] & 0x10 != 0,
        colorspace: octets[1] & 0x0f,
        pixel_depth: octets[2] >> 4,
        pixel_format: octets[2] & 0x0f,
    })
}

/// The stream format of Basic Video's raw video: 8-bit 4:2:2 in BT.709,
/// progressive, at `width` by `height` and Table 42's `frame_rate`.
pub fn basic_format(width: u16, height: u16, frame_rate: u8) -> StreamFormat {
    RawFormat {
        width,
        height,
        frame_rate,
        pull_down: false,
        interlaced: false,
        colorspace: BT709,
        pixel_depth: DEPTH_8,
        pixel_format: FORMAT_422,
    }
    .stream_format()
}

/// How the samples of a line are packed. Both are in limited range, luma
/// from 16 to 235 and chroma from 16 to 240, in the matrix the format's
/// `colorspace` names: BT.709 for Basic Video. Where it says only YCbCr,
/// as the ESP32-P4's does, BT.601 is the usual one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Packing {
    /// 8-bit 4:2:2, Cb Y0 Cr Y1 for each two pixels (RFC 4175 4.3): TSLAN
    /// Basic Video's.
    Uyvy,
    /// 8-bit 4:2:0 in pairs of lines, U Y0 Y1 for each two pixels on a
    /// pair's first line and V Y0 Y1 on its second: the ESP32-P4's,
    /// outside the profiles.
    Yuv420Pairs,
}

impl Packing {
    /// Octets of a line `width` pixels wide.
    pub fn line_octets(self, width: u16) -> usize {
        let pairs = usize::from(width).div_ceil(2);
        match self {
            Packing::Uyvy => pairs * 4,
            Packing::Yuv420Pairs => pairs * 3,
        }
    }

    /// Black, for `lines` lines `width` pixels wide.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn black(self, width: u16, lines: usize) -> Vec<u8> {
        let (luma, chroma) = (16, 128);
        let pattern: &[u8] = match self {
            Packing::Uyvy => &[chroma, luma, chroma, luma],
            Packing::Yuv420Pairs => &[chroma, luma, luma],
        };
        let line: Vec<u8> = pattern
            .iter()
            .copied()
            .cycle()
            .take(self.line_octets(width))
            .collect();
        line.repeat(lines)
    }
}

/// A raw video frame's header and payload, as read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pdu<'a> {
    pub stream_id: u64,
    pub sequence: u8,
    /// `avtp_timestamp`, where `tv` says it is valid: the low 32 bits of
    /// gPTP time in nanoseconds at which the frame's first pixel is due.
    pub timestamp: Option<u32>,
    pub active_pixels: u16,
    pub total_lines: u16,
    /// `ap`: active pixels, not vertical blanking.
    pub active: bool,
    /// `f`: of an interlaced picture's second field.
    pub field: bool,
    /// `ef`: the last frame of a picture.
    pub end_frame: bool,
    pub evt: u8,
    /// `pd`: the rate is 1000/1001 of `frame_rate`'s.
    pub pull_down: bool,
    /// `i`: interlaced.
    pub interlaced: bool,
    pub pixel_depth: u8,
    pub pixel_format: u8,
    pub frame_rate: u8,
    pub colorspace: u8,
    /// Whole lines the frame carries, or 0 for part of one.
    pub num_lines: u8,
    /// `i_seq_num`: the frame's place in its line, from 0.
    pub line_seq: u8,
    /// The line the frame starts, from 1.
    pub line_number: u16,
    /// The video payload after the raw header, padding and all.
    pub payload: &'a [u8],
}

/// Reads a raw video data unit: version 0, a stream ID, and as long as
/// it says.
pub fn parse(avtpdu: &[u8]) -> Option<Pdu<'_>> {
    if avtpdu.len() < HEADER + RAW_HEADER || avtpdu[0] != SUBTYPE {
        return None;
    }
    let flags = avtpdu[1];
    // sv set, version 0.
    if flags & 0x80 == 0 || flags & 0x70 != 0 {
        return None;
    }
    let length = usize::from(u16::from_be_bytes([avtpdu[20], avtpdu[21]]));
    let data = avtpdu.get(HEADER..HEADER + length)?;
    let raw = data.get(..RAW_HEADER)?;
    let info = avtpdu[22];
    let more = avtpdu[23];
    Some(Pdu {
        stream_id: u64::from_be_bytes(avtpdu[4..12].try_into().ok()?),
        sequence: avtpdu[2],
        timestamp: (flags & 0x01 != 0)
            .then(|| u32::from_be_bytes([avtpdu[12], avtpdu[13], avtpdu[14], avtpdu[15]])),
        active_pixels: u16::from_be_bytes([avtpdu[16], avtpdu[17]]),
        total_lines: u16::from_be_bytes([avtpdu[18], avtpdu[19]]),
        active: info & 0x80 != 0,
        field: info & 0x20 != 0,
        end_frame: info & 0x10 != 0,
        evt: info & 0x0f,
        pull_down: more & 0x80 != 0,
        interlaced: more & 0x40 != 0,
        pixel_depth: raw[1] >> 4,
        pixel_format: raw[1] & 0x0f,
        frame_rate: raw[2],
        colorspace: raw[3] >> 4,
        num_lines: raw[3] & 0x0f,
        line_seq: raw[5],
        line_number: u16::from_be_bytes([raw[6], raw[7]]),
        payload: &data[RAW_HEADER..],
    })
}

/// Writes a raw video data unit to `out`: what a talker sends, and what
/// tests read back.
pub fn build(out: &mut Vec<u8>, pdu: &Pdu<'_>) {
    out.clear();
    let length = RAW_HEADER + pdu.payload.len();
    out.push(SUBTYPE);
    out.push(0x80 | u8::from(pdu.timestamp.is_some()));
    out.push(pdu.sequence);
    out.push(0);
    out.extend_from_slice(&pdu.stream_id.to_be_bytes());
    out.extend_from_slice(&pdu.timestamp.unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&pdu.active_pixels.to_be_bytes());
    out.extend_from_slice(&pdu.total_lines.to_be_bytes());
    out.extend_from_slice(&u16::try_from(length).unwrap_or(u16::MAX).to_be_bytes());
    out.push(
        u8::from(pdu.active) << 7
            | u8::from(pdu.field) << 5
            | u8::from(pdu.end_frame) << 4
            | pdu.evt & 0x0f,
    );
    out.push(u8::from(pdu.pull_down) << 7 | u8::from(pdu.interlaced) << 6);
    out.push(0);
    out.push(pdu.pixel_depth << 4 | pdu.pixel_format & 0x0f);
    out.push(pdu.frame_rate);
    out.push(pdu.colorspace << 4 | pdu.num_lines & 0x0f);
    out.push(0);
    out.push(pdu.line_seq);
    out.extend_from_slice(&pdu.line_number.to_be_bytes());
    out.extend_from_slice(pdu.payload);
}

/// Splits a talker's pictures into raw video frames as Basic Video does
/// (4.1): each line into the fewest frames of equal size carrying at most
/// [`MAX_PAYLOAD`] octets, the last padded, sent evenly across the frame
/// period, each line's first frame timed by its presentation time.
#[derive(Debug)]
pub struct Packer {
    stream_id: u64,
    format: RawFormat,
    line_octets: usize,
    per_line: usize,
    payload: usize,
    period: u64,
    max_transit: u32,
    sequence: u8,
    untimed: u64,
    frame: Vec<u8>,
    padded: Vec<u8>,
}

impl Packer {
    /// Packs `format`'s pictures for `stream_id`, each line due
    /// `max_transit_ns` after it is sent. None for a format Basic Video's
    /// talker does not send: other than progressive 8-bit 4:2:2 in BT.709
    /// at a rate of Table 42.
    pub fn new(stream_id: u64, format: RawFormat, max_transit_ns: u32) -> Option<Self> {
        if format.packing()? != Packing::Uyvy
            || format.colorspace != BT709
            || format.interlaced
            || format.width == 0
            || format.height == 0
        {
            return None;
        }
        let period = format.frame_period_ns()?;
        let line_octets = Packing::Uyvy.line_octets(format.width);
        let per_line = line_octets.div_ceil(MAX_PAYLOAD);
        Some(Self {
            stream_id,
            format,
            line_octets,
            per_line,
            payload: line_octets.div_ceil(per_line),
            period,
            max_transit: max_transit_ns,
            sequence: 0,
            untimed: 0,
            frame: Vec::new(),
            padded: Vec::new(),
        })
    }

    /// Frames each line takes.
    pub fn per_line(&self) -> usize {
        self.per_line
    }

    /// Octets of video payload in each frame.
    pub fn payload_octets(&self) -> usize {
        self.payload
    }

    /// Octets of each frame's AVTP data unit: the reservation's
    /// MaxFrameSize.
    pub fn max_frame_size(&self) -> u16 {
        u16::try_from(HEADER + RAW_HEADER + self.payload).unwrap_or(u16::MAX)
    }

    /// The most frames sent in one of `intervals_per_second` intervals,
    /// 8000 for class A and 4000 for class B: the reservation's
    /// MaxIntervalFrames, a rate with the pull-down counted at its nominal
    /// value as Basic Video says (4.1).
    pub fn max_interval_frames(&self, intervals_per_second: u32) -> u16 {
        let Some((rate, _)) = self.format.rate() else {
            return 0;
        };
        let frames = u64::from(self.format.height) * self.per_line as u64 * u64::from(rate);
        let per_interval = frames.div_ceil(u64::from(intervals_per_second));
        u16::try_from(per_interval).unwrap_or(u16::MAX)
    }

    /// Lines sent without a presentation time, as gPTP time was not kept.
    pub fn untimed(&self) -> u64 {
        self.untimed
    }

    /// Sends `picture`, its lines in order each in [`Packing::Uyvy`], to
    /// `out` frame by frame with the monotonic time in nanoseconds at
    /// which each goes to the MAC, the first at `first_send`, the rest
    /// spread across the frame period. `gptp_offset`, gPTP time less
    /// monotonic time as [`MediaClock::offset`](crate::MediaClock::offset)
    /// gives it, times each line; without it, as when gPTP time is not
    /// kept, lines go untimed. False, and nothing sent, for a picture not
    /// of the format's size.
    pub fn picture(
        &mut self,
        picture: &[u8],
        first_send: i64,
        gptp_offset: Option<i64>,
        mut out: impl FnMut(i64, &[u8]),
    ) -> bool {
        let lines = usize::from(self.format.height);
        if picture.len() != lines * self.line_octets {
            return false;
        }
        let total = (lines * self.per_line) as u64;
        for (line, row) in picture.chunks(self.line_octets).enumerate() {
            for part in 0..self.per_line {
                let index = (line * self.per_line + part) as u64;
                let send_at = first_send + (self.period * index / total) as i64;
                let start = part * self.payload;
                self.padded.clear();
                self.padded.extend_from_slice(
                    &row[start.min(row.len())..(start + self.payload).min(row.len())],
                );
                self.padded.resize(self.payload, 0);
                let timestamp = if part == 0 {
                    match gptp_offset {
                        Some(offset) => {
                            Some((send_at + offset + i64::from(self.max_transit)) as u32)
                        }
                        None => {
                            self.untimed += 1;
                            None
                        }
                    }
                } else {
                    None
                };
                build(
                    &mut self.frame,
                    &Pdu {
                        stream_id: self.stream_id,
                        sequence: self.sequence,
                        timestamp,
                        active_pixels: self.format.width,
                        total_lines: self.format.height,
                        active: true,
                        field: false,
                        end_frame: index + 1 == total,
                        evt: 0,
                        pull_down: self.format.pull_down,
                        interlaced: false,
                        pixel_depth: self.format.pixel_depth,
                        pixel_format: self.format.pixel_format,
                        frame_rate: self.format.frame_rate,
                        colorspace: self.format.colorspace,
                        num_lines: 0,
                        line_seq: part as u8,
                        line_number: (line + 1) as u16,
                        payload: &self.padded,
                    },
                );
                out(send_at, &self.frame);
                self.sequence = self.sequence.wrapping_add(1);
            }
        }
        true
    }
}

/// Interleaves planar 8-bit 4:2:2, `width` by `height`, into
/// [`Packing::Uyvy`]'s lines, as [`Packer::picture`] takes them.
pub fn uyvy_from_planes(y: &[u8], cb: &[u8], cr: &[u8], width: u16, height: u16) -> Vec<u8> {
    let width = usize::from(width);
    let chroma_width = width.div_ceil(2);
    let mut out = Vec::with_capacity(chroma_width * 4 * usize::from(height));
    if width == 0 {
        return out;
    }
    for line in 0..usize::from(height) {
        for pair in 0..chroma_width {
            let luma = |column: usize| y.get(line * width + column).copied().unwrap_or(16);
            let chroma = |plane: &[u8]| {
                plane
                    .get(line * chroma_width + pair)
                    .copied()
                    .unwrap_or(128)
            };
            out.extend_from_slice(&[
                chroma(cb),
                luma(pair * 2),
                chroma(cr),
                luma((pair * 2 + 1).min(width - 1)),
            ]);
        }
    }
    out
}

/// A picture put back together from its frames.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Picture {
    pub format: RawFormat,
    pub packing: Packing,
    /// `format.height` lines, each `packing.line_octets(format.width)`
    /// long, as they came.
    pub data: Vec<u8>,
    /// When its first line is due on this computer's clock, by its
    /// presentation time on gPTP's, or by a later line's where the first
    /// was lost; none where gPTP time is not kept here or no line was timed.
    pub at: Option<Instant>,
    /// When its last line is due, as `at` is its first's, or a line short
    /// of a frame period after `at` where it was lost or untimed: when the
    /// whole picture shows.
    pub last_at: Option<Instant>,
    /// Frames of it not received, whose lines keep the last picture's.
    pub missing: u32,
}

/// A picture's samples, a plane each: luma, then the blue and red chroma
/// at `chroma_width` by `chroma_height`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Planes {
    pub width: usize,
    pub height: usize,
    pub chroma_width: usize,
    pub chroma_height: usize,
    pub y: Vec<u8>,
    pub cb: Vec<u8>,
    pub cr: Vec<u8>,
}

impl Picture {
    /// Its samples in planes: 4:2:2 from [`Packing::Uyvy`], 4:2:0 from
    /// [`Packing::Yuv420Pairs`].
    pub fn planes(&self) -> Planes {
        let width = usize::from(self.format.width);
        let height = usize::from(self.format.height);
        let chroma_width = width.div_ceil(2);
        let chroma_height = match self.packing {
            Packing::Uyvy => height,
            Packing::Yuv420Pairs => height.div_ceil(2),
        };
        let mut y = vec![0; width * height];
        let mut cb = vec![128; chroma_width * chroma_height];
        let mut cr = vec![128; chroma_width * chroma_height];
        let line_octets = self.packing.line_octets(self.format.width);
        for (line, row) in self.data.chunks(line_octets).take(height).enumerate() {
            let luma = &mut y[line * width..(line + 1) * width];
            match self.packing {
                Packing::Uyvy => {
                    for (pair, [blue, first, red, second]) in row.as_chunks().0.iter().enumerate() {
                        cb[line * chroma_width + pair] = *blue;
                        cr[line * chroma_width + pair] = *red;
                        put_pair(luma, pair, *first, *second);
                    }
                }
                Packing::Yuv420Pairs => {
                    let chroma = if line % 2 == 0 { &mut cb } else { &mut cr };
                    for (pair, [sample, first, second]) in row.as_chunks().0.iter().enumerate() {
                        chroma[line / 2 * chroma_width + pair] = *sample;
                        put_pair(luma, pair, *first, *second);
                    }
                }
            }
        }
        Planes {
            width,
            height,
            chroma_width,
            chroma_height,
            y,
            cb,
            cr,
        }
    }
}

/// Puts a pair of luma samples in a line of `luma`, the second where the
/// line is that long.
fn put_pair(luma: &mut [u8], pair: usize, first: u8, second: u8) {
    if let Some(sample) = luma.get_mut(pair * 2) {
        *sample = first;
    }
    if let Some(sample) = luma.get_mut(pair * 2 + 1) {
        *sample = second;
    }
}

/// How a raw video stream received comes, counted from when it started:
/// the six of [`cvf::Counts`](crate::cvf::Counts), and the frames refused.
#[derive(Debug, Default)]
pub struct Counts {
    /// Frames of the stream received.
    pub frames: AtomicU64,
    /// Frames missing, by their sequence numbers.
    pub lost: AtomicU64,
    /// Pictures put back together and handed on.
    pub pictures: AtomicU64,
    /// Pictures left out. A picture that lost a frame is handed on with
    /// the last picture's lines in its place, so none are.
    pub dropped: AtomicU64,
    /// Pictures that came whole only after their last line was due.
    pub late: AtomicU64,
    /// Pictures the player had no room for.
    pub skipped: AtomicU64,
    /// Frames of the stream not of the format it was bound for, or
    /// interlaced, which are not read.
    pub refused: AtomicU64,
}

impl Counts {
    /// Frames, lost, pictures, dropped, late and skipped, as they are now,
    /// in the order [`cvf::Counts::read`](crate::cvf::Counts::read) gives
    /// them.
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

    /// Frames refused, as they are now.
    pub fn refused(&self) -> u64 {
        self.refused.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const STREAM: u64 = 0x8c1f_6436_c180_0242;

    fn basic(width: u16, height: u16) -> RawFormat {
        raw_format(basic_format(width, height, 0x15)).unwrap()
    }

    /// esp-cam's 4:2:0 format and Basic Video's 4:2:2, by their octets.
    #[test]
    fn formats_are_read_and_written() {
        let esp = StreamFormat(0x0701_1215_0140_00f0);
        let format = raw_format(esp).unwrap();
        assert_eq!(
            format,
            RawFormat {
                width: 320,
                height: 240,
                frame_rate: 0x15,
                pull_down: false,
                interlaced: false,
                colorspace: 1,
                pixel_depth: 1,
                pixel_format: 2,
            }
        );
        assert_eq!(format.stream_format(), esp);
        assert_eq!(format.packing(), Some(Packing::Yuv420Pairs));
        assert_eq!(Packing::Yuv420Pairs.line_octets(320), 480);
        assert_eq!(
            basic_format(320, 240, 0x15),
            StreamFormat(0x0708_1315_0140_00f0)
        );
        assert_eq!(basic(320, 240).packing(), Some(Packing::Uyvy));
        assert_eq!(Packing::Uyvy.line_octets(320), 640);
        assert_eq!(rate_code(30), Some(0x15));
        assert_eq!(rate_code(29), None);
        assert_eq!(format.frame_period_ns(), Some(33_333_333));
        let ntsc = RawFormat {
            pull_down: true,
            ..format
        };
        assert_eq!(ntsc.frame_period_ns(), Some(33_366_666));
        assert!((ntsc.frames_per_second().unwrap() - 29.97).abs() < 0.001);
        // Compressed video and 10-bit raw video are not read as raw here.
        assert_eq!(raw_format(StreamFormat(0x0302_0100_0000_0000)), None);
        let ten = RawFormat {
            pixel_depth: 2,
            ..format
        };
        assert_eq!(ten.packing(), None);
    }

    #[test]
    fn a_unit_reads_back_as_written() {
        let payload = [7u8; 480 * 3];
        let pdu = Pdu {
            stream_id: STREAM,
            sequence: 3,
            timestamp: Some(0x1234_5678),
            active_pixels: 320,
            total_lines: 240,
            active: true,
            field: false,
            end_frame: true,
            evt: 0,
            pull_down: false,
            interlaced: false,
            pixel_depth: 1,
            pixel_format: 2,
            frame_rate: 0x15,
            colorspace: 1,
            num_lines: 3,
            line_seq: 0,
            line_number: 238,
            payload: &payload,
        };
        let mut out = Vec::new();
        build(&mut out, &pdu);
        // As esp-cam sends it: 1472 octets, 1448 of them stream data.
        assert_eq!(out.len(), 1472);
        assert_eq!(u16::from_be_bytes([out[20], out[21]]), 1448);
        assert_eq!(&out[25..28], &[0x12, 0x15, 0x13]);
        assert_eq!(parse(&out), Some(pdu.clone()));
        out.pop();
        assert_eq!(parse(&out), None);
    }

    /// Basic Video's table in 4.1, and its reservation at 240p30.
    #[test]
    fn lines_split_as_basic_video_says() {
        let sizes = [
            (320, 240, 1, 672),
            (1280, 720, 2, 1312),
            (1920, 1080, 3, 1312),
        ];
        for (width, height, per_line, size) in sizes {
            let packer = Packer::new(STREAM, basic(width, height), 50_000_000).unwrap();
            assert_eq!(packer.per_line(), per_line, "{width}");
            assert_eq!(packer.max_frame_size(), size, "{width}");
        }
        let packer = Packer::new(STREAM, basic(320, 240), 2_000_000).unwrap();
        assert_eq!(packer.max_interval_frames(8000), 1);
        assert_eq!(packer.max_interval_frames(4000), 2);
        // 29.97 counts as 30: 1112 lines of 3 frames, 100,080 frames a
        // second, take 26 a class B interval, not the 25 of 99,980.
        let pulled_down = RawFormat {
            pull_down: true,
            ..basic(1920, 1112)
        };
        let packer = Packer::new(STREAM, pulled_down, 50_000_000).unwrap();
        assert_eq!(packer.max_interval_frames(4000), 26);
        // A talker sends neither 4:2:0, nor BT.601, nor interlaced video.
        let esp = raw_format(StreamFormat(0x0701_1215_0140_00f0)).unwrap();
        assert!(Packer::new(STREAM, esp, 0).is_none());
        let bt601 = RawFormat {
            colorspace: 0x7,
            ..basic(320, 240)
        };
        assert!(Packer::new(STREAM, bt601, 0).is_none());
        let interlaced = RawFormat {
            interlaced: true,
            ..basic(320, 240)
        };
        assert!(Packer::new(STREAM, interlaced, 0).is_none());
    }

    #[test]
    fn a_picture_is_packed_line_by_line() {
        let format = basic(1280, 720);
        let mut packer = Packer::new(STREAM, format, 2_000_000).unwrap();
        let picture: Vec<u8> = (0..2560 * 720).map(|index| index as u8).collect();
        let mut frames = Vec::new();
        assert!(packer.picture(&picture, 1_000, Some(500), |at, frame| {
            frames.push((at, frame.to_vec()))
        }));
        assert_eq!(frames.len(), 1440);
        let first = parse(&frames[0].1).unwrap();
        assert_eq!(first.timestamp, Some(1_000 + 500 + 2_000_000));
        assert_eq!(
            (first.line_number, first.line_seq, first.end_frame),
            (1, 0, false)
        );
        let second = parse(&frames[1].1).unwrap();
        assert_eq!(
            (second.line_number, second.line_seq, second.timestamp),
            (1, 1, None)
        );
        assert_eq!(second.payload, &picture[1280..2560]);
        let last = parse(&frames[1439].1).unwrap();
        assert_eq!(
            (last.line_number, last.line_seq, last.end_frame),
            (720, 1, true)
        );
        // Spread across the frame period.
        assert_eq!(frames[720].0, 1_000 + 33_333_333 / 2);
        // A wrong size sends nothing; without gPTP time, lines go untimed.
        assert!(!packer.picture(&picture[1..], 0, None, |_, _| panic!("sent")));
        let mut timed = 0;
        assert!(packer.picture(&picture, 0, None, |_, frame| {
            timed += usize::from(parse(frame).unwrap().timestamp.is_some());
        }));
        assert_eq!((timed, packer.untimed()), (0, 720));
    }

    #[test]
    fn a_lines_last_frame_is_padded() {
        // 4:2:2 at 1502 pixels: 3004 octets in three frames of 1002, the
        // last two octets padding.
        let mut packer = Packer::new(STREAM, basic(1502, 1), 2_000_000).unwrap();
        assert_eq!((packer.per_line(), packer.payload_octets()), (3, 1002));
        let mut payloads = Vec::new();
        assert!(packer.picture(&[9u8; 3004], 0, Some(0), |_, frame| {
            payloads.push(parse(frame).unwrap().payload.to_vec())
        }));
        assert_eq!(payloads.len(), 3);
        assert!(payloads.iter().all(|payload| payload.len() == 1002));
        assert_eq!(&payloads[2][998..], &[9, 9, 0, 0]);
    }

    #[test]
    fn planes_come_from_either_packing() {
        let format = basic(4, 2);
        let picture = Picture {
            format,
            packing: Packing::Uyvy,
            data: vec![10, 1, 20, 2, 11, 3, 21, 4, 12, 5, 22, 6, 13, 7, 23, 8],
            at: None,
            last_at: None,
            missing: 0,
        };
        let planes = picture.planes();
        assert_eq!(planes.y, [1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(planes.cb, [10, 11, 12, 13]);
        assert_eq!(planes.cr, [20, 21, 22, 23]);
        assert_eq!(
            uyvy_from_planes(&planes.y, &planes.cb, &planes.cr, 4, 2),
            picture.data
        );
        let esp = Picture {
            format: raw_format(StreamFormat(0x0701_1215_0004_0002)).unwrap(),
            packing: Packing::Yuv420Pairs,
            data: vec![10, 1, 2, 11, 3, 4, 20, 5, 6, 21, 7, 8],
            at: None,
            last_at: None,
            missing: 0,
        };
        let planes = esp.planes();
        assert_eq!((planes.chroma_width, planes.chroma_height), (2, 1));
        assert_eq!(planes.y, [1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(planes.cb, [10, 11]);
        assert_eq!(planes.cr, [20, 21]);
    }
}
