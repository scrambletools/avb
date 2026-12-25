//! The thread that takes a raw video stream's frames from the port: frames
//! of raw video sent to the stream's address, the stream's own among them,
//! each placed by its line, put back together picture by picture, and
//! handed to the player watching with when its first and last lines are
//! due on gPTP time.
//!
//! The stream is the listener's to reserve, as
//! [`Reservation`](crate::reservation::Reservation) does for a program
//! with no entity of its own to bind.

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{SyncSender, TrySendError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use avb_net::MacAddress;
use avb_net::stream::FrameReceiver;

use crate::MediaClock;
use crate::cvf::{avtpdu, unwrap_timestamp};
use crate::rvf::{self, Counts, Packing, Picture, RawFormat};

/// The longest a read waits, so the thread sees it should stop.
const WAIT: Duration = Duration::from_millis(100);

/// The most pixels a picture taken here has: 8K's.
const MOST_PIXELS: usize = 7680 * 4320;

/// A stream's frames being taken. Dropping it stops the thread.
pub struct Receiving {
    /// The address the stream is sent to.
    pub destination: MacAddress,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Receiving {
    /// Takes the frames of `stream_id` sent to `destination` on
    /// `interface`, of the `format` the stream was bound for, into `sink`,
    /// counting them in `counts`, each picture timed by gptpd's time for
    /// `interface`. Unsupported for a format not read here.
    pub fn start(
        interface: &str,
        stream_id: u64,
        destination: MacAddress,
        format: RawFormat,
        sink: SyncSender<Picture>,
        counts: Arc<Counts>,
    ) -> io::Result<Self> {
        let clock = MediaClock::gptpd(interface);
        Self::start_with_clock(
            interface,
            stream_id,
            destination,
            format,
            sink,
            counts,
            clock,
        )
    }

    /// As [`start`](Self::start), each picture timed by `clock` instead:
    /// where no gptpd runs, as on macOS, one an app's own gPTP time feeds
    /// ([`MediaClock::from_line`]).
    pub fn start_with_clock(
        interface: &str,
        stream_id: u64,
        destination: MacAddress,
        format: RawFormat,
        sink: SyncSender<Picture>,
        counts: Arc<Counts>,
        clock: MediaClock,
    ) -> io::Result<Self> {
        let mut taking = Taking::new(stream_id, format, sink, counts, clock)
            .ok_or_else(|| io::Error::from(io::ErrorKind::Unsupported))?;
        let receiver = FrameReceiver::open(interface, rvf::SUBTYPE, &[destination])?;
        let stop = Arc::new(AtomicBool::new(false));
        let stopping = stop.clone();
        let thread = std::thread::Builder::new()
            .name("avb-raw-video".into())
            .spawn(move || {
                let mut buffer = vec![0u8; 2048];
                while !stopping.load(Ordering::Relaxed) {
                    match receiver.receive(&mut buffer, Some(WAIT)) {
                        Ok(Some(length)) => {
                            if !taking.frame(&buffer[..length]) {
                                return;
                            }
                        }
                        Ok(None) => {}
                        Err(_) => std::thread::sleep(WAIT),
                    }
                }
            })?;
        Ok(Self {
            destination,
            stop,
            thread: Some(thread),
        })
    }
}

impl Drop for Receiving {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// What the thread keeps of the stream as it reads it: a stream's frames
/// taken one at a time, from a socket of the caller's own too.
pub struct Taking {
    stream_id: u64,
    format: RawFormat,
    packing: Packing,
    line_octets: usize,
    lines: usize,
    sink: SyncSender<Picture>,
    counts: Arc<Counts>,
    clock: MediaClock,
    last: Option<u8>,
    /// The picture being put together, whose lines not yet come keep the
    /// last picture's.
    data: Vec<u8>,
    /// Frames of it come so far.
    received: u32,
    /// Frames a whole picture takes, as its frames split it.
    expected: Option<u32>,
    /// The furthest line it has reached, so a picture begun without the
    /// last one's end frame is seen.
    reached: u16,
    /// Presentation times of its first line and of the last line timed.
    first_time: Option<u32>,
    last_time: Option<(u16, u32)>,
}

impl Taking {
    /// Takes `stream_id`'s pictures of `format` into `sink`, counted in
    /// `counts`, each due by `clock`. None for a format not read here:
    /// other than progressive, packed as [`Packing`] says, and no larger
    /// than 8K.
    pub fn new(
        stream_id: u64,
        format: RawFormat,
        sink: SyncSender<Picture>,
        counts: Arc<Counts>,
        clock: MediaClock,
    ) -> Option<Self> {
        let packing = format.packing()?;
        let lines = usize::from(format.height);
        let pixels = usize::from(format.width) * lines;
        if format.interlaced || pixels == 0 || pixels > MOST_PIXELS {
            return None;
        }
        Some(Self {
            stream_id,
            format,
            packing,
            line_octets: packing.line_octets(format.width),
            lines,
            sink,
            counts,
            clock,
            last: None,
            data: packing.black(format.width, lines),
            received: 0,
            expected: None,
            reached: 0,
            first_time: None,
            last_time: None,
        })
    }

    /// Takes one Ethernet frame; whether anyone still watches.
    pub fn frame(&mut self, frame: &[u8]) -> bool {
        let Some(pdu) = avtpdu(frame).and_then(rvf::parse) else {
            return true;
        };
        if pdu.stream_id != self.stream_id {
            return true;
        }
        let counts = &self.counts;
        counts.frames.fetch_add(1, Ordering::Relaxed);
        if let Some(last) = self.last {
            let missing = pdu.sequence.wrapping_sub(last).wrapping_sub(1);
            // A frame received twice, or out of order, is no loss.
            if missing < 128 {
                counts.lost.fetch_add(u64::from(missing), Ordering::Relaxed);
            }
        }
        self.last = Some(pdu.sequence);
        let line = usize::from(pdu.line_number);
        if !self.format.matches(&pdu) || line == 0 || line > self.lines {
            counts.refused.fetch_add(1, Ordering::Relaxed);
            return true;
        }
        // Vertical blanking carries no picture.
        if !pdu.active {
            return true;
        }
        if self.received > 0 && pdu.line_number < self.reached && !self.hand_on() {
            return false;
        }
        let start = (line - 1) * self.line_octets;
        if pdu.num_lines == 0 {
            let size = pdu.payload.len();
            let within = usize::from(pdu.line_seq) * size;
            if size > 0 && within < self.line_octets {
                let take = size.min(self.line_octets - within);
                self.data[start + within..start + within + take]
                    .copy_from_slice(&pdu.payload[..take]);
                let per_line = self.line_octets.div_ceil(size);
                self.expected = u32::try_from(self.lines * per_line).ok();
            }
        } else {
            let whole = usize::from(pdu.num_lines).min(self.lines - (line - 1));
            let take = (whole * self.line_octets).min(pdu.payload.len());
            self.data[start..start + take].copy_from_slice(&pdu.payload[..take]);
            self.expected = u32::try_from(self.lines.div_ceil(usize::from(pdu.num_lines))).ok();
        }
        self.received += 1;
        self.reached = self.reached.max(pdu.line_number);
        if let Some(timestamp) = pdu.timestamp {
            if pdu.line_number == 1 {
                self.first_time = Some(timestamp);
            }
            self.last_time = Some((pdu.line_number, timestamp));
        }
        if pdu.end_frame {
            return self.hand_on();
        }
        true
    }

    /// Hands the picture put together on, and starts the next; whether
    /// anyone still watches.
    fn hand_on(&mut self) -> bool {
        let missing = self
            .expected
            .unwrap_or(self.received)
            .saturating_sub(self.received);
        let first = self.first_time.take();
        let last = self.last_time.take();
        self.received = 0;
        self.reached = 0;
        // A lost first line is due a later line's time less the lines before it.
        let at = match (first, last) {
            (Some(timestamp), _) => self.due(timestamp),
            (None, Some((line, timestamp))) => self
                .due(timestamp)
                .zip(self.after_first(line))
                .and_then(|(due, after)| due.checked_sub(after)),
            (None, None) => None,
        };
        let last_at = match last {
            Some((line, timestamp)) if usize::from(line) == self.lines => self.due(timestamp),
            _ => at
                .zip(self.after_first(self.format.height))
                .map(|(at, after)| at + after),
        };
        if last_at.is_some_and(|last_at| last_at < Instant::now()) {
            self.counts.late.fetch_add(1, Ordering::Relaxed);
        }
        self.counts.pictures.fetch_add(1, Ordering::Relaxed);
        let picture = Picture {
            format: self.format,
            packing: self.packing,
            data: self.data.clone(),
            at,
            last_at,
            missing,
        };
        match self.sink.try_send(picture) {
            Ok(()) => true,
            Err(TrySendError::Full(_)) => {
                self.counts.skipped.fetch_add(1, Ordering::Relaxed);
                true
            }
            Err(TrySendError::Disconnected(_)) => false,
        }
    }

    /// How long after the first line `line` is due, the lines spread
    /// evenly across the frame period as Basic Video sends them.
    fn after_first(&self, line: u16) -> Option<Duration> {
        let period = self.format.frame_period_ns()?;
        let before = u64::from(line.saturating_sub(1));
        Some(Duration::from_nanos(period * before / self.lines as u64))
    }

    /// When a line of presentation time `timestamp` is due on this
    /// computer's clock, where gPTP time is kept here.
    fn due(&self, timestamp: u32) -> Option<Instant> {
        if !self.clock.locked() {
            return None;
        }
        let presented = unwrap_timestamp(timestamp, self.clock.now());
        let then = self.clock.monotonic_at(presented);
        let now = avb_net::clock::monotonic_now();
        let instant = Instant::now();
        if then >= now {
            Some(instant + (then - now))
        } else {
            Some(instant.checked_sub(now - then).unwrap_or(instant))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::sync::mpsc::{Receiver, sync_channel};

    use atdecc::stream_format::StreamFormat;

    use crate::clock::GptpLine;
    use crate::rvf::{Packer, Pdu, basic_format, build, raw_format};

    const STREAM: u64 = 0x8c1f_6436_c180_0242;

    fn ethernet(avtpdu: &[u8]) -> Vec<u8> {
        let mut frame = vec![0x91, 0xe0, 0xf0, 0, 0x12, 1, 0, 1, 2, 3, 4, 5];
        frame.extend_from_slice(&[0x81, 0x00, 0x40, 0x02, 0x22, 0xf0]);
        frame.extend_from_slice(avtpdu);
        frame
    }

    fn taking(format: RawFormat, room: usize) -> (Taking, Receiver<Picture>, Arc<Counts>) {
        let (sink, pictures) = sync_channel(room);
        let counts = Arc::new(Counts::default());
        let taking = Taking::new(
            STREAM,
            format,
            sink,
            counts.clone(),
            MediaClock::monotonic(),
        );
        (taking.unwrap(), pictures, counts)
    }

    /// A picture's frames, as a Basic Video talker sends them.
    fn packed(format: RawFormat, picture: &[u8], packer: &mut Packer) -> Vec<Vec<u8>> {
        let mut frames = Vec::new();
        assert!(packer.picture(picture, 0, Some(0), |_, frame| frames.push(ethernet(frame))));
        assert_eq!(frames.len(), usize::from(format.height) * packer.per_line());
        frames
    }

    /// Basic Video's 320×240 comes back byte for byte; a lost frame's line
    /// keeps the last picture's, and a picture whose end frame was lost is
    /// handed on when the next begins.
    #[test]
    fn basic_videos_pictures_come_back() {
        let format = raw_format(basic_format(320, 240, 0x15)).unwrap();
        let mut packer = Packer::new(STREAM, format, 50_000_000).unwrap();
        let (mut taking, pictures, counts) = taking(format, 4);
        let first: Vec<u8> = (0..640 * 240).map(|index| (index % 251) as u8).collect();
        for frame in packed(format, &first, &mut packer) {
            assert!(taking.frame(&frame));
        }
        let picture = pictures.try_recv().unwrap();
        assert_eq!(picture.data, first);
        assert_eq!((picture.packing, picture.missing), (Packing::Uyvy, 0));
        // gPTP time is not kept by the monotonic clock: shown as it comes.
        assert_eq!((picture.at, picture.last_at), (None, None));
        let second: Vec<u8> = first.iter().map(|sample| sample.wrapping_add(1)).collect();
        let mut frames = packed(format, &second, &mut packer);
        frames.remove(10);
        for frame in &frames {
            assert!(taking.frame(frame));
        }
        let picture = pictures.try_recv().unwrap();
        assert_eq!(picture.missing, 1);
        assert_eq!(
            &picture.data[10 * 640..11 * 640],
            &first[10 * 640..11 * 640]
        );
        assert_eq!(&picture.data[11 * 640..], &second[11 * 640..]);
        let mut frames = packed(format, &first, &mut packer);
        frames.pop();
        for frame in &frames {
            assert!(taking.frame(frame));
        }
        assert!(pictures.try_recv().is_err());
        for frame in packed(format, &first, &mut packer) {
            assert!(taking.frame(&frame));
        }
        assert_eq!(pictures.try_recv().unwrap().missing, 1);
        assert_eq!(pictures.try_recv().unwrap().missing, 0);
        assert_eq!(counts.read(), [958, 2, 4, 0, 0, 0]);
    }

    /// A picture whose first line was lost is due when that line would
    /// have been, by a later line's time less the lines sent before it.
    #[test]
    fn a_lost_first_line_keeps_the_pictures_time() {
        let format = raw_format(basic_format(320, 240, 0x15)).unwrap();
        let mut packer = Packer::new(STREAM, format, 50_000_000).unwrap();
        let (sink, pictures) = sync_channel(1);
        let clock = MediaClock::from_line(|| {
            let now = avb_net::clock::monotonic_now().as_nanos() as i64;
            Some(GptpLine {
                monotonic: now,
                gptp: now,
                rate: 1.0,
                grandmaster: 0,
            })
        });
        let counts = Arc::new(Counts::default());
        let mut taking = Taking::new(STREAM, format, sink, counts, clock).unwrap();
        let send = avb_net::clock::monotonic_now().as_nanos() as i64;
        let mut avtpdus = Vec::new();
        assert!(
            packer.picture(&vec![0; 640 * 240], send, Some(0), |_, avtpdu| {
                avtpdus.push(avtpdu.to_vec())
            })
        );
        let timestamp = |avtpdu: &[u8]| rvf::parse(avtpdu).unwrap().timestamp.unwrap();
        let first_due = taking.due(timestamp(&avtpdus[0])).unwrap();
        let last_due = taking.due(timestamp(&avtpdus[239])).unwrap();
        for avtpdu in &avtpdus[1..] {
            assert!(taking.frame(&ethernet(avtpdu)));
        }
        let picture = pictures.try_recv().unwrap();
        assert_eq!(picture.missing, 1);
        let near = |at: Option<Instant>, due: Instant| {
            let at = at.unwrap();
            at.max(due) - at.min(due) < Duration::from_millis(1)
        };
        assert!(near(picture.at, first_due), "{:?}", picture.at);
        assert!(near(picture.last_at, last_due), "{:?}", picture.last_at);
    }

    /// esp-cam's 4:2:0 frames, three whole lines each.
    #[test]
    fn esp_cams_pictures_come_back() {
        let format = raw_format(StreamFormat(0x0701_1215_0140_00f0)).unwrap();
        let (mut taking, pictures, counts) = taking(format, 1);
        let picture: Vec<u8> = (0..480 * 240).map(|index| (index % 253) as u8).collect();
        let mut avtpdu = Vec::new();
        for (index, lines) in picture.chunks(480 * 3).enumerate() {
            build(
                &mut avtpdu,
                &Pdu {
                    stream_id: STREAM,
                    sequence: index as u8,
                    timestamp: (index == 0).then_some(1000),
                    active_pixels: 320,
                    total_lines: 240,
                    active: true,
                    field: false,
                    end_frame: index == 79,
                    evt: 0,
                    pull_down: false,
                    interlaced: false,
                    pixel_depth: 1,
                    pixel_format: 2,
                    frame_rate: 0x15,
                    colorspace: 1,
                    num_lines: 3,
                    line_seq: 0,
                    line_number: (index * 3 + 1) as u16,
                    payload: lines,
                },
            );
            assert!(taking.frame(&ethernet(&avtpdu)));
        }
        let taken = pictures.try_recv().unwrap();
        assert_eq!(taken.packing, Packing::Yuv420Pairs);
        assert_eq!((taken.data, taken.missing), (picture, 0));
        assert_eq!(counts.read(), [80, 0, 1, 0, 0, 0]);
    }

    /// Frames of another size or interlaced are refused; a full player
    /// skips pictures; with no player left, the thread stops.
    #[test]
    fn other_frames_are_refused() {
        let format = raw_format(basic_format(320, 240, 0x15)).unwrap();
        let wider = raw_format(basic_format(640, 240, 0x15)).unwrap();
        let mut packer = Packer::new(STREAM, wider, 50_000_000).unwrap();
        let (mut taking, pictures, counts) = taking(format, 1);
        for frame in packed(wider, &vec![0; 1280 * 240], &mut packer) {
            assert!(taking.frame(&frame));
        }
        assert_eq!(counts.refused(), 240);
        assert!(pictures.try_recv().is_err());
        let mut packer = Packer::new(STREAM, format, 50_000_000).unwrap();
        let picture = vec![0; 640 * 240];
        for _ in 0..2 {
            for frame in packed(format, &picture, &mut packer) {
                assert!(taking.frame(&frame));
            }
        }
        assert_eq!(counts.skipped.load(Ordering::Relaxed), 1);
        drop(pictures);
        let frames = packed(format, &picture, &mut packer);
        assert!(frames[..239].iter().all(|frame| taking.frame(frame)));
        assert!(!taking.frame(&frames[239]));
        let interlaced = RawFormat {
            interlaced: true,
            ..format
        };
        let (sink, _pictures) = sync_channel(1);
        let refused = Taking::new(STREAM, interlaced, sink, counts, MediaClock::monotonic());
        assert!(refused.is_none());
    }
}
