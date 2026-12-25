//! The thread that takes a video stream's frames from the port: frames
//! of compressed video sent to the stream's address, the stream's own
//! among them, put back together picture by picture, each timed by its
//! presentation time on gPTP, and handed to the player watching.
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

use atdecc::stream_format::{Cvf, FormatKind, StreamFormat};
use avb_net::MacAddress;
use avb_net::stream::FrameReceiver;

use crate::MediaClock;
use crate::cvf::{self, Codec, Coded, Counts, h264, jpeg, unwrap_timestamp};

/// The longest a read waits, so the thread sees it should stop.
const WAIT: Duration = Duration::from_millis(100);

/// A stream's frames being taken. Dropping it stops the thread.
pub struct Receiving {
    /// The address the stream is sent to.
    pub destination: MacAddress,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Receiving {
    /// Takes the frames of `stream_id` sent to `destination` on
    /// `interface` into `sink`, counting them in `counts`, each picture
    /// timed by gptpd's time for `interface`.
    pub fn start(
        interface: &str,
        stream_id: u64,
        destination: MacAddress,
        sink: SyncSender<Coded>,
        counts: Arc<Counts>,
    ) -> io::Result<Self> {
        let clock = MediaClock::gptpd(interface);
        Self::start_with_clock(interface, stream_id, destination, sink, counts, clock)
    }

    /// As [`start`](Self::start), each picture timed by `clock` instead:
    /// where no gptpd runs, as on macOS, one an app's own gPTP time feeds
    /// ([`MediaClock::from_line`]).
    pub fn start_with_clock(
        interface: &str,
        stream_id: u64,
        destination: MacAddress,
        sink: SyncSender<Coded>,
        counts: Arc<Counts>,
        clock: MediaClock,
    ) -> io::Result<Self> {
        Self::spawn(
            interface,
            destination,
            Taking::new(stream_id, sink, counts, clock),
        )
    }

    /// As [`start_with_clock`](Self::start_with_clock), taking only pictures of `format`, the stream's format.
    pub fn start_with_format(
        interface: &str,
        stream_id: u64,
        destination: MacAddress,
        format: StreamFormat,
        sink: SyncSender<Coded>,
        counts: Arc<Counts>,
        clock: MediaClock,
    ) -> io::Result<Self> {
        let mut taking = Taking::new(stream_id, sink, counts, clock);
        taking.only_format(format);
        Self::spawn(interface, destination, taking)
    }

    fn spawn(interface: &str, destination: MacAddress, mut taking: Taking) -> io::Result<Self> {
        let receiver = FrameReceiver::open(interface, cvf::SUBTYPE, &[destination])?;
        let stop = Arc::new(AtomicBool::new(false));
        let stopping = stop.clone();
        let thread = std::thread::Builder::new()
            .name("avb-video".into())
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
    sink: SyncSender<Coded>,
    counts: Arc<Counts>,
    clock: MediaClock,
    h264: h264::Depacketizer,
    jpeg: jpeg::Depacketizer,
    last: Option<u8>,
    /// The only codec taken, where the stream's format is known.
    codec: Option<Codec>,
    /// The picture's presentation time, from its frames so far.
    timestamp: Option<u32>,
    /// A picture was skipped as the player had no room: the next to go
    /// is a key picture, which needs none before it.
    resync: bool,
}

impl Taking {
    /// Takes `stream_id`'s pictures into `sink`, counted in `counts`,
    /// each due by `clock`.
    pub fn new(
        stream_id: u64,
        sink: SyncSender<Coded>,
        counts: Arc<Counts>,
        clock: MediaClock,
    ) -> Self {
        Self {
            stream_id,
            sink,
            counts,
            clock,
            h264: h264::Depacketizer::new(),
            jpeg: jpeg::Depacketizer::new(),
            last: None,
            codec: None,
            timestamp: None,
            resync: false,
        }
    }

    /// Takes only pictures of `format`: its codec, and for MJPEG its type and picture size.
    pub fn only_format(&mut self, format: StreamFormat) {
        let Some(video) = cvf::video_format(format) else {
            return;
        };
        self.codec = Some(video.codec);
        if let Some((width, height)) = video.size {
            self.jpeg.only_size(width, height);
        }
        if let FormatKind::Cvf(Cvf::Mjpeg(jpeg)) = format.kind() {
            self.jpeg.only_kind(jpeg.jpeg_type);
        }
    }

    /// Takes one Ethernet frame; whether anyone still watches.
    pub fn frame(&mut self, frame: &[u8]) -> bool {
        let Some(pdu) = cvf::avtpdu(frame).and_then(cvf::parse) else {
            return true;
        };
        if pdu.stream_id != self.stream_id || self.codec.is_some_and(|codec| codec != pdu.codec) {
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
        // The presentation time is the AVTP time alone, as `h264_timestamp` is RFC 6184's 90 kHz clock.
        if let Some(timestamp) = pdu.timestamp {
            self.timestamp = Some(timestamp);
        }
        let picture = match pdu.codec {
            Codec::H264 => self
                .h264
                .push_timed(
                    pdu.sequence,
                    pdu.payload,
                    pdu.marker,
                    pdu.h264_timestamp.or(pdu.timestamp),
                )
                .map(|unit| (unit.data, unit.key)),
            Codec::Mjpeg => self
                .jpeg
                .push(pdu.sequence, pdu.payload, pdu.marker)
                .map(|jpeg| (jpeg, true)),
        };
        counts
            .dropped
            .store(self.h264.dropped + self.jpeg.dropped, Ordering::Relaxed);
        if pdu.marker {
            let timestamp = self.timestamp.take();
            let Some((data, key)) = picture else {
                return true;
            };
            let at = timestamp.and_then(|timestamp| self.due(timestamp));
            counts.pictures.fetch_add(1, Ordering::Relaxed);
            if self.resync && !key {
                counts.skipped.fetch_add(1, Ordering::Relaxed);
                return true;
            }
            let coded = Coded {
                codec: pdu.codec,
                data,
                key,
                at,
            };
            match self.sink.try_send(coded) {
                Ok(()) => self.resync = false,
                Err(TrySendError::Full(_)) => {
                    counts.skipped.fetch_add(1, Ordering::Relaxed);
                    self.resync = true;
                }
                Err(TrySendError::Disconnected(_)) => return false,
            }
        }
        true
    }

    /// When a picture of presentation time `timestamp` is due on this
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
            self.counts.late.fetch_add(1, Ordering::Relaxed);
            Some(instant.checked_sub(now - then).unwrap_or(instant))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::cvf::Pdu;

    const STREAM: u64 = 0x8c1f_6436_c180_0000;

    fn frame(sequence: u8, payload: &[u8], marker: bool, stream_id: u64) -> Vec<u8> {
        let mut avtpdu = Vec::new();
        cvf::build(
            &mut avtpdu,
            &Pdu {
                stream_id,
                sequence,
                timestamp: marker.then_some(1000),
                h264_timestamp: Some(1000),
                codec: Codec::H264,
                marker,
                payload,
            },
        );
        let mut frame = vec![0x91, 0xe0, 0xf0, 0, 0x12, 1, 0, 1, 2, 3, 4, 5, 0x22, 0xf0];
        frame.extend_from_slice(&avtpdu);
        frame
    }

    /// Pictures of the stream reach the player; another stream's frames,
    /// a lost frame and a full player are counted, not handed on.
    #[test]
    fn a_streams_pictures_are_taken_and_counted() {
        let (sink, pictures) = std::sync::mpsc::sync_channel(1);
        let counts = Arc::new(Counts::default());
        let mut taking = Taking::new(STREAM, sink, counts.clone(), MediaClock::monotonic());
        let idr = [0x65, 1, 2, 3];
        assert!(taking.frame(&frame(0, &[0x67, 1], false, STREAM)));
        assert!(taking.frame(&frame(1, &[0x68, 2], false, STREAM)));
        assert!(taking.frame(&frame(2, &idr, true, STREAM)));
        assert!(taking.frame(&frame(50, &idr, true, 99)));
        let coded = pictures.try_recv().unwrap();
        assert_eq!(coded.codec, Codec::H264);
        assert!(coded.key);
        assert_eq!(
            coded.data,
            [
                0, 0, 0, 1, 0x67, 1, 0, 0, 0, 1, 0x68, 2, 0, 0, 0, 1, 0x65, 1, 2, 3
            ]
        );
        // gPTP time is not kept by the monotonic clock: shown as it comes.
        assert_eq!(coded.at, None);
        // Frame 3 lost, its picture left out; then two pictures, of which
        // the player has room for one.
        assert!(taking.frame(&frame(4, &idr, true, STREAM)));
        assert!(taking.frame(&frame(5, &idr, true, STREAM)));
        assert!(taking.frame(&frame(6, &idr, true, STREAM)));
        assert_eq!(counts.read(), [6, 1, 3, 1, 0, 1]);
        // With room again, a picture that needs the one skipped waits for
        // the next key picture.
        assert!(pictures.try_recv().unwrap().key);
        assert!(taking.frame(&frame(7, &[0x41, 9], true, STREAM)));
        assert!(pictures.try_recv().is_err());
        assert!(taking.frame(&frame(8, &idr, true, STREAM)));
        assert!(pictures.try_recv().unwrap().key);
        assert_eq!(counts.read(), [8, 1, 5, 1, 0, 2]);
        drop(pictures);
        assert!(!taking.frame(&frame(9, &idr, true, STREAM)));
    }

    /// The presentation time comes from the AVTP time, not a 90 kHz `h264_timestamp`.
    #[test]
    fn the_avtp_time_times_the_picture() {
        let (sink, pictures) = std::sync::mpsc::sync_channel(4);
        let counts = Arc::new(Counts::default());
        let mut taking = Taking::new(STREAM, sink, counts, MediaClock::monotonic());
        let mut avtpdu = Vec::new();
        for (sequence, (payload, marker)) in [
            (&[0x67u8, 1][..], false),
            (&[0x68, 2], false),
            (&[0x65, 0x88, 3], true),
        ]
        .into_iter()
        .enumerate()
        {
            cvf::build(
                &mut avtpdu,
                &Pdu {
                    stream_id: STREAM,
                    sequence: sequence as u8,
                    timestamp: marker.then_some(5000),
                    h264_timestamp: Some(90_000),
                    codec: Codec::H264,
                    marker,
                    payload,
                },
            );
            let mut frame = vec![0x91, 0xe0, 0xf0, 0, 0x12, 1, 0, 1, 2, 3, 4, 5, 0x22, 0xf0];
            frame.extend_from_slice(&avtpdu);
            assert!(taking.frame(&frame));
            if !marker {
                assert_eq!(taking.timestamp, None);
            }
        }
        assert!(pictures.try_recv().unwrap().key);
    }

    /// A stream bound as MJPEG takes no H.264 frames.
    #[test]
    fn frames_of_another_codec_are_ignored() {
        let (sink, pictures) = std::sync::mpsc::sync_channel(4);
        let counts = Arc::new(Counts::default());
        let mut taking = Taking::new(STREAM, sink, counts.clone(), MediaClock::monotonic());
        taking.only_format(cvf::mjpeg_format(1, 1280, 720));
        assert!(taking.frame(&frame(0, &[0x67, 1], false, STREAM)));
        assert!(taking.frame(&frame(1, &[0x65, 0x88, 3], true, STREAM)));
        assert!(pictures.try_recv().is_err());
        assert_eq!(counts.read()[0], 0);
    }
}
