//! Stream frames on macOS, through BPF devices: the one way to send and
//! take raw frames there, beside the system's own AVB stack, which keeps
//! the interface. A device bound to the interface sends whole frames as
//! written, their source address and VLAN tag included, and hands over
//! the frames its filter keeps, tags kept. There is no queue that holds a
//! frame until a time, so a talker paces its frames itself.

use std::io;
use std::mem::{size_of, zeroed};
use std::os::fd::{AsFd, AsRawFd, RawFd};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use crate::MacAddress;
use crate::broker::{Capture, Kind};

/// How long before a departure `send_at` stops sleeping and waits out the
/// rest awake, as a sleep can end that much late.
const AWAKE_BEFORE: Duration = Duration::from_micros(200);

/// Waits up to `wait` (forever when `None`) for any of `fds` to have
/// frames to read, giving the places of those that have. BPF devices are
/// waited on with select: macOS's poll takes no devices.
fn readable(fds: &[RawFd], wait: Option<Duration>) -> io::Result<Vec<usize>> {
    // SAFETY: fd_set is plain data, valid when zeroed.
    let mut set: libc::fd_set = unsafe { zeroed() };
    let mut highest = -1;
    for &fd in fds {
        if !(0..libc::FD_SETSIZE as RawFd).contains(&fd) {
            return Err(io::Error::other("a descriptor past FD_SETSIZE"));
        }
        // SAFETY: `fd` is below FD_SETSIZE, and `set` lives through it.
        unsafe { libc::FD_SET(fd, &raw mut set) };
        highest = highest.max(fd);
    }
    let mut time = wait.map(|wait| libc::timeval {
        tv_sec: wait.as_secs().min(i64::MAX as u64) as libc::time_t,
        tv_usec: wait.subsec_micros() as libc::suseconds_t,
    });
    let timeout = time
        .as_mut()
        .map_or(std::ptr::null_mut(), std::ptr::from_mut);
    // SAFETY: `set` and `timeout` are valid through the call.
    let ready = unsafe {
        libc::select(
            highest + 1,
            &raw mut set,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            timeout,
        )
    };
    if ready < 0 {
        let error = io::Error::last_os_error();
        return match error.kind() {
            io::ErrorKind::Interrupted => Ok(Vec::new()),
            _ => Err(error),
        };
    }
    Ok(fds
        .iter()
        .enumerate()
        // SAFETY: `set` was filled by select for these descriptors.
        .filter(|(_, fd)| unsafe { libc::FD_ISSET(**fd, &raw const set) })
        .map(|(place, _)| place)
        .collect())
}

pub fn paced_frames(_interface: &str) -> Option<u32> {
    None
}

pub struct FrameSender {
    device: Capture,
}

impl FrameSender {
    pub fn open(interface: &str) -> io::Result<Self> {
        Ok(Self {
            device: Capture::open(interface, Kind::Send)?,
        })
    }

    pub fn send(&self, frame: &[u8]) -> io::Result<()> {
        // SAFETY: `frame` is valid for its length through the call.
        let written = unsafe {
            libc::write(
                self.device.as_fd().as_raw_fd(),
                frame.as_ptr().cast(),
                frame.len(),
            )
        };
        if written < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub fn time_departures(&self) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "macOS holds no frame until its departure",
        ))
    }

    pub fn send_at(&self, frame: &[u8], departure: u64) -> io::Result<()> {
        let departure = Duration::from_nanos(departure);
        loop {
            let left = departure.saturating_sub(crate::clock::monotonic_now());
            if left.is_zero() {
                break;
            }
            if left > AWAKE_BEFORE {
                std::thread::sleep(left - AWAKE_BEFORE);
            } else {
                std::hint::spin_loop();
            }
        }
        self.send(frame)
    }

    pub fn open_for_card(_interface: &str) -> io::Result<Self> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "macOS has no launch times on the card",
        ))
    }

    pub fn launch_on_card(&self, _on: bool) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "macOS has no launch times on the card",
        ))
    }

    pub fn missed_launches(&self) -> u64 {
        0
    }
}

/// Frames read from the device and not yet handed out.
struct Pending {
    data: Vec<u8>,
    start: usize,
    end: usize,
}

impl Pending {
    /// The next whole frame read and not handed out, if any: each after
    /// its header, the next header aligned to four octets
    /// (`BPF_WORDALIGN`, which on macOS is `int32_t`'s).
    fn next(&mut self) -> Option<(usize, usize)> {
        if !self.has_more() {
            return None;
        }
        let at = self.start;
        // SAFETY: a whole header lies within the data read, and is read
        // unaligned.
        let header: libc::bpf_hdr =
            unsafe { std::ptr::read_unaligned(self.data.as_ptr().add(at).cast()) };
        let start = at + usize::from(header.bh_hdrlen);
        let end = start + header.bh_caplen as usize;
        if end > self.end {
            self.start = self.end;
            return None;
        }
        self.start = ((end + 3) & !3).min(self.end);
        Some((start, end))
    }

    fn has_more(&self) -> bool {
        self.start + size_of::<libc::bpf_hdr>() <= self.end
    }
}

pub struct FrameReceiver {
    device: Capture,
    pending: Mutex<Pending>,
    /// The device's drop count when last asked.
    dropped_before: AtomicU32,
}

impl FrameReceiver {
    pub fn open(interface: &str, subtype: u8, destinations: &[MacAddress]) -> io::Result<Self> {
        let first = destinations[0];
        let kind = Kind::Stream {
            subtype,
            destinations: [first, *destinations.get(1).unwrap_or(&first)],
        };
        let device = Capture::open(interface, kind)?;
        let length = device.buffer() as usize;
        let dropped = device.dropped().unwrap_or(0);
        Ok(Self {
            device,
            pending: Mutex::new(Pending {
                data: vec![0; length],
                start: 0,
                end: 0,
            }),
            dropped_before: AtomicU32::new(dropped),
        })
    }

    pub fn dropped(&self) -> u64 {
        let Ok(dropped) = self.device.dropped() else {
            return 0;
        };
        let before = self.dropped_before.swap(dropped, Ordering::Relaxed);
        u64::from(dropped.wrapping_sub(before))
    }

    pub fn receive(
        &self,
        buffer: &mut [u8],
        timeout: Option<Duration>,
    ) -> io::Result<Option<usize>> {
        let deadline = timeout.map(|timeout| Instant::now() + timeout);
        let mut pending = self
            .pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        loop {
            if let Some((start, end)) = pending.next() {
                let length = (end - start).min(buffer.len());
                buffer[..length].copy_from_slice(&pending.data[start..start + length]);
                return Ok(Some(length));
            }
            // Out of time, the device is still looked at once without
            // waiting.
            let wait = deadline.map(|deadline| deadline.saturating_duration_since(Instant::now()));
            if readable(&[self.device.as_fd().as_raw_fd()], wait)?.is_empty() {
                return Ok(None);
            }
            let capacity = pending.data.len();
            // SAFETY: the buffer is valid for its whole length through the
            // call.
            let read = unsafe {
                libc::read(
                    self.device.as_fd().as_raw_fd(),
                    pending.data.as_mut_ptr().cast(),
                    capacity,
                )
            };
            if read < 0 {
                let error = io::Error::last_os_error();
                return match error.kind() {
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted => Ok(None),
                    _ => Err(error),
                };
            }
            pending.start = 0;
            pending.end = read as usize;
        }
    }

    pub fn ready(receivers: &[&Self], timeout: Option<Duration>) -> io::Result<Vec<usize>> {
        // Frames already read are ready without waiting.
        let held: Vec<usize> = receivers
            .iter()
            .enumerate()
            .filter(|(_, receiver)| {
                receiver
                    .pending
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .has_more()
            })
            .map(|(place, _)| place)
            .collect();
        let wait = if held.is_empty() {
            timeout
        } else {
            Some(Duration::ZERO)
        };
        let fds: Vec<RawFd> = receivers
            .iter()
            .map(|receiver| receiver.device.as_fd().as_raw_fd())
            .collect();
        let mut ready = readable(&fds, wait)?;
        ready.extend(held);
        ready.sort_unstable();
        ready.dedup();
        Ok(ready)
    }
}
