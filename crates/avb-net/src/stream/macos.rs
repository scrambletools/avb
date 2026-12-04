//! Stream frames on macOS, through BPF devices: the one way to send and
//! take raw frames there, beside the system's own AVB stack, which keeps
//! the interface. A device bound to the interface sends whole frames as
//! written, their source address and VLAN tag included, and hands over
//! the frames its filter keeps, tags kept. There is no queue that holds a
//! frame until a time, so a talker paces its frames itself.

use std::io;
use std::mem::{size_of, zeroed};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use super::{ETHERTYPE_AVTP, ETHERTYPE_VLAN};
use crate::MacAddress;

/// `BIOCSSEESENT`: whether the device also sees frames this computer
/// sends.
const SEE_SENT: libc::c_ulong = 0x8004_4277;
/// A receiver's capture buffer asked for, which the system caps at its
/// own most (`debug.bpf_maxbufsize`): room for a reader held up a while.
const RECEIVE_BUFFER: u32 = 1 << 20;
/// A sender's, which reads nothing.
const SEND_BUFFER: u32 = 1 << 12;
/// How long before a departure `send_at` stops sleeping and waits out the
/// rest awake, as a sleep can end that much late.
const AWAKE_BEFORE: Duration = Duration::from_micros(200);

/// One instruction of a BPF program (`struct bpf_insn`).
#[repr(C)]
#[derive(Clone, Copy)]
struct Instruction {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

/// A BPF program (`struct bpf_program`).
#[repr(C)]
struct Program {
    length: u32,
    instructions: *mut Instruction,
}

/// A device's counts (`struct bpf_stat`).
#[repr(C)]
#[derive(Default)]
struct Stats {
    received: u32,
    dropped: u32,
}

fn step(code: u16, jt: u8, jf: u8, k: u32) -> Instruction {
    Instruction { code, jt, jf, k }
}

/// An interface request naming `interface`.
fn request(interface: &str) -> io::Result<libc::ifreq> {
    // SAFETY: ifreq is plain data, valid when zeroed.
    let mut request: libc::ifreq = unsafe { zeroed() };
    let bytes = interface.as_bytes();
    if bytes.is_empty() || bytes.len() >= request.ifr_name.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("no interface named {interface}"),
        ));
    }
    for (place, &byte) in request.ifr_name.iter_mut().zip(bytes) {
        *place = byte as libc::c_char;
    }
    Ok(request)
}

/// A BPF request taking a pointer to a `u_int`.
fn control(fd: &OwnedFd, code: libc::c_ulong, value: &mut u32) -> io::Result<()> {
    // SAFETY: each request used here takes a pointer to a u_int, which
    // lives through the call.
    if unsafe { libc::ioctl(fd.as_raw_fd(), code, std::ptr::from_mut(value)) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn set_filter(fd: &OwnedFd, instructions: &mut [Instruction]) -> io::Result<()> {
    let mut program = Program {
        length: instructions.len() as u32,
        instructions: instructions.as_mut_ptr(),
    };
    // SAFETY: `program` points at `instructions`, which both live through
    // the call; the system copies the program.
    if unsafe { libc::ioctl(fd.as_raw_fd(), libc::BIOCSETF, &raw mut program) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// The first BPF device free, bound to `interface` with a buffer of
/// `buffer` octets asked for, and the buffer it got.
fn open_device(interface: &str, buffer: u32) -> io::Result<(OwnedFd, u32)> {
    let mut denied = false;
    let mut found = None;
    for index in 0..256 {
        let path = format!("/dev/bpf{index}\0");
        // SAFETY: `path` is NUL-terminated and lives through the call.
        let raw = unsafe { libc::open(path.as_ptr().cast(), libc::O_RDWR | libc::O_CLOEXEC) };
        if raw >= 0 {
            // SAFETY: `raw` is a descriptor this function just opened.
            found = Some(unsafe { OwnedFd::from_raw_fd(raw) });
            break;
        }
        match io::Error::last_os_error().raw_os_error() {
            Some(libc::EBUSY) => {}
            Some(libc::EACCES | libc::EPERM) => denied = true,
            Some(libc::ENOENT) => break,
            _ => {}
        }
    }
    let Some(fd) = found else {
        return Err(if denied {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                crate::Blocked::CaptureDevices,
            )
        } else {
            io::Error::other("no free /dev/bpf device")
        });
    };
    // The buffer is sized before the device is bound.
    let mut size = buffer;
    control(&fd, libc::BIOCSBLEN, &mut size)?;
    let mut bound = request(interface)?;
    // SAFETY: `bound` is a valid ifreq that lives through the call.
    if unsafe { libc::ioctl(fd.as_raw_fd(), libc::BIOCSETIF, &raw mut bound) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut length = 0;
    control(&fd, libc::BIOCGBLEN, &mut length)?;
    Ok((fd, length))
}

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
    fd: OwnedFd,
}

impl FrameSender {
    pub fn open(interface: &str) -> io::Result<Self> {
        let (fd, _) = open_device(interface, SEND_BUFFER)?;
        // The frames written carry their own source address; and the
        // device keeps none of the interface's, as it reads none.
        control(&fd, libc::BIOCSHDRCMPLT, &mut 1)?;
        control(&fd, SEE_SENT, &mut 0)?;
        set_filter(&fd, &mut [step(0x06, 0, 0, 0)])?; // ret #0
        Ok(Self { fd })
    }

    pub fn send(&self, frame: &[u8]) -> io::Result<()> {
        // SAFETY: `frame` is valid for its length through the call.
        let written =
            unsafe { libc::write(self.fd.as_raw_fd(), frame.as_ptr().cast(), frame.len()) };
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
    fd: OwnedFd,
    pending: Mutex<Pending>,
    /// The device's drop count when last asked.
    dropped_before: AtomicU32,
}

impl FrameReceiver {
    pub fn open(interface: &str, subtype: u8, destinations: &[MacAddress]) -> io::Result<Self> {
        let (fd, length) = open_device(interface, RECEIVE_BUFFER)?;
        control(&fd, libc::BIOCIMMEDIATE, &mut 1)?;
        // Not the frames this computer sends, as its own talkers'.
        control(&fd, SEE_SENT, &mut 0)?;
        // The destination, either of two, then the AVTP subtype, after a
        // VLAN tag or not: the program a Linux socket takes, which BPF
        // runs on the frame from its destination address on.
        let halves = |mac: MacAddress| {
            let mac = mac.0;
            (
                u32::from_be_bytes([mac[0], mac[1], mac[2], mac[3]]),
                u32::from(u16::from_be_bytes([mac[4], mac[5]])),
            )
        };
        let (high, low) = halves(destinations[0]);
        // With one destination the second test repeats the first.
        let (other_high, other_low) = halves(*destinations.get(1).unwrap_or(&destinations[0]));
        let mut program = [
            step(0x20, 0, 0, 0),                         // 0: ld [0]
            step(0x15, 0, 2, high),                      // 1: jeq #first[0..4], else 4
            step(0x28, 0, 0, 4),                         // 2: ldh [4]
            step(0x15, 4, 0, low),                       // 3: jeq #first[4..6], 8
            step(0x20, 0, 0, 0),                         // 4: ld [0]
            step(0x15, 0, 12, other_high),               // 5: jeq #second[0..4], else 18
            step(0x28, 0, 0, 4),                         // 6: ldh [4]
            step(0x15, 0, 10, other_low),                // 7: jeq #second[4..6], else 18
            step(0x28, 0, 0, 12),                        // 8: ldh [12]
            step(0x15, 0, 2, u32::from(ETHERTYPE_AVTP)), // 9: jeq #avtp
            step(0x30, 0, 0, 14),                        // 10: ldb [14]
            step(0x05, 0, 0, 4),                         // 11: ja 16
            step(0x15, 0, 5, u32::from(ETHERTYPE_VLAN)), // 12: jeq #vlan
            step(0x28, 0, 0, 16),                        // 13: ldh [16]
            step(0x15, 0, 3, u32::from(ETHERTYPE_AVTP)), // 14: jeq #avtp
            step(0x30, 0, 0, 18),                        // 15: ldb [18]
            step(0x15, 0, 1, u32::from(subtype)),        // 16: jeq #subtype
            step(0x06, 0, 0, u32::MAX),                  // 17: ret #-1
            step(0x06, 0, 0, 0),                         // 18: ret #0
        ];
        set_filter(&fd, &mut program)?;
        // A group address the interface takes only for root, and a stream
        // tagged with a VLAN the system has not set up perhaps not at all:
        // promiscuous, the device has every frame, which the filter sorts.
        // A device stays promiscuous until it closes.
        // SAFETY: BIOCPROMISC takes no argument.
        if unsafe { libc::ioctl(fd.as_raw_fd(), libc::BIOCPROMISC as _) } < 0 {
            return Err(io::Error::last_os_error());
        }
        // The counts start from here.
        let mut stats = Stats::default();
        // SAFETY: `stats` is a bpf_stat that lives through the call.
        unsafe { libc::ioctl(fd.as_raw_fd(), libc::BIOCGSTATS, &raw mut stats) };
        Ok(Self {
            fd,
            pending: Mutex::new(Pending {
                data: vec![0; length.max(SEND_BUFFER) as usize],
                start: 0,
                end: 0,
            }),
            dropped_before: AtomicU32::new(stats.dropped),
        })
    }

    pub fn dropped(&self) -> u64 {
        let mut stats = Stats::default();
        // SAFETY: `stats` is a bpf_stat that lives through the call.
        if unsafe { libc::ioctl(self.fd.as_raw_fd(), libc::BIOCGSTATS, &raw mut stats) } < 0 {
            return 0;
        }
        let before = self.dropped_before.swap(stats.dropped, Ordering::Relaxed);
        u64::from(stats.dropped.wrapping_sub(before))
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
            if readable(&[self.fd.as_raw_fd()], wait)?.is_empty() {
                return Ok(None);
            }
            let capacity = pending.data.len();
            // SAFETY: the buffer is valid for its whole length through the
            // call.
            let read = unsafe {
                libc::read(
                    self.fd.as_raw_fd(),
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
            .map(|receiver| receiver.fd.as_raw_fd())
            .collect();
        let mut ready = readable(&fds, wait)?;
        ready.extend(held);
        ready.sort_unstable();
        ready.dedup();
        Ok(ready)
    }
}
