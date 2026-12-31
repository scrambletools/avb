#![allow(unsafe_code)]

use std::ffi::{CStr, c_int};
use std::time::{Duration, Instant};

use objc2::msg_send;
use objc2::rc::Retained;
use objc2::runtime::{AnyClass, AnyObject};

use crate::Line;

const FRAMEWORK: &CStr = c"/System/Library/PrivateFrameworks/TimeSync.framework/TimeSync";
const MANAGER_WAIT: u64 = 2_000_000_000;
const RETRY: Duration = Duration::from_secs(5);
/// A clock's state while it follows a grandmaster.
const LOCKED: c_int = 2;
/// How far back the time is read to find its rate.
const RATE_SPAN: u64 = 1_000_000_000;

#[repr(C)]
struct Timebase {
    numer: u32,
    denom: u32,
}

unsafe extern "C" {
    fn mach_absolute_time() -> u64;
    fn mach_timebase_info(info: *mut Timebase) -> c_int;
}

/// The AVB domain's clock as macOS keeps it, looked for until AVB is on.
#[derive(Default)]
pub struct TimeSync {
    clock: Option<Clock>,
    tried: Option<Instant>,
}

struct Clock {
    object: Retained<AnyObject>,
    identifier: u64,
    numer: u64,
    denom: u64,
}

impl TimeSync {
    pub fn line(&mut self) -> Option<Line> {
        if let Some(line) = self.clock.as_ref().and_then(Clock::line) {
            return Some(line);
        }
        if self.tried.is_none_or(|tried| tried.elapsed() >= RETRY) {
            let identifier = identifier();
            if self.clock.as_ref().map(|clock| clock.identifier) != identifier {
                self.clock = identifier.and_then(Clock::open);
            }
            self.tried = Some(Instant::now());
        }
        self.clock.as_ref().and_then(Clock::line)
    }
}

/// The AVB domain's clock's name, with AVB on for a port.
fn identifier() -> Option<u64> {
    // SAFETY: the path is a C string, and the framework is never closed.
    if unsafe { libc::dlopen(FRAMEWORK.as_ptr(), libc::RTLD_NOW) }.is_null() {
        return None;
    }
    let class = AnyClass::get(c"TSgPTPManager")?;
    // SAFETY: the messages and their types are the framework's own.
    let identifier: u64 = unsafe {
        let manager: Option<Retained<AnyObject>> =
            msg_send![class, sharedgPTPManagerSyncWithTimeout: MANAGER_WAIT];
        msg_send![&*manager?, avbPTPInstance0ClockIdentifier]
    };
    (identifier != 0).then_some(identifier)
}

impl Clock {
    fn open(identifier: u64) -> Option<Self> {
        let class = AnyClass::get(c"TSClockManager")?;
        // SAFETY: the messages and their types are the framework's own.
        let object: Option<Retained<AnyObject>> = unsafe {
            let manager: Option<Retained<AnyObject>> =
                msg_send![class, sharedClockManagerSyncWithTimeout: MANAGER_WAIT];
            msg_send![&*manager?, clockWithClockIdentifier: identifier]
        };
        let mut timebase = Timebase { numer: 0, denom: 0 };
        // SAFETY: it fills the struct it is given.
        if unsafe { mach_timebase_info(&raw mut timebase) } != 0 || timebase.denom == 0 {
            return None;
        }
        Some(Self {
            object: object?,
            identifier,
            numer: timebase.numer.into(),
            denom: timebase.denom.into(),
        })
    }

    fn line(&self) -> Option<Line> {
        // SAFETY: an int property of the clock.
        let state: c_int = unsafe { msg_send![&*self.object, lockState] };
        if state != LOCKED {
            return None;
        }
        // SAFETY: it reads the clock.
        let ticks = unsafe { mach_absolute_time() };
        let span =
            u64::try_from(u128::from(RATE_SPAN) * u128::from(self.denom) / u128::from(self.numer))
                .ok()?;
        let (gptp, grandmaster) = self.gptp_at(ticks)?;
        let (before, _) = self.gptp_at(ticks.checked_sub(span)?)?;
        Some(Line {
            uptime: self.nanoseconds(ticks),
            gptp,
            rate: gptp.checked_sub(before)? as f64 / self.nanoseconds(span) as f64,
            grandmaster,
        })
    }

    fn gptp_at(&self, ticks: u64) -> Option<(u64, u64)> {
        let (mut grandmaster, mut port) = (0u64, 0u16);
        // SAFETY: the clock's conversion, which fills in the grandmaster and port it used.
        let gptp: u64 = unsafe {
            msg_send![
                &*self.object,
                convertFromMachAbsoluteToDomainTime: ticks,
                grandmasterUsed: &mut grandmaster,
                portNumber: &mut port
            ]
        };
        (gptp != 0 && grandmaster != 0).then_some((gptp, grandmaster))
    }

    fn nanoseconds(&self, ticks: u64) -> u64 {
        (u128::from(ticks) * u128::from(self.numer) / u128::from(self.denom)) as u64
    }
}
