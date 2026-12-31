//! AVB for macOS apps in the App Sandbox, through a helper installed apart from them.
//!
//! An app calls [`connect`] and installs what it gets with avb-net's `broker::install`; nothing else about
//! its networking changes. The `avb-helper` program is the other side, a launchd agent.

#[cfg(target_os = "macos")]
mod client;
#[cfg(target_os = "macos")]
mod protocol;
#[cfg(all(target_os = "macos", feature = "server"))]
#[doc(hidden)]
pub mod server;
#[cfg(all(target_os = "macos", feature = "server"))]
mod timesync;
#[cfg(target_os = "macos")]
#[cfg_attr(not(feature = "server"), allow(dead_code))]
mod xpc;

#[cfg(target_os = "macos")]
pub use client::{Helper, Unavailable, connect, in_sandbox};

/// The network's time against this computer's clock.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Line {
    /// Nanoseconds of the clock `Instant` reads, as [`uptime`] gives them.
    pub uptime: u64,
    /// The gPTP time then, in nanoseconds.
    pub gptp: u64,
    /// gPTP nanoseconds in each of this computer's.
    pub rate: f64,
    pub grandmaster: u64,
}

impl Line {
    /// The gPTP time at `uptime`.
    pub fn gptp_at(&self, uptime: u64) -> Option<u64> {
        let since = i128::from(uptime) - i128::from(self.uptime);
        let extra = (since as f64 * (self.rate - 1.0)).round() as i128;
        u64::try_from(i128::from(self.gptp) + since + extra).ok()
    }

    /// The uptime at which gPTP time `gptp` comes.
    pub fn uptime_at(&self, gptp: u64) -> Option<u64> {
        let since = i128::from(gptp) - i128::from(self.gptp);
        let extra = (since as f64 * (1.0 / self.rate - 1.0)).round() as i128;
        u64::try_from(i128::from(self.uptime) + since + extra).ok()
    }
}

/// Nanoseconds of the clock every program on this Mac shares and `Instant` reads.
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
pub fn uptime() -> u64 {
    unsafe extern "C" {
        fn clock_gettime_nsec_np(clock: libc::clockid_t) -> u64;
    }
    // SAFETY: it reads a clock.
    unsafe { clock_gettime_nsec_np(libc::CLOCK_UPTIME_RAW) }
}

#[cfg(test)]
mod tests {
    use super::Line;

    #[test]
    fn a_line_goes_both_ways() {
        let line = Line {
            uptime: 5_000_000_000_000,
            gptp: 1_800_000_000_000_000_000,
            rate: 1.000_02,
            grandmaster: 1,
        };
        let later = line.gptp_at(5_001_000_000_000).unwrap();
        assert_eq!(later, 1_800_000_001_000_020_000);
        assert_eq!(
            line.gptp_at(4_999_000_000_000),
            Some(1_799_999_998_999_980_000)
        );
        assert!(line.uptime_at(later).unwrap().abs_diff(5_001_000_000_000) <= 1);
        assert_eq!(line.uptime_at(0), None);
    }
}
