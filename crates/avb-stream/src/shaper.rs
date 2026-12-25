//! Keeps a stream's frames within its reservation, as the credit-based
//! shaper does (IEEE 802.1Q-2022, 34.6.1; AVB Core 3.4): each frame
//! takes its share of the reserved bandwidth, and the next waits for it.
//! A thread that woke late sends the frames it is behind with at the
//! reserved rate, rather than together.
//!
//! The reservation counts one octet a frame more than the stream sends,
//! so a stream behind catches up by that much with each frame: slowly.
//! What sends on it checks each frame's lateness against the time the
//! shaper gives, and leaves out what would come too late.

use std::time::Duration;

use avb_mrp::msrp::wire_octets;

/// The most credit a frame builds up while it waits for its thread: what
/// one gains behind the largest frame on a 100 Mb/s port, rounded up. The
/// everyday lateness of a thread's waking then costs a stream nothing,
/// and after a longer one no more than this is made up at once.
pub const MOST_CREDIT: Duration = Duration::from_micros(125);

/// One stream's shaper, its times all on one clock, as
/// [`avb_net::clock::monotonic_now`] reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shaper {
    slot: Duration,
    next: Duration,
}

impl Shaper {
    /// Shapes a stream that reserves `interval_frames` frames of at most
    /// `max_frame_size` octets of AVTP in each `interval` of its class.
    pub fn new(interval: Duration, interval_frames: u16, max_frame_size: u16) -> Self {
        let reserved = u128::from(wire_octets(max_frame_size));
        let nanos =
            interval.as_nanos() * (reserved - 1) / (reserved * u128::from(interval_frames.max(1)));
        Self {
            slot: Duration::from_nanos(u64::try_from(nanos).unwrap_or(u64::MAX)),
            next: Duration::ZERO,
        }
    }

    /// When a frame due at `due` may go: then, or once those before it
    /// have had their share.
    pub fn ready(&self, due: Duration) -> Duration {
        due.max(self.next)
    }

    /// The frame due at `due` went at `at`. One that fits its slot in
    /// less is counted as filling it, so the frames in an interval keep
    /// to the reservation as well as their octets.
    pub fn sent(&mut self, due: Duration, at: Duration) {
        let from = self.ready(due).max(at.saturating_sub(MOST_CREDIT));
        self.next = from + self.slot;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CLASS_A: Duration = Duration::from_micros(125);
    const MILLISECOND: Duration = Duration::from_millis(1);

    /// Frames of 2 channels in class A.
    fn stereo() -> Shaper {
        Shaper::new(CLASS_A, 1, 72)
    }

    /// Sends `count` frames due from `first` on, one each `period`, the
    /// thread running each `late(index)` after it could go; when each went.
    fn run(
        shaper: &mut Shaper,
        first: Duration,
        period: Duration,
        count: u32,
        late: impl Fn(u32) -> Duration,
    ) -> Vec<Duration> {
        let mut now = Duration::ZERO;
        (0..count)
            .map(|index| {
                let due = first + period * index;
                now = now.max(shaper.ready(due) + late(index));
                shaper.sent(due, now);
                now
            })
            .collect()
    }

    #[test]
    fn a_frame_takes_what_it_reserves_less_the_octet_over() {
        // 72 octets take 115 of the wire, of which one is over.
        assert_eq!(stereo().slot.as_nanos(), 125_000 * 114 / 115);
        // Two in each class B interval take half as long each.
        let video = Shaper::new(Duration::from_micros(250), 2, 1500);
        assert_eq!(video.slot.as_nanos(), 125_000 * 1542 / 1543);
    }

    #[test]
    fn frames_on_time_go_when_due() {
        let went = run(&mut stereo(), MILLISECOND, CLASS_A, 1000, |_| {
            Duration::ZERO
        });
        for (index, at) in went.iter().enumerate() {
            assert_eq!(*at, MILLISECOND + CLASS_A * index as u32);
        }
    }

    /// Waking late by less than the credit each time delays no frame
    /// more than that wake itself.
    #[test]
    fn everyday_lateness_does_not_add_up() {
        let late = |index: u32| Duration::from_micros(u64::from(index * 37 % 120));
        let went = run(&mut stereo(), MILLISECOND, CLASS_A, 10_000, late);
        for (index, at) in went.iter().enumerate() {
            let due = MILLISECOND + CLASS_A * index as u32;
            assert!(*at - due < Duration::from_micros(125), "{index}");
        }
    }

    #[test]
    fn after_a_long_wake_frames_go_at_the_reserved_rate() {
        let mut shaper = stereo();
        let slot = shaper.slot;
        let late = |index| {
            if index == 100 {
                MILLISECOND
            } else {
                Duration::ZERO
            }
        };
        let went = run(&mut shaper, MILLISECOND, CLASS_A, 2000, late);
        // The credit lets one more go early, and no others.
        for (index, at) in went.iter().enumerate().skip(100) {
            let least = slot * (index as u32 - 100);
            assert!(
                *at - went[100] >= least.saturating_sub(MOST_CREDIT),
                "{index}"
            );
        }
        // The millisecond, less the credit, is made up by an octet a frame.
        let over = CLASS_A - slot;
        let caught_up = 100
            + (MILLISECOND - MOST_CREDIT)
                .as_nanos()
                .div_ceil(over.as_nanos());
        let lateness = |index: usize| went[index] - (MILLISECOND + CLASS_A * index as u32);
        assert!(lateness(caught_up as usize - 10) > Duration::ZERO);
        assert_eq!(lateness(caught_up as usize + 1), Duration::ZERO);
    }

    /// Time with nothing to send earns nothing.
    #[test]
    fn a_pause_builds_no_credit() {
        let mut shaper = stereo();
        shaper.sent(MILLISECOND, MILLISECOND);
        let later = MILLISECOND * 500;
        shaper.sent(later, later);
        assert_eq!(shaper.ready(later), later + shaper.slot);
    }
}
