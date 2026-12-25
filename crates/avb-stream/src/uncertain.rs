//! AVTP's tu bit: a stream's timestamps may be off, as while its talker
//! follows no grandmaster or has just changed to another (IEEE 1722-2016,
//! 4.4.4.7; AVB Core 2.3). [`crate::MediaClock::uncertain`] says when a
//! talker here sets it.

use std::time::{Duration, Instant};

use crate::crf;

/// How long after a change of grandmaster a talker keeps the bit set, and
/// how long after it is cleared a listener's media clock still runs free.
pub(crate) const HOLD: Duration = Duration::from_millis(250);

/// The longest a listener's media clock runs free: a talker that keeps the
/// bit set longer has no better time to give, so its own is followed.
const MOST_FREE: Duration = Duration::from_secs(5);

/// Where a stream's AVTPDU has the bit: a media clock's beside its version,
/// any other's in the octet after its sequence number.
fn place(pdu: &[u8]) -> usize {
    match pdu.first() {
        Some(&crf::SUBTYPE) => 1,
        _ => 3,
    }
}

/// Sets or clears the tu bit of a stream's AVTPDU.
pub fn mark(pdu: &mut [u8], uncertain: bool) {
    let place = place(pdu);
    if let Some(octet) = pdu.get_mut(place) {
        *octet = *octet & !0x01 | u8::from(uncertain);
    }
}

/// Whether a stream's AVTPDU has the tu bit set.
pub fn marked(pdu: &[u8]) -> bool {
    pdu.get(place(pdu)).is_some_and(|octet| octet & 0x01 != 0)
}

/// Whether a listener's media clock runs free, from the frames it takes.
#[derive(Debug, Default)]
pub(crate) struct FreeRun {
    marked: bool,
    /// When the bit was first set, and last seen set.
    span: Option<(Instant, Instant)>,
}

impl FreeRun {
    /// Takes a frame's bit: whether it changed from the frame before.
    pub(crate) fn take(&mut self, now: Instant, marked: bool) -> bool {
        if marked {
            let since = self.span.map_or(now, |(since, _)| since);
            self.span = Some((since, now));
        } else if self.span.is_some_and(|(_, last)| now - last >= HOLD) {
            self.span = None;
        }
        std::mem::replace(&mut self.marked, marked) != marked
    }

    /// Whether the clock runs free at the frame last taken, at `now`.
    pub(crate) fn runs(&self, now: Instant) -> bool {
        self.span.is_some_and(|(since, _)| now - since < MOST_FREE)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_bit_stands_where_each_subtype_has_it() {
        let mut aaf = [0u8; 24];
        aaf[0] = crate::aaf::SUBTYPE;
        aaf[1] = 0x81;
        mark(&mut aaf, true);
        assert_eq!(aaf[..4], [crate::aaf::SUBTYPE, 0x81, 0, 0x01]);
        assert!(marked(&aaf));
        mark(&mut aaf, false);
        assert_eq!(aaf[..4], [crate::aaf::SUBTYPE, 0x81, 0, 0]);
        let mut clock = [0u8; 20];
        clock[0] = crf::SUBTYPE;
        clock[1] = 0x88;
        mark(&mut clock, true);
        assert_eq!(clock[..4], [crf::SUBTYPE, 0x89, 0, 0]);
        assert!(marked(&clock));
        assert!(!marked(&[]));
    }

    /// The clock runs free while the bit is set and 250 ms after, but no longer than 5 s in all.
    #[test]
    fn a_clock_runs_free_around_the_bit() {
        let start = Instant::now();
        let at = |millis: u64| start + Duration::from_millis(millis);
        let mut free = FreeRun::default();
        assert!(!free.take(at(0), false) && !free.runs(at(0)));
        assert!(free.take(at(10), true) && free.runs(at(10)));
        assert!(!free.take(at(20), true));
        assert!(free.take(at(30), false) && free.runs(at(30)));
        free.take(at(269), false);
        assert!(free.runs(at(269)));
        free.take(at(270), false);
        assert!(!free.runs(at(270)));
        for millis in (1000..8000).step_by(100) {
            free.take(at(millis), true);
            assert_eq!(free.runs(at(millis)), millis < 6000, "{millis}");
        }
    }
}
