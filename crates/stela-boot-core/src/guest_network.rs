//! When the guest network's beat report logs the host adapter's own state
//! line for a guest that sends and gets nothing back.
//!
//! The report runs every ten seconds with the guest adapter's counters,
//! which are totals since the guest network opened. Judged on those totals,
//! a guest that received even one frame earlier never looks starved again,
//! and every guest does: frames reach the host adapter while the guest's
//! link is still down and are dropped at the guest's filter, which counts
//! them as given. The test is therefore made on what changed since the last
//! report.

/// The counters [`starved`] compares at each report: the frames the guest
/// sent, and the frames the host adapter gave it, delivered or dropped at
/// its filter or full queue.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Totals {
    pub to_host: u64,
    pub given: u64,
}

/// Whether the guest sent frames since the report that saw `before` and
/// the host adapter gave it none in that time, `now` being this report's
/// totals.
pub fn starved(before: Totals, now: Totals) -> bool {
    now.to_host != before.to_host && now.given == before.given
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(to_host: u64, given: u64) -> Totals {
        Totals { to_host, given }
    }

    #[test]
    fn a_guest_that_never_received_is_starved_as_before() {
        assert!(starved(at(0, 0), at(5, 0)));
        assert!(!starved(at(0, 0), at(0, 0)), "a guest that sends nothing");
    }

    #[test]
    fn frames_dropped_before_the_link_came_up_do_not_hide_a_stalled_receive() {
        // Issue #3's RTL8168H on test build 5: the guest's filter dropped
        // 168 frames before its link came up, then the guest sent DHCP
        // discovers for minutes and the host adapter gave it nothing
        // between bursts of a whole ring.
        assert!(!starved(at(0, 140), at(6, 168)), "frames still arrived");
        assert!(starved(at(6, 168), at(12, 168)));
        assert!(starved(at(12, 168), at(19, 168)));
        assert!(!starved(at(20, 170), at(27, 424)), "a ring's burst arrived");
    }

    #[test]
    fn a_quiet_guest_that_also_receives_nothing_is_not_starved() {
        assert!(!starved(at(91, 1704), at(91, 1704)));
    }
}
