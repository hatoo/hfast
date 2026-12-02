//! Opt-in, single-plateau DPLPMTUD experiment (RFC 9000 §14 / RFC 8899 §5).
//!
//! A confirmed handshake permits a base probe, not larger application packets.
//! Only the exact outstanding probe ACK can raise the datagram limit. Ordinary
//! data and its recovery stay separate from the expendable PING/PADDING probes.

use std::time::{Duration, Instant};

use super::MAX_DATAGRAM;

const PLATEAU: usize = 1400;
const MAX_PROBES: u8 = 3;
const RAISE_INTERVAL: Duration = Duration::from_secs(600);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Base,
    Search,
    Complete,
    Failed,
}

#[derive(Clone, Copy, Debug)]
struct Flight {
    pn: u64,
    deadline: Instant,
}

#[derive(Debug)]
pub(super) struct PathMtu {
    current: usize,
    target: usize,
    phase: Phase,
    attempts: u8,
    probe: Option<Flight>,
    // One representative large data packet suffices for conservative fallback.
    // A separate deadline prevents small-packet ACK progress masking a black hole.
    large_data: Option<Flight>,
    raise_at: Option<Instant>,
}

impl PathMtu {
    pub fn new(peer_cap: u64) -> Option<Self> {
        (peer_cap > MAX_DATAGRAM as u64).then_some(Self {
            current: MAX_DATAGRAM,
            target: peer_cap.min(PLATEAU as u64) as usize,
            phase: Phase::Base,
            attempts: 0,
            probe: None,
            large_data: None,
            raise_at: None,
        })
    }

    pub fn current(&self) -> usize {
        self.current
    }

    pub fn probe_size(&self) -> Option<usize> {
        if self.probe.is_some() {
            return None;
        }
        match self.phase {
            Phase::Base => Some(MAX_DATAGRAM),
            Phase::Search => Some(self.target),
            Phase::Complete | Phase::Failed => None,
        }
    }

    fn wait(pto: Duration) -> Duration {
        (pto * 3).max(Duration::from_secs(1))
    }

    pub fn probe_sent(&mut self, pn: u64, now: Instant, pto: Duration) {
        debug_assert!(self.probe_size().is_some());
        self.attempts += 1;
        self.probe = Some(Flight {
            pn,
            deadline: now + Self::wait(pto),
        });
    }

    pub fn data_sent(&mut self, pn: u64, size: usize, now: Instant, pto: Duration) {
        if size > MAX_DATAGRAM && self.large_data.is_none() {
            self.large_data = Some(Flight {
                pn,
                deadline: now + Self::wait(pto),
            });
        }
    }

    pub fn on_ack(&mut self, acknowledged: impl Fn(u64) -> bool, now: Instant) {
        if self.large_data.is_some_and(|f| acknowledged(f.pn)) {
            self.large_data = None;
        }
        if !self.probe.is_some_and(|f| acknowledged(f.pn)) {
            return;
        }
        // Expired probes cannot promote, even before the endpoint next ticks.
        if now >= self.probe.unwrap().deadline {
            self.on_timeout(now);
            return;
        }
        self.probe = None;
        self.attempts = 0;
        match self.phase {
            Phase::Base if self.raise_at.is_none() => self.phase = Phase::Search,
            Phase::Base => self.phase = Phase::Complete,
            Phase::Search => {
                self.current = self.target;
                self.phase = Phase::Complete;
                self.raise_at = None;
            }
            Phase::Complete | Phase::Failed => unreachable!(),
        }
    }

    pub fn timeout(&self) -> Option<Instant> {
        self.probe
            .into_iter()
            .chain(self.large_data)
            .map(|f| f.deadline)
            .chain(self.raise_at.filter(|_| self.phase == Phase::Complete))
            .min()
    }

    pub fn on_timeout(&mut self, now: Instant) {
        if self.large_data.is_some_and(|f| now >= f.deadline) {
            self.fallback(now);
        }
        if self.probe.is_some_and(|f| now >= f.deadline) {
            self.probe = None;
            if self.attempts == MAX_PROBES {
                self.phase = if self.phase == Phase::Base {
                    Phase::Failed
                } else {
                    Phase::Complete
                };
                self.raise_at = (self.phase == Phase::Complete).then_some(now + RAISE_INTERVAL);
            }
        }
        if self.phase == Phase::Complete && self.raise_at.is_some_and(|at| now >= at) {
            self.phase = Phase::Base;
            self.attempts = 0;
            self.raise_at = None;
        }
    }

    pub fn on_loss_timeout(&mut self, now: Instant) {
        if self.large_data.is_some() {
            self.fallback(now);
        }
    }

    fn fallback(&mut self, now: Instant) {
        self.current = MAX_DATAGRAM;
        self.phase = Phase::Base;
        self.attempts = 0;
        self.probe = None;
        self.large_data = None;
        self.raise_at = Some(now + RAISE_INTERVAL);
    }

    pub fn failed(&self) -> bool {
        self.phase == Phase::Failed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn confirm(mtu: &mut PathMtu, pn: u64, now: Instant) {
        mtu.probe_sent(pn, now, Duration::from_millis(10));
        mtu.on_ack(|n| n == pn, now);
    }

    #[test]
    fn caps_base_and_exact_ack_gate_the_plateau() {
        for cap in [0, 1199, 1200] {
            assert!(PathMtu::new(cap).is_none());
        }
        for cap in [1201, 1300, 1400, 65527, u64::MAX] {
            let now = Instant::now();
            let mut m = PathMtu::new(cap).unwrap();
            assert_eq!(m.current(), 1200);
            assert_eq!(m.probe_size(), Some(1200));
            confirm(&mut m, 9, now);
            assert_eq!(m.current(), 1200);
            assert_eq!(m.probe_size(), Some(cap.min(1400) as usize));
            m.probe_sent(10, now, Duration::from_millis(10));
            m.on_ack(|pn| pn == 9 || pn >= 11, now);
            assert_eq!(m.current(), 1200);
            m.on_ack(|pn| pn == 10, now);
            assert_eq!(m.current(), cap.min(1400) as usize);
            assert_eq!(m.timeout(), None);
            assert_eq!(m.probe_size(), None);
        }
    }

    #[test]
    fn bounded_retries_ignore_late_probes_and_raise_only_after_cooldown() {
        let mut now = Instant::now();
        let mut m = PathMtu::new(1400).unwrap();
        confirm(&mut m, 0, now);
        for pn in 1..=3 {
            m.probe_sent(pn, now, Duration::from_millis(10));
            assert!(m.probe_size().is_none());
            now = m.timeout().unwrap();
            m.on_timeout(now);
            m.on_ack(|n| n <= pn, now);
            assert_eq!(m.current(), 1200);
        }
        assert_eq!(m.probe_size(), None);
        let retry = m.timeout().unwrap();
        assert_eq!(retry - now, RAISE_INTERVAL);
        m.on_timeout(retry - Duration::from_nanos(1));
        assert_eq!(m.probe_size(), None);
        m.on_timeout(retry);
        assert_eq!(m.probe_size(), Some(1200));
        confirm(&mut m, 4, retry);
        confirm(&mut m, 5, retry);
        assert_eq!(m.current(), 1400);
    }

    #[test]
    fn failed_base_stops_probes_and_data() {
        let mut m = PathMtu::new(1400).unwrap();
        let mut now = Instant::now();
        for pn in 0..3 {
            m.probe_sent(pn, now, Duration::from_secs(2));
            assert_eq!(m.timeout().unwrap() - now, Duration::from_secs(6));
            now = m.timeout().unwrap();
            m.on_timeout(now);
        }
        assert!(m.failed());
        assert_eq!(m.timeout(), None);
        assert_eq!(m.probe_size(), None);
        m.on_ack(|_| true, now);
        assert!(m.failed());
    }

    #[test]
    fn black_hole_timer_survives_small_ack_progress_and_late_ack() {
        let now = Instant::now();
        let mut m = PathMtu::new(1400).unwrap();
        confirm(&mut m, 0, now);
        confirm(&mut m, 1, now);
        m.data_sent(2, 1350, now, Duration::from_millis(10));
        let deadline = m.timeout().unwrap();
        m.data_sent(3, 1200, now, Duration::from_millis(10));
        m.on_ack(|pn| pn == 3, now);
        assert_eq!(m.timeout(), Some(deadline));
        m.on_timeout(deadline);
        assert_eq!(m.current(), 1200);
        m.on_ack(|pn| pn <= 3, deadline);
        assert_eq!(m.current(), 1200);
        confirm(&mut m, 4, deadline);
        assert_eq!(m.probe_size(), None);
        assert_eq!(m.current(), 1200);
    }

    #[test]
    fn data_ack_releases_monitor_but_probe_ack_does_not_mask_pto() {
        let now = Instant::now();
        let mut m = PathMtu::new(1400).unwrap();
        confirm(&mut m, 0, now);
        confirm(&mut m, 1, now);
        m.data_sent(2, 1350, now, Duration::from_millis(10));
        m.on_ack(|pn| pn == 2, now);
        assert!(m.timeout().is_none());
        m.on_loss_timeout(now);
        assert_eq!(m.current(), 1400);
        m.data_sent(3, 1350, now, Duration::from_millis(10));
        m.on_loss_timeout(now);
        assert_eq!(m.current(), 1200);
        assert_eq!(m.probe_size(), Some(1200));
    }

    #[test]
    fn expired_ack_before_timer_tick_cannot_promote() {
        let now = Instant::now();
        let mut m = PathMtu::new(1400).unwrap();
        confirm(&mut m, 0, now);
        m.probe_sent(1, now, Duration::from_millis(10));
        m.on_ack(|pn| pn == 1, m.timeout().unwrap());
        assert_eq!(m.current(), 1200);
        assert_eq!(m.probe_size(), Some(1400));
    }
}
