//! Quality decisions use completed, non-overlapping windows from the same
//! monotonic clock for every connection to a peer.
use std::{collections::VecDeque, time::Duration};

use crate::foundation::time::Instant;

pub(super) const WINDOW: Duration = Duration::from_secs(10);
const MIN_OUTCOMES: u32 = 5;
const RECOVERY_WINDOWS: usize = 6;

#[derive(Clone, Copy)]
pub(super) enum ProbeOutcome {
    Pong(u64),
    Echo,
    Failed,
}

#[derive(Clone, Copy, Default, Debug)]
pub(super) struct Window {
    pub samples: u32,
    failures: u32,
    pub rtt_us: Option<u64>,
    high_rtt: bool,
}

impl Window {
    pub fn loss_rate(self) -> Option<f32> {
        (self.samples > 0).then(|| self.failures as f32 / self.samples as f32)
    }

    fn high_loss(self) -> bool {
        self.samples >= MIN_OUTCOMES && self.failures * 10 >= self.samples
    }

    fn degraded(self) -> bool {
        self.high_loss() || self.high_rtt
    }

    fn improvement_over(self, active: Self) -> Option<&'static str> {
        if self.samples < MIN_OUTCOMES || active.samples < MIN_OUTCOMES {
            return None;
        }
        if active.high_loss() && self.failures * active.samples < active.failures * self.samples {
            return Some("packet_loss");
        }
        if active.high_rtt && self.rtt_us.zip(active.rtt_us).is_some_and(|(a, b)| a < b) {
            return Some("high_rtt");
        }
        None
    }

    fn recovered_against(self, active: Self) -> bool {
        self.samples >= MIN_OUTCOMES
            && active.samples >= MIN_OUTCOMES
            && self.failures * 50 < self.samples
            && self
                .rtt_us
                .zip(active.rtt_us)
                .is_some_and(|(a, b)| u128::from(a) * 10 <= u128::from(b) * 12)
    }
}

fn median(samples: &mut [u64]) -> Option<u64> {
    if samples.is_empty() {
        return None;
    }
    samples.sort_unstable();
    let middle = samples.len() / 2;
    Some(if samples.len().is_multiple_of(2) {
        samples[middle - 1].midpoint(samples[middle])
    } else {
        samples[middle]
    })
}

pub(super) struct PathQuality {
    probes: VecDeque<(Instant, ProbeOutcome)>,
    stable_medians: VecDeque<u64>,
    history: VecDeque<Window>,
    available_since: Instant,
    last_end: Option<Instant>,
}

impl Default for PathQuality {
    fn default() -> Self {
        Self {
            probes: VecDeque::new(),
            stable_medians: VecDeque::new(),
            history: VecDeque::new(),
            available_since: Instant::now(),
            last_end: None,
        }
    }
}

impl PathQuality {
    pub fn record(&mut self, now: Instant, outcome: ProbeOutcome) {
        // One probe a second in normal operation. Bound memory even if a
        // scheduler stalls or catches up with several overdue probe ticks.
        if self.probes.len() == 32 {
            self.probes.pop_front();
        }
        self.probes.push_back((now, outcome));
    }

    pub fn finish_window(&mut self, start: Instant, end: Instant, gap: bool) {
        let mut result = Window::default();
        let mut rtts = Vec::new();
        while let Some(&(at, outcome)) = self.probes.front() {
            if at >= end {
                break;
            }
            self.probes.pop_front();
            if at < start {
                continue;
            }
            result.samples += 1;
            match outcome {
                ProbeOutcome::Pong(rtt) => rtts.push(rtt),
                ProbeOutcome::Echo => {}
                ProbeOutcome::Failed => result.failures += 1,
            }
        }
        if gap {
            self.history.clear();
            self.stable_medians.clear();
            self.available_since = start;
        }
        self.last_end = Some(end);
        result.rtt_us = median(&mut rtts);
        if result.samples >= MIN_OUTCOMES
            && let Some(rtt) = result.rtt_us
        {
            let mut baseline = self.stable_medians.iter().copied().collect::<Vec<_>>();
            result.high_rtt =
                median(&mut baseline).is_some_and(|stable| rtt > stable.saturating_mul(2));
            // A prolonged impairment must not teach the detector that the
            // impaired RTT is the healthy baseline.
            if !result.high_loss() && !result.high_rtt {
                if self.stable_medians.len() == RECOVERY_WINDOWS {
                    self.stable_medians.pop_front();
                }
                self.stable_medians.push_back(rtt);
            }
        }
        if self.history.len() == RECOVERY_WINDOWS {
            self.history.pop_front();
        }
        self.history.push_back(result);
    }

    pub fn improvement_over(&self, active: &Self) -> Option<&'static str> {
        let mut windows = self.history.iter().rev().zip(active.history.iter().rev());
        let (new, old) = windows.next()?;
        let reason = new.improvement_over(*old)?;
        let (new, old) = windows.next()?;
        new.improvement_over(*old)?;
        Some(reason)
    }

    pub fn degraded(&self) -> bool {
        self.fresh()
            && self.history.len() >= 2
            && self.history.iter().rev().take(2).all(|w| w.degraded())
    }

    pub fn recovered_against(&self, active: &Self) -> bool {
        self.last_end.is_some_and(|end| {
            end.saturating_duration_since(self.available_since) >= WINDOW * RECOVERY_WINDOWS as u32
        }) && self.history.len() == RECOVERY_WINDOWS
            && active.history.len() == RECOVERY_WINDOWS
            && self
                .history
                .iter()
                .zip(&active.history)
                .all(|(new, old)| new.recovered_against(*old))
    }

    pub fn accept_recovered_baseline(&mut self) {
        // Recovery has established a full minute of clean RTT samples on the
        // current network. Reusing an obsolete baseline can immediately undo
        // that recovery, e.g. after the client moves from Wi-Fi to cellular.
        self.stable_medians = self
            .history
            .iter()
            .filter_map(|window| window.rtt_us)
            .collect();
    }

    pub fn latest(&self) -> Window {
        if self.fresh() {
            self.history.back().copied().unwrap_or_default()
        } else {
            Window::default()
        }
    }

    fn fresh(&self) -> bool {
        self.last_end
            .is_some_and(|end| Instant::now().saturating_duration_since(end) <= WINDOW)
    }
}

#[cfg(test)]
mod tests {
    use super::{ProbeOutcome::*, *};

    fn finish(path: &mut PathQuality, end: Instant, probes: &[ProbeOutcome]) {
        for &probe in probes {
            path.record(end - Duration::from_secs(1), probe);
        }
        path.finish_window(end - WINDOW, end, false);
    }

    #[test]
    fn rtt_median_degradation_needs_two_fresh_comparable_windows() {
        let mut active = PathQuality::default();
        let mut candidate = PathQuality::default();
        let mut end = Instant::now();
        let mut window = |active: &mut PathQuality,
                          candidate: &mut PathQuality,
                          a: &[ProbeOutcome],
                          b: &[ProbeOutcome]| {
            end += WINDOW;
            finish(active, end, a);
            finish(candidate, end, b);
            candidate.improvement_over(active)
        };
        assert_eq!(
            window(
                &mut active,
                &mut candidate,
                &[Pong(10), Pong(10), Pong(10), Pong(10), Pong(999)],
                &[Pong(15); 5]
            ),
            None
        );
        assert_eq!(active.latest().rtt_us, Some(10));
        // Exactly double the healthy median is within the threshold. Keep the
        // reference anchored with enough baseline windows.
        for _ in 0..3 {
            window(&mut active, &mut candidate, &[Pong(10); 5], &[Pong(15); 5]);
        }
        window(&mut active, &mut candidate, &[Pong(20); 5], &[Pong(15); 5]);
        assert!(!active.latest().high_rtt);
        assert_eq!(
            window(&mut active, &mut candidate, &[Pong(21); 5], &[Pong(15); 4]),
            None
        );
        assert_eq!(
            window(&mut active, &mut candidate, &[Pong(21); 5], &[Pong(21); 5]),
            None
        );
        assert!(active.degraded());
        assert_eq!(
            window(&mut active, &mut candidate, &[Pong(21); 5], &[Pong(15); 5]),
            None
        );
        assert_eq!(
            window(&mut active, &mut candidate, &[Pong(21); 5], &[Pong(15); 5]),
            Some("high_rtt")
        );
        assert_eq!(
            window(&mut active, &mut candidate, &[], &[Pong(15); 5]),
            None
        );
        assert!(!active.degraded());
    }

    #[test]
    fn probe_on_window_boundary_is_counted_once_and_echo_has_no_rtt() {
        let start = Instant::now();
        let mut path = PathQuality::default();
        for (at, outcome) in [(start, Echo), (start + WINDOW, Failed)] {
            path.record(at, outcome);
        }
        path.finish_window(start, start + WINDOW, false);
        assert_eq!(path.latest().samples, 1);
        assert_eq!(path.latest().rtt_us, None);
        assert_eq!(path.latest().loss_rate(), Some(0.));
        path.finish_window(start + WINDOW, start + 2 * WINDOW, false);
        assert_eq!(path.latest().samples, 1);
        assert_eq!(path.latest().loss_rate(), Some(1.));
        path.finish_window(start + 5 * WINDOW, start + 6 * WINDOW, true);
        assert_eq!(path.history.len(), 1);
        assert_eq!(path.latest().loss_rate(), None);
    }

    #[test]
    fn single_loss_burst_and_equal_or_worse_backup_never_trigger_a_quality_switch() {
        let mut primary = PathQuality::default();
        let mut standby = PathQuality::default();
        let mut end = Instant::now();
        let clean = [Pong(1500); 10];
        let mut one_loss = clean;
        one_loss[0] = Failed;
        let mut two_losses = one_loss;
        two_losses[1] = Failed;
        for (active_probes, backup_probes, degraded) in [
            (&clean, &clean, false),
            (&one_loss, &clean, false),
            (&clean, &clean, false),
            (&one_loss, &one_loss, false),
            (&one_loss, &one_loss, true),
            (&one_loss, &two_losses, true),
        ] {
            end += WINDOW;
            finish(&mut primary, end, active_probes);
            finish(&mut standby, end, backup_probes);
            assert_eq!(primary.degraded(), degraded);
            assert_eq!(standby.improvement_over(&primary), None);
        }
    }
}
