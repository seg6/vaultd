//! What the user is told of as it happens: a program that reads many
//! secrets in a short time, and records a rule marked with `notify`.
//!
//! A program that uses the store reads the few secrets it stored. One
//! that reads one secret after another is collecting them, whether each
//! read was granted or not: a grant to read everything is still worth
//! telling the user about when it is used that way.

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use vaultd_proto::Id;

/// Distinct secrets one program may read within [`WINDOW`] before it is a
/// sweep. A browser or a mail client reads a handful as it starts.
pub const ITEMS: usize = 10;
pub const WINDOW: Duration = Duration::from_secs(60);

/// Programs followed at once. Past it, the ones with nothing recent go.
const PROGRAMS: usize = 256;

#[derive(Default)]
pub struct Sweeps {
    programs: HashMap<String, Reads>,
}

#[derive(Default)]
struct Reads {
    recent: VecDeque<(Instant, Id)>,
    /// After an alarm, the same program is not reported again until a
    /// window has passed: one sweep, one alarm.
    quiet_until: Option<Instant>,
}

impl Sweeps {
    /// Notes that `program` read `item`. Returns the distinct secrets it
    /// read within the window when this read makes it a sweep.
    pub fn read(&mut self, program: &str, item: Id, now: Instant) -> Option<Vec<Id>> {
        if self.programs.len() >= PROGRAMS && !self.programs.contains_key(program) {
            self.forget_idle(now);
        }
        let reads = self.programs.entry(program.to_owned()).or_default();
        while reads
            .recent
            .front()
            .is_some_and(|(at, _)| now.duration_since(*at) > WINDOW)
        {
            reads.recent.pop_front();
        }
        reads.recent.retain(|(_, id)| *id != item);
        reads.recent.push_back((now, item));
        if reads.quiet_until.is_some_and(|until| now < until) || reads.recent.len() < ITEMS {
            return None;
        }
        reads.quiet_until = Some(now + WINDOW);
        Some(reads.recent.drain(..).map(|(_, id)| id).collect())
    }

    fn forget_idle(&mut self, now: Instant) {
        self.programs.retain(|_, reads| {
            let recent = reads
                .recent
                .back()
                .is_some_and(|(at, _)| now.duration_since(*at) <= WINDOW);
            let quiet = reads.quiet_until.is_some_and(|until| now < until);
            recent || quiet
        });
        // Every one of them is busy: the newest program waits its turn.
        if self.programs.len() >= PROGRAMS {
            self.programs.clear();
        }
    }
}

/// How long the same alert is not repeated. A script that a rule marks
/// and that reads its secret every minute is worth one notification, not
/// one a minute.
pub const REPEAT: Duration = Duration::from_secs(10 * 60);

/// Alerts told lately, by what they say.
#[derive(Default)]
pub struct Repeats {
    told: HashMap<String, Instant>,
}

impl Repeats {
    /// Whether an alert that says `what` is news: not told within
    /// [`REPEAT`]. Notes it as told when it is.
    pub fn news(&mut self, what: String, now: Instant) -> bool {
        if self.told.len() >= PROGRAMS {
            self.told.retain(|_, at| now.duration_since(*at) < REPEAT);
        }
        if self.told.len() >= PROGRAMS {
            self.told.clear();
        }
        match self.told.get(&what) {
            Some(at) if now.duration_since(*at) < REPEAT => false,
            _ => {
                self.told.insert(what, now);
                true
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u8) -> Id {
        Id([n; 16])
    }

    #[test]
    fn many_distinct_secrets_in_a_minute_are_a_sweep_once() {
        let mut sweeps = Sweeps::default();
        let start = Instant::now();
        for n in 0..ITEMS as u8 - 1 {
            assert_eq!(sweeps.read("/usr/bin/grab", id(n), start), None);
        }
        let found = sweeps.read("/usr/bin/grab", id(200), start).unwrap();
        assert_eq!(found.len(), ITEMS);
        // The same sweep going on is not a second alarm.
        for n in 50..50 + ITEMS as u8 {
            assert_eq!(sweeps.read("/usr/bin/grab", id(n), start), None);
        }
        // After a quiet minute, another is.
        let later = start + WINDOW + Duration::from_secs(1);
        for n in 100..100 + ITEMS as u8 - 1 {
            assert_eq!(sweeps.read("/usr/bin/grab", id(n), later), None);
        }
        assert!(sweeps.read("/usr/bin/grab", id(250), later).is_some());
    }

    #[test]
    fn reading_the_same_secret_again_and_again_is_not_a_sweep() {
        let mut sweeps = Sweeps::default();
        let start = Instant::now();
        for _ in 0..100 {
            assert_eq!(sweeps.read("/usr/bin/git", id(1), start), None);
        }
    }

    #[test]
    fn reads_spread_out_or_by_different_programs_are_not_a_sweep() {
        let mut sweeps = Sweeps::default();
        let start = Instant::now();
        for n in 0..3 * ITEMS as u8 {
            let at = start + Duration::from_secs(u64::from(n) * 10);
            assert_eq!(sweeps.read("/usr/bin/slow", id(n), at), None);
        }
        for n in 0..3 * ITEMS as u8 {
            assert_eq!(sweeps.read(&format!("/usr/bin/p{n}"), id(n), start), None);
        }
    }

    #[test]
    fn the_same_alert_is_told_once_in_a_while() {
        let mut repeats = Repeats::default();
        let start = Instant::now();
        assert!(repeats.news("python read x".into(), start));
        assert!(!repeats.news("python read x".into(), start + Duration::from_secs(60)));
        assert!(repeats.news("python read y".into(), start));
        assert!(repeats.news("python read x".into(), start + REPEAT));
        for n in 0..10 * PROGRAMS {
            repeats.news(format!("{n}"), start);
        }
        assert!(repeats.told.len() <= PROGRAMS);
    }

    #[test]
    fn the_programs_followed_are_bounded() {
        let mut sweeps = Sweeps::default();
        let start = Instant::now();
        for n in 0..10 * PROGRAMS {
            sweeps.read(&format!("/p{n}"), id(1), start);
        }
        assert!(sweeps.programs.len() <= PROGRAMS);
    }
}
