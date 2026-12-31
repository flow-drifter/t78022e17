//! What the processes of a plugin use. A download plugin lives for seconds, so a look every half a minute would
//! miss most of them: each is also looked at right before its end is waited for, as its numbers go with that.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};

/// The CPU time and the memory of all processes of one plugin.
#[derive(Default)]
pub struct Usage(Mutex<Used>);

#[derive(Default)]
struct Used {
    /// By process, as it was seen last.
    running: HashMap<i32, Seen>,
    /// The CPU time that nobody has taken yet.
    cpu_ms: u64,
    most: u64,
}

#[derive(Clone, Copy, Default)]
struct Seen {
    cpu_ms: u64,
    memory: u64,
}

/// What was used since the last time somebody took it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Taken {
    pub cpu_ms: u64,
    /// The most memory that the processes were seen with at once, in bytes, without mapped files.
    pub memory: u64,
}

impl Usage {
    pub(super) fn began(&self, pid: i32) {
        self.with(|u| u.running.insert(pid, Seen::default()));
    }

    /// Notes what the process uses now.
    pub(super) fn look(&self, pid: i32) {
        self.with(|u| u.look(pid));
    }

    /// The last look at a process, before anybody waits for it: until then its number is its own.
    pub(super) fn ends(&self, pid: i32) {
        self.with(|u| {
            u.look(pid);
            u.running.remove(&pid);
        });
    }

    pub fn take(&self) -> Taken {
        self.with(|u| {
            for pid in u.running.keys().copied().collect::<Vec<_>>() {
                u.look(pid);
            }
            let taken = Taken {
                cpu_ms: std::mem::take(&mut u.cpu_ms),
                memory: u.most,
            };
            u.most = u.memory();
            taken
        })
    }

    fn with<T>(&self, f: impl FnOnce(&mut Used) -> T) -> T {
        f(&mut self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }
}

impl Used {
    fn look(&mut self, pid: i32) {
        let Some(seen) = self.running.get_mut(&pid) else {
            return;
        };
        if let Some(cpu_ms) = cpu_of(pid) {
            self.cpu_ms += cpu_ms.saturating_sub(seen.cpu_ms);
            seen.cpu_ms = cpu_ms;
        }
        // One that has ended has none left, and keeps what it was seen with.
        if let Some(memory) = memory_of(pid) {
            seen.memory = memory;
        }
        self.most = self.most.max(self.memory());
    }

    fn memory(&self) -> u64 {
        self.running.values().map(|s| s.memory).sum()
    }
}

/// The CPU time of a process and of the children that it waited for. Also of one that has ended, until somebody
/// waits for it.
fn cpu_of(pid: i32) -> Option<u64> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // The program's name can hold spaces and brackets. The state after it is the third field.
    let (_, rest) = stat.rsplit_once(") ")?;
    let ticks = rest
        .split(' ')
        .skip(11)
        .take(4)
        .map(|t| t.parse::<u64>().ok())
        .sum::<Option<u64>>()?;
    Some(ticks.saturating_mul(1000) / rustix::param::clock_ticks_per_second().max(1))
}

/// The memory of its own of a process, in bytes, without mapped files.
pub(super) fn memory_of(pid: i32) -> Option<u64> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let line = status.lines().find_map(|l| l.strip_prefix("RssAnon:"))?;
    let kib: u64 = line.trim().strip_suffix(" kB")?.parse().ok()?;
    kib.checked_mul(1024)
}
