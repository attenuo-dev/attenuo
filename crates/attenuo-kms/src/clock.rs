//! The clocks the cache bounds are measured on.

use std::sync::OnceLock;
use std::time::{Duration, Instant, SystemTime};

/// Three readings of the time, taken together.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClockReading {
    /// Time on a clock that keeps counting while the host is suspended: `CLOCK_BOOTTIME` on
    /// Linux and Android, `CLOCK_MONOTONIC` on macOS and iOS (which counts sleep there). On
    /// other systems it is what `Instant` measures, and the wall clock check is the only
    /// guard against a suspend.
    pub boot: Duration,
    /// What `Instant` measures. On Linux it stops while the host is suspended, so no bound
    /// is ever measured on it; it is here so that a test clock can model a suspend.
    pub monotonic: Duration,
    /// The wall clock.
    pub wall: SystemTime,
}

impl ClockReading {
    /// The time from `earlier` to this reading, as a bound counts it: the larger of the time
    /// on the boot clock and the distance the wall clock moved, forward or back. A suspend
    /// moves the boot clock; a wall clock set forward or back by more than a bound counts as
    /// that much time.
    pub fn since(&self, earlier: &ClockReading) -> Duration {
        let boot = self.boot.saturating_sub(earlier.boot);
        let wall = match self.wall.duration_since(earlier.wall) {
            Ok(d) => d,
            Err(back) => back.duration(),
        };
        boot.max(wall)
    }
}

/// A source of [`ClockReading`]s. [`SystemClock`] reads the system; tests move a clock by
/// hand (`testing::ManualClock`, behind the `testing` feature).
pub trait Clock: Send + Sync {
    /// The time now.
    fn now(&self) -> ClockReading;
}

/// The system's clocks.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> ClockReading {
        ClockReading {
            boot: boot_clock(),
            monotonic: since_origin(),
            wall: SystemTime::now(),
        }
    }
}

/// `Instant` as a duration since a fixed point of this process.
fn since_origin() -> Duration {
    static ORIGIN: OnceLock<Instant> = OnceLock::new();
    ORIGIN.get_or_init(Instant::now).elapsed()
}

/// A timespec as a duration; a negative one (which these clocks never give) as zero.
#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios"
))]
fn timespec(ts: rustix::time::Timespec) -> Duration {
    let secs = u64::try_from(ts.tv_sec).unwrap_or(0);
    let nanos = u32::try_from(ts.tv_nsec).unwrap_or(0);
    Duration::new(secs, nanos)
}

/// The clock the bounds are measured on: one that counts while the host is suspended.
#[cfg(any(target_os = "linux", target_os = "android"))]
const BOOT_CLOCK: rustix::time::ClockId = rustix::time::ClockId::Boottime;

/// On macOS and iOS, `CLOCK_MONOTONIC` counts sleep (`Instant` uses `CLOCK_UPTIME_RAW`,
/// which does not).
#[cfg(any(target_os = "macos", target_os = "ios"))]
const BOOT_CLOCK: rustix::time::ClockId = rustix::time::ClockId::Monotonic;

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios"
))]
fn boot_clock() -> Duration {
    read_boot_clock(rustix::time::clock_gettime)
}

/// The boot clock through `read`, which is given the clock to read.
#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios"
))]
fn read_boot_clock(read: impl FnOnce(rustix::time::ClockId) -> rustix::time::Timespec) -> Duration {
    timespec(read(BOOT_CLOCK))
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios"
)))]
fn boot_clock() -> Duration {
    since_origin()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(boot: u64, wall: u64) -> ClockReading {
        ClockReading {
            boot: Duration::from_secs(boot),
            monotonic: Duration::from_secs(boot),
            wall: SystemTime::UNIX_EPOCH + Duration::from_secs(wall),
        }
    }

    #[test]
    fn since_takes_the_larger_of_boot_time_and_wall_movement() {
        let start = at(100, 1_000_000);
        assert_eq!(at(130, 1_000_030).since(&start), Duration::from_secs(30));
        // Suspend: boot and wall move, monotonic does not (here it is not read at all).
        assert_eq!(at(1100, 1_001_000).since(&start), Duration::from_secs(1000));
        // The wall clock set forward or back.
        assert_eq!(at(110, 1_005_000).since(&start), Duration::from_secs(5000));
        assert_eq!(at(110, 990_000).since(&start), Duration::from_secs(10_000));
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn on_linux_the_bounds_are_measured_on_boottime() {
        // A real suspend cannot be made in a test; this checks the clock that is read.
        let mut asked = None;
        let d = read_boot_clock(|id| {
            asked = Some(id);
            rustix::time::clock_gettime(id)
        });
        assert_eq!(asked, Some(rustix::time::ClockId::Boottime));
        assert!(d > Duration::ZERO);
    }

    #[test]
    fn the_system_boot_clock_moves_forward() {
        let a = SystemClock.now();
        let b = SystemClock.now();
        assert!(b.boot >= a.boot);
        assert!(b.monotonic >= a.monotonic);
        #[cfg(any(target_os = "linux", target_os = "android"))]
        assert!(a.boot > Duration::ZERO);
    }
}
