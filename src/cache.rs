use std::fmt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub(crate) const MAX_LEASE: Duration = Duration::from_secs(30 * 24 * 60 * 60);
pub(crate) const LEASE_DURATION_FORMS: &str = "30m, 8h, 1h30m or 7d";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LeaseDuration(Duration);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LeaseDurationError {
    Malformed,
    Zero,
    ExceedsMaximum,
}

impl LeaseDuration {
    pub(crate) fn parse(text: &str) -> Result<Self, LeaseDurationError> {
        let mut rest = text;
        let mut seconds: u64 = 0;
        let mut larger = false;
        for (unit, scale, limit_below_larger) in [('d', 24 * 60 * 60, None), ('h', 60 * 60, Some(24)), ('m', 60, Some(60))] {
            let Some((count, tail)) = rest.split_once(unit) else { continue };
            let count = parse_count(count)?;
            if larger && limit_below_larger.is_some_and(|limit| count >= limit) {
                return Err(LeaseDurationError::Malformed);
            }
            seconds = count
                .checked_mul(scale)
                .and_then(|part| seconds.checked_add(part))
                .ok_or(LeaseDurationError::ExceedsMaximum)?;
            larger = true;
            rest = tail;
        }
        if !larger || !rest.is_empty() {
            return Err(LeaseDurationError::Malformed);
        }
        Self::from_secs(seconds)
    }

    pub(crate) fn from_secs(seconds: u64) -> Result<Self, LeaseDurationError> {
        if seconds == 0 {
            Err(LeaseDurationError::Zero)
        } else if seconds > MAX_LEASE.as_secs() {
            Err(LeaseDurationError::ExceedsMaximum)
        } else {
            Ok(Self(Duration::from_secs(seconds)))
        }
    }

    pub(crate) fn as_secs(self) -> u64 {
        self.0.as_secs()
    }
}

fn parse_count(digits: &str) -> Result<u64, LeaseDurationError> {
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(LeaseDurationError::Malformed);
    }
    digits.parse().map_err(|_| LeaseDurationError::ExceedsMaximum)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct UtcTime(u64);

impl UtcTime {
    pub(crate) fn now() -> Option<Self> {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .map(|elapsed| Self(elapsed.as_secs()))
    }

    pub(crate) fn from_unix_seconds(seconds: u64) -> Self {
        Self(seconds)
    }

    pub(crate) fn unix_seconds(self) -> u64 {
        self.0
    }

    #[cfg(any(target_os = "macos", test))]
    pub(crate) fn plus(self, duration: Duration) -> Self {
        Self(self.0.saturating_add(duration.as_secs()))
    }

    pub(crate) fn lease_deadline(self, lease: LeaseDuration) -> Self {
        Self(self.0.saturating_add(lease.as_secs()))
    }
}

impl fmt::Display for UtcTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let days = self.0 / 86_400;
        let second_of_day = self.0 % 86_400;
        let shifted = days + 719_468;
        let era = shifted / 146_097;
        let day_of_era = shifted % 146_097;
        let year_of_era = (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
        let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
        let month_index = (5 * day_of_year + 2) / 153;
        let day = day_of_year - (153 * month_index + 2) / 5 + 1;
        let month = if month_index < 10 { month_index + 3 } else { month_index - 9 };
        let year = year_of_era + era * 400 + u64::from(month <= 2);
        write!(
            f,
            "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
            second_of_day / 3_600,
            second_of_day % 3_600 / 60,
            second_of_day % 60
        )
    }
}

#[cfg(any(target_os = "macos", test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CacheExpiry {
    Idle { expires_at: UtcTime },
    Lease { deadline: UtcTime },
}

#[cfg(any(target_os = "macos", test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CacheState {
    Locked,
    Unlocked(CacheExpiry),
}

#[cfg(any(target_os = "macos", test))]
impl fmt::Display for CacheState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Locked => f.write_str("locked"),
            Self::Unlocked(CacheExpiry::Idle { expires_at }) => write!(f, "unlocked idle {expires_at}"),
            Self::Unlocked(CacheExpiry::Lease { deadline }) => write!(f, "unlocked lease {deadline}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{CacheExpiry, CacheState, LeaseDuration, LeaseDurationError, MAX_LEASE, UtcTime};

    #[test]
    fn lease_duration_accepts_hours_minutes_and_their_combination_up_to_the_maximum() {
        for (text, seconds) in [
            ("1m", 60),
            ("30m", 30 * 60),
            ("90m", 90 * 60),
            ("8h", 8 * 3_600),
            ("1h30m", 5_400),
            ("0h45m", 45 * 60),
            ("08h", 8 * 3_600),
            ("24h", 86_400),
            ("23h59m", 86_340),
            ("1440m", 86_400),
            ("1d", 86_400),
            ("7d", 7 * 86_400),
            ("1d12h", 129_600),
            ("1d30m", 88_200),
            ("2d6h30m", 2 * 86_400 + 6 * 3_600 + 30 * 60),
            ("29d23h59m", 30 * 86_400 - 60),
            ("30d", 30 * 86_400),
            ("720h", 30 * 86_400),
            ("43200m", 30 * 86_400),
        ] {
            assert_eq!(LeaseDuration::parse(text).map(LeaseDuration::as_secs), Ok(seconds), "{text}");
        }
        assert_eq!(MAX_LEASE.as_secs(), 30 * 86_400);
    }

    #[test]
    fn lease_duration_rejects_other_forms_zero_and_more_than_the_maximum() {
        for text in [
            "", "h", "m", "hm", "1", "90", "1h30", "1hm", "1h1h", "1m30m", "1h60m", "1H", "30M",
            "d", "1D", "1d1d", "1h1d", "1m1d", "1d24h", "1d60m", "30s", "1.5h", "-1h", "+1h", " 1h", "1h ", "1h 30m", "m30", "h1", "1h30m0s",
            "１h",
        ] {
            assert_eq!(LeaseDuration::parse(text), Err(LeaseDurationError::Malformed), "{text:?}");
        }
        for text in ["0m", "0h", "0h0m", "00m"] {
            assert_eq!(LeaseDuration::parse(text), Err(LeaseDurationError::Zero), "{text}");
        }
        for text in ["31d", "30d1m", "721h", "43201m", "99999999999999999999d", "18446744073709551615m"] {
            assert_eq!(LeaseDuration::parse(text), Err(LeaseDurationError::ExceedsMaximum), "{text}");
        }
    }

    #[test]
    fn utc_time_renders_rfc3339_across_month_year_and_leap_boundaries() {
        for (seconds, text) in [
            (0, "1970-01-01T00:00:00Z"),
            (951_782_400, "2000-02-29T00:00:00Z"),
            (951_868_799, "2000-02-29T23:59:59Z"),
            (1_709_251_199, "2024-02-29T23:59:59Z"),
            (1_709_251_200, "2024-03-01T00:00:00Z"),
            (1_798_761_599, "2026-12-31T23:59:59Z"),
            (1_798_761_600, "2027-01-01T00:00:00Z"),
            (1_797_271_200, "2026-12-14T18:00:00Z"),
            (4_107_542_400, "2100-03-01T00:00:00Z"),
        ] {
            assert_eq!(UtcTime::from_unix_seconds(seconds).to_string(), text, "{seconds}");
        }
    }

    #[test]
    fn cache_state_lines_name_the_state_policy_and_expiry() {
        let at = UtcTime::from_unix_seconds(1_797_271_200);
        assert_eq!(CacheState::Locked.to_string(), "locked");
        assert_eq!(
            CacheState::Unlocked(CacheExpiry::Idle { expires_at: at }).to_string(),
            "unlocked idle 2026-12-14T18:00:00Z"
        );
        assert_eq!(
            CacheState::Unlocked(CacheExpiry::Lease { deadline: at }).to_string(),
            "unlocked lease 2026-12-14T18:00:00Z"
        );
    }

    #[test]
    fn lease_deadline_adds_whole_seconds_and_saturates() {
        let start = UtcTime::from_unix_seconds(1_000);
        assert_eq!(start.lease_deadline(LeaseDuration::parse("1h").unwrap()).unix_seconds(), 4_600);
        assert_eq!(
            UtcTime::from_unix_seconds(u64::MAX).lease_deadline(LeaseDuration::parse("1m").unwrap()),
            UtcTime::from_unix_seconds(u64::MAX)
        );
    }
}
