//! Five-field cron schedules (`minute hour day-of-month month day-of-week`), in UTC.
//!
//! Each field takes `*`, numbers, ranges (`1-5`), lists (`1,15`) and steps (`*/15`, `0-30/10`).
//! Days of the week run 0-6 from Sunday (7 is Sunday too). As in classic cron, when both the
//! day of the month and the day of the week are restricted, a day matching either one counts.
//! `@hourly`, `@daily`, `@weekly`, `@monthly` and `@yearly` are accepted.

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Schedule {
    minutes: u64,
    hours: u64,
    days: u64,
    months: u64,
    weekdays: u64,
    days_any: bool,
    weekdays_any: bool,
}

fn field(src: &str, min: u32, max: u32, name: &str) -> Result<(u64, bool), String> {
    let mut bits = 0u64;
    let any = src == "*";
    for part in src.split(',') {
        let (range, step) = match part.split_once('/') {
            Some((r, s)) => {
                let step: u32 = s
                    .parse()
                    .ok()
                    .filter(|s| *s > 0)
                    .ok_or_else(|| format!("{name}: bad step {s:?}"))?;
                (r, step)
            }
            None => (part, 1),
        };
        let num = |s: &str| -> Result<u32, String> {
            s.parse::<u32>()
                .ok()
                .filter(|n| (min..=max).contains(n))
                .ok_or_else(|| format!("{name}: {s:?} is not between {min} and {max}"))
        };
        let (lo, hi) = if range == "*" {
            (min, max)
        } else if let Some((a, b)) = range.split_once('-') {
            let (a, b) = (num(a)?, num(b)?);
            if a > b {
                return Err(format!("{name}: range {range:?} runs backwards"));
            }
            (a, b)
        } else {
            let n = num(range)?;
            // "5/15" means from 5 to the end in steps of 15.
            (n, if step > 1 { max } else { n })
        };
        let mut v = lo;
        while v <= hi {
            bits |= 1 << v;
            v += step;
        }
    }
    Ok((bits, any))
}

impl Schedule {
    pub fn parse(src: &str) -> Result<Self, String> {
        let src = src.trim();
        let expanded = match src {
            "@hourly" => "0 * * * *",
            "@daily" | "@midnight" => "0 0 * * *",
            "@weekly" => "0 0 * * 0",
            "@monthly" => "0 0 1 * *",
            "@yearly" | "@annually" => "0 0 1 1 *",
            other => other,
        };
        let parts: Vec<&str> = expanded.split_whitespace().collect();
        if parts.len() != 5 {
            return Err("a schedule has five fields: minute hour day month weekday".into());
        }
        let (minutes, _) = field(parts[0], 0, 59, "minute")?;
        let (hours, _) = field(parts[1], 0, 23, "hour")?;
        let (days, days_any) = field(parts[2], 1, 31, "day of month")?;
        let (months, _) = field(parts[3], 1, 12, "month")?;
        let (mut weekdays, weekdays_any) = field(parts[4], 0, 7, "day of week")?;
        if weekdays & (1 << 7) != 0 {
            weekdays |= 1;
        }
        Ok(Self {
            minutes,
            hours,
            days,
            months,
            weekdays,
            days_any,
            weekdays_any,
        })
    }

    fn day_matches(&self, day: u32, weekday: u32) -> bool {
        let d = self.days & (1 << day) != 0;
        let w = self.weekdays & (1 << weekday) != 0;
        match (self.days_any, self.weekdays_any) {
            (true, true) => true,
            (true, false) => w,
            (false, true) => d,
            (false, false) => d || w,
        }
    }

    /// The first matching minute strictly after `after_ms` (Unix milliseconds), or None if
    /// nothing matches within five years (e.g. February 30th).
    pub fn next_after(&self, after_ms: i64) -> Option<i64> {
        let mut minute = after_ms.div_euclid(60_000) + 1;
        let limit = minute + 5 * 366 * 24 * 60;
        while minute < limit {
            let days = minute.div_euclid(1440);
            let (y, m, d) = civil_from_days(days);
            let weekday = (days + 4).rem_euclid(7) as u32; // 1970-01-01 was a Thursday.
            if self.months & (1 << m) == 0 {
                // Jump to the first day of the next month.
                let (ny, nm) = if m == 12 { (y + 1, 1) } else { (y, m + 1) };
                minute = days_from_civil(ny, nm, 1) * 1440;
                continue;
            }
            if !self.day_matches(d, weekday) {
                minute = (days + 1) * 1440;
                continue;
            }
            let in_day = minute.rem_euclid(1440);
            let (h, mi) = ((in_day / 60) as u32, (in_day % 60) as u32);
            if self.hours & (1 << h) == 0 {
                minute = days * 1440 + (i64::from(h) + 1) * 60;
                continue;
            }
            if self.minutes & (1 << mi) == 0 {
                minute += 1;
                continue;
            }
            return Some(minute * 60_000);
        }
        None
    }
}

/// Days since 1970-01-01 to (year, month, day), proleptic Gregorian.
pub fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

pub fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = i64::from(m);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(y: i64, mo: u32, d: u32, h: i64, mi: i64) -> i64 {
        (days_from_civil(y, mo, d) * 1440 + h * 60 + mi) * 60_000
    }

    #[test]
    fn calendar_round_trips() {
        for days in [-1000, 0, 59, 60, 11_016, 19_000, 20_000, 100_000] {
            let (y, m, d) = civil_from_days(days);
            assert_eq!(days_from_civil(y, m, d), days);
        }
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(
            days_from_civil(2000, 3, 1) - days_from_civil(2000, 2, 28),
            2
        );
    }

    #[test]
    fn next_times() {
        let s = |src: &str| Schedule::parse(src).unwrap();
        let now = at(2026, 12, 4, 10, 7);
        assert_eq!(s("* * * * *").next_after(now), Some(at(2026, 12, 4, 10, 8)));
        assert_eq!(
            s("*/15 * * * *").next_after(now),
            Some(at(2026, 12, 4, 10, 15))
        );
        assert_eq!(s("0 3 * * *").next_after(now), Some(at(2026, 12, 5, 3, 0)));
        assert_eq!(s("@monthly").next_after(now), Some(at(2027, 1, 1, 0, 0)));
        // 2026-12-04 is a Friday; the next Monday is the 7th.
        assert_eq!(
            s("30 9 * * 1").next_after(now),
            Some(at(2026, 12, 7, 9, 30))
        );
        assert_eq!(s("0 0 29 2 *").next_after(now), Some(at(2028, 2, 29, 0, 0)));
        assert_eq!(s("0 0 30 2 *").next_after(now), None);
        // Day of month or day of week.
        assert_eq!(
            s("0 12 25 * 0").next_after(now),
            Some(at(2026, 12, 6, 12, 0))
        );
        assert_eq!(
            s("0 9-17/4 * * 1-5").next_after(now),
            Some(at(2026, 12, 4, 13, 0))
        );
        assert_eq!(
            s("5,10 10 * * *").next_after(now),
            Some(at(2026, 12, 4, 10, 10))
        );
    }

    #[test]
    fn rejects() {
        for bad in [
            "",
            "* * * *",
            "60 * * * *",
            "* 24 * * *",
            "*/0 * * * *",
            "5-1 * * * *",
            "x * * * *",
        ] {
            assert!(Schedule::parse(bad).is_err(), "{bad:?}");
        }
    }
}
