//! Bounded RRULE parsing and expansion.
//!
//! Expansion works on naive wall-clock times in the recurrence's local domain.
//! The timezone layer maps each generated wall-clock time to an instant. Only
//! DAILY, WEEKLY, MONTHLY and YEARLY with INTERVAL, COUNT, UNTIL, BYDAY,
//! BYMONTHDAY and BYMONTH are supported; anything else is invalid and the
//! resource fails closed.

use chrono::{Datelike, Duration, NaiveDate, NaiveDateTime, Weekday};

/// Hard cap on generated periods. A window-bounded query stops far earlier.
pub const MAX_PERIODS: u32 = 200_000;
const MAX_DAYS_PER_PERIOD: usize = 400;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Freq {
    Daily,
    Weekly,
    Monthly,
    Yearly,
}

#[derive(Clone, Copy, Debug)]
pub struct ByDay {
    pub weekday: Weekday,
    pub ordinal: Option<i32>,
}

#[derive(Clone, Copy, Debug)]
pub enum Until {
    Instant(i64),
    Local(NaiveDateTime),
    Date(NaiveDate),
}

#[derive(Clone, Debug)]
pub struct Rule {
    pub freq: Freq,
    pub interval: u32,
    pub count: Option<u32>,
    pub until: Option<Until>,
    pub byday: Vec<ByDay>,
    pub bymonthday: Vec<i32>,
    pub bymonth: Vec<u32>,
    pub wkst: Weekday,
}

impl Rule {
    /// Parse an RRULE value. Returns `None` for anything malformed or outside
    /// the supported subset.
    pub fn parse(value: &str) -> Option<Rule> {
        let mut freq = None;
        let mut interval = 1u32;
        let mut count = None;
        let mut until = None;
        let mut byday: Vec<ByDay> = Vec::new();
        let mut bymonthday: Vec<i32> = Vec::new();
        let mut bymonth: Vec<u32> = Vec::new();
        let mut wkst = Weekday::Mon;
        let mut seen_byday = false;
        let mut seen_bymonthday = false;
        let mut seen_bymonth = false;
        let mut seen_wkst = false;
        for part in value.split(';') {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            let (key, val) = part.split_once('=')?;
            let key = key.trim().to_ascii_uppercase();
            let val = val.trim();
            match key.as_str() {
                "FREQ" => {
                    if freq.is_some() {
                        return None;
                    }
                    freq = Some(match val.to_ascii_uppercase().as_str() {
                        "DAILY" => Freq::Daily,
                        "WEEKLY" => Freq::Weekly,
                        "MONTHLY" => Freq::Monthly,
                        "YEARLY" => Freq::Yearly,
                        _ => return None,
                    });
                }
                "INTERVAL" => {
                    interval = parse_u32(val)?;
                    if interval == 0 {
                        return None;
                    }
                }
                "COUNT" => {
                    if count.is_some() {
                        return None;
                    }
                    let v = parse_u32(val)?;
                    if v == 0 {
                        return None;
                    }
                    count = Some(v);
                }
                "UNTIL" => {
                    if until.is_some() {
                        return None;
                    }
                    until = Some(parse_until(val)?);
                }
                "BYDAY" => {
                    if seen_byday {
                        return None;
                    }
                    seen_byday = true;
                    for item in val.split(',') {
                        byday.push(parse_byday(item)?);
                    }
                    if byday.is_empty() {
                        return None;
                    }
                }
                "BYMONTHDAY" => {
                    if seen_bymonthday {
                        return None;
                    }
                    seen_bymonthday = true;
                    for item in val.split(',') {
                        bymonthday.push(parse_bymonthday(item)?);
                    }
                    if bymonthday.is_empty() {
                        return None;
                    }
                }
                "BYMONTH" => {
                    if seen_bymonth {
                        return None;
                    }
                    seen_bymonth = true;
                    for item in val.split(',') {
                        let m: u32 = item.trim().parse().ok()?;
                        if !(1..=12).contains(&m) {
                            return None;
                        }
                        bymonth.push(m);
                    }
                    bymonth.sort_unstable();
                    bymonth.dedup();
                }
                "WKST" => {
                    if seen_wkst {
                        return None;
                    }
                    seen_wkst = true;
                    wkst = parse_weekday(val)?;
                }
                // Unsupported or unknown rule parts: fail closed.
                _ => return None,
            }
        }
        let freq = freq?;
        if count.is_some() && until.is_some() {
            return None;
        }
        if matches!(freq, Freq::Daily | Freq::Weekly) && byday.iter().any(|d| d.ordinal.is_some()) {
            return None;
        }
        Some(Rule {
            freq,
            interval,
            count,
            until,
            byday,
            bymonthday,
            bymonth,
            wkst,
        })
    }
}

fn parse_u32(value: &str) -> Option<u32> {
    let v = value.trim();
    if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    v.parse().ok()
}

fn parse_until(value: &str) -> Option<Until> {
    let raw = value.trim();
    let upper = raw.to_ascii_uppercase();
    if upper.ends_with('Z') {
        let body = &raw[..raw.len() - 1];
        if body.len() != 15 || body.as_bytes().get(8) != Some(&b'T') {
            return None;
        }
        let naive = NaiveDateTime::parse_from_str(body, "%Y%m%dT%H%M%S").ok()?;
        return Some(Until::Instant(naive.and_utc().timestamp()));
    }
    if upper.contains('T') {
        if raw.len() != 15 || raw.as_bytes().get(8) != Some(&b'T') {
            return None;
        }
        let naive = NaiveDateTime::parse_from_str(raw, "%Y%m%dT%H%M%S").ok()?;
        return Some(Until::Local(naive));
    }
    if raw.len() == 8 {
        let date = NaiveDate::parse_from_str(raw, "%Y%m%d").ok()?;
        return Some(Until::Date(date));
    }
    None
}

fn parse_byday(value: &str) -> Option<ByDay> {
    let item = value.trim().to_ascii_uppercase();
    // BYDAY is ASCII by grammar. Reject non-ASCII before slicing by byte
    // length: `split_at(len - 2)` panics when that offset is not a char
    // boundary, e.g. for a 3-byte character such as `\u{20ac}`.
    if !item.is_ascii() || item.len() < 2 {
        return None;
    }
    let (prefix, wd) = item.split_at(item.len() - 2);
    let weekday = parse_weekday(wd)?;
    let ordinal = if prefix.is_empty() {
        None
    } else {
        let prefix = prefix.strip_prefix('+').unwrap_or(prefix);
        let n: i32 = prefix.parse().ok()?;
        if n == 0 || n.unsigned_abs() > 53 {
            return None;
        }
        Some(n)
    };
    Some(ByDay { weekday, ordinal })
}

fn parse_bymonthday(value: &str) -> Option<i32> {
    let item = value.trim();
    let item = item.strip_prefix('+').unwrap_or(item);
    let n: i32 = item.parse().ok()?;
    if n == 0 || n.unsigned_abs() > 31 {
        return None;
    }
    Some(n)
}

fn parse_weekday(value: &str) -> Option<Weekday> {
    match value.trim().to_ascii_uppercase().as_str() {
        "MO" => Some(Weekday::Mon),
        "TU" => Some(Weekday::Tue),
        "WE" => Some(Weekday::Wed),
        "TH" => Some(Weekday::Thu),
        "FR" => Some(Weekday::Fri),
        "SA" => Some(Weekday::Sat),
        "SU" => Some(Weekday::Sun),
        _ => None,
    }
}

/// Generates candidates one recurrence period at a time.
///
/// Periods are anchored at DTSTART (the week containing it, its month, its
/// year). Each call returns the period anchor and the ascending candidates in
/// that period. The caller stops as soon as the anchor passes its window, so
/// unbounded rules cannot run forever.
pub struct Expander {
    rule: Rule,
    dtstart: NaiveDateTime,
    period: u32,
    done: bool,
}

impl Expander {
    pub fn new(rule: Rule, dtstart: NaiveDateTime) -> Self {
        Self {
            rule,
            dtstart,
            period: 0,
            done: false,
        }
    }

    pub fn next_period(&mut self) -> Option<(NaiveDateTime, Vec<NaiveDateTime>)> {
        if self.done {
            return None;
        }
        if self.period >= MAX_PERIODS {
            self.done = true;
            return None;
        }
        let idx = i64::from(self.period);
        self.period += 1;
        match self.period_candidates(idx) {
            Some((anchor, candidates)) => Some((anchor, candidates)),
            None => {
                self.done = true;
                None
            }
        }
    }

    fn period_candidates(&self, idx: i64) -> Option<(NaiveDateTime, Vec<NaiveDateTime>)> {
        let start_date = self.dtstart.date();
        let time = self.dtstart.time();
        let interval = i64::from(self.rule.interval);
        match self.rule.freq {
            Freq::Daily => {
                let days = idx.checked_mul(interval)?;
                let date = start_date.checked_add_signed(Duration::days(days))?;
                let anchor = date.and_hms_opt(0, 0, 0)?;
                let candidates = self.day_candidates(date, time);
                Some((anchor, candidates))
            }
            Freq::Weekly => {
                let base = week_start(start_date, self.rule.wkst);
                let weeks = idx.checked_mul(interval)?;
                let ws = base.checked_add_signed(Duration::weeks(weeks))?;
                let anchor = ws.and_hms_opt(0, 0, 0)?;
                let weekdays: Vec<Weekday> = if self.rule.byday.is_empty() {
                    vec![start_date.weekday()]
                } else {
                    let mut v: Vec<Weekday> = self.rule.byday.iter().map(|d| d.weekday).collect();
                    v.sort_by_key(|w| w.num_days_from_monday());
                    v.dedup();
                    v
                };
                let mut out = Vec::new();
                for off in 0..7i64 {
                    let date = ws.checked_add_signed(Duration::days(off))?;
                    if !weekdays.contains(&date.weekday()) {
                        continue;
                    }
                    out.extend(self.day_candidates(date, time));
                }
                out.sort_unstable();
                out.dedup();
                Some((anchor, out))
            }
            Freq::Monthly => {
                let months = idx.checked_mul(interval)?;
                let (year, month) = add_months(start_date.year(), start_date.month(), months)?;
                let anchor = NaiveDate::from_ymd_opt(year, month, 1)?.and_hms_opt(0, 0, 0)?;
                let mut out = Vec::new();
                for day in self.month_days(year, month) {
                    let date = NaiveDate::from_ymd_opt(year, month, day)?;
                    out.extend(self.day_candidates(date, time));
                }
                out.sort_unstable();
                out.dedup();
                Some((anchor, out))
            }
            Freq::Yearly => {
                let years = idx.checked_mul(interval)?;
                let year = i64::from(start_date.year()).checked_add(years)?;
                let year: i32 = year.try_into().ok()?;
                let anchor = NaiveDate::from_ymd_opt(year, 1, 1)?.and_hms_opt(0, 0, 0)?;
                let mut dates: Vec<NaiveDate> = Vec::new();
                if self.rule.bymonthday.is_empty() && self.rule.byday.is_empty() {
                    let months: Vec<u32> = if self.rule.bymonth.is_empty() {
                        vec![start_date.month()]
                    } else {
                        self.rule.bymonth.clone()
                    };
                    for month in months {
                        if let Some(date) = NaiveDate::from_ymd_opt(year, month, start_date.day()) {
                            dates.push(date);
                        }
                    }
                } else if !self.rule.bymonthday.is_empty() {
                    // RFC 5545 3.3.10: with FREQ=YEARLY, BYMONTHDAY without
                    // BYMONTH expands every month of the year, not just
                    // DTSTART's month. `BYMONTHDAY=15` is the 15th of each
                    // month; `BYMONTH=3;BYMONTHDAY=15` is March only.
                    let months: Vec<u32> = if self.rule.bymonth.is_empty() {
                        (1..=12).collect()
                    } else {
                        self.rule.bymonth.clone()
                    };
                    for month in months {
                        for day in expand_bymonthday(year, month, &self.rule.bymonthday) {
                            let Some(date) = NaiveDate::from_ymd_opt(year, month, day) else {
                                continue;
                            };
                            if !self.rule.byday.is_empty()
                                && !self.rule.byday.iter().any(|d| d.weekday == date.weekday())
                            {
                                continue;
                            }
                            dates.push(date);
                        }
                    }
                } else if self.rule.bymonth.is_empty() {
                    dates.extend(expand_byday_year(year, &self.rule.byday));
                } else {
                    for month in self.rule.bymonth.clone() {
                        for day in expand_byday_month(year, month, &self.rule.byday) {
                            if let Some(date) = NaiveDate::from_ymd_opt(year, month, day) {
                                dates.push(date);
                            }
                        }
                    }
                }
                let mut out = Vec::new();
                for date in dates {
                    out.extend(self.day_candidates(date, time));
                }
                out.sort_unstable();
                out.dedup();
                Some((anchor, out))
            }
        }
    }

    /// Apply DTSTART-relative filters and convert a date plus time-of-day to a
    /// candidate. Returns zero or one candidate.
    fn day_candidates(&self, date: NaiveDate, time: chrono::NaiveTime) -> Vec<NaiveDateTime> {
        if !self.rule.bymonth.is_empty() && !self.rule.bymonth.contains(&date.month()) {
            return Vec::new();
        }
        if !self.rule.bymonthday.is_empty() && !bymonthday_matches(date, &self.rule.bymonthday) {
            return Vec::new();
        }
        if !self.rule.byday.is_empty()
            && !self.rule.byday.iter().any(|d| d.weekday == date.weekday())
        {
            return Vec::new();
        }
        let candidate: NaiveDateTime = date.and_time(time);
        if candidate < self.dtstart {
            return Vec::new();
        }
        vec![candidate]
    }

    /// Days of a month selected by BYMONTHDAY / BYDAY, or DTSTART's day.
    fn month_days(&self, year: i32, month: u32) -> Vec<u32> {
        if !self.rule.bymonth.is_empty() && !self.rule.bymonth.contains(&month) {
            return Vec::new();
        }
        let has_md = !self.rule.bymonthday.is_empty();
        let has_bd = !self.rule.byday.is_empty();
        let mut days = if has_md {
            expand_bymonthday(year, month, &self.rule.bymonthday)
        } else if has_bd {
            Vec::new()
        } else {
            let start = self.dtstart.date();
            vec![start.day()]
        };
        if has_bd {
            let wd_days = expand_byday_month(year, month, &self.rule.byday);
            days = if has_md {
                days.into_iter().filter(|d| wd_days.contains(d)).collect()
            } else {
                wd_days
            };
        }
        if let Some(dim) = days_in_month(year, month) {
            days.retain(|d| *d >= 1 && *d <= dim);
        }
        days.sort_unstable();
        days.dedup();
        if days.len() > MAX_DAYS_PER_PERIOD {
            days.truncate(MAX_DAYS_PER_PERIOD);
        }
        days
    }
}

fn days_in_month(year: i32, month: u32) -> Option<u32> {
    let first = NaiveDate::from_ymd_opt(year, month, 1)?;
    let next = if month == 12 {
        NaiveDate::from_ymd_opt(year.checked_add(1)?, 1, 1)?
    } else {
        NaiveDate::from_ymd_opt(year, month + 1, 1)?
    };
    Some((next - first).num_days() as u32)
}

fn add_months(year: i32, month: u32, months: i64) -> Option<(i32, u32)> {
    let total = i64::from(year)
        .checked_mul(12)?
        .checked_add(i64::from(month) - 1)?
        .checked_add(months)?;
    let y: i32 = total.div_euclid(12).try_into().ok()?;
    let m = (total.rem_euclid(12) + 1) as u32;
    Some((y, m))
}

fn bymonthday_matches(date: NaiveDate, list: &[i32]) -> bool {
    let dim = match days_in_month(date.year(), date.month()) {
        Some(v) => v as i32,
        None => return false,
    };
    let day = date.day() as i32;
    list.iter().any(|v| {
        if *v > 0 {
            *v == day
        } else {
            dim + *v + 1 == day
        }
    })
}

fn expand_bymonthday(year: i32, month: u32, list: &[i32]) -> Vec<u32> {
    let Some(dim) = days_in_month(year, month) else {
        return Vec::new();
    };
    let dim = dim as i32;
    let mut out = Vec::new();
    for v in list {
        let day = if *v > 0 { *v } else { dim + *v + 1 };
        if (1..=dim).contains(&day) {
            out.push(day as u32);
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

fn expand_byday_month(year: i32, month: u32, list: &[ByDay]) -> Vec<u32> {
    let Some(dim) = days_in_month(year, month) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for byday in list {
        match byday.ordinal {
            None => {
                for day in 1..=dim {
                    if let Some(date) = NaiveDate::from_ymd_opt(year, month, day) {
                        if date.weekday() == byday.weekday {
                            out.push(day);
                        }
                    }
                }
            }
            Some(n) => {
                let mut hits: Vec<u32> = Vec::new();
                for day in 1..=dim {
                    if let Some(date) = NaiveDate::from_ymd_opt(year, month, day) {
                        if date.weekday() == byday.weekday {
                            hits.push(day);
                        }
                    }
                }
                let pick = if n > 0 {
                    hits.get((n - 1) as usize).copied()
                } else {
                    let back = (-n) as usize;
                    if hits.len() >= back {
                        hits.get(hits.len() - back).copied()
                    } else {
                        None
                    }
                };
                if let Some(day) = pick {
                    out.push(day);
                }
            }
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

fn expand_byday_year(year: i32, list: &[ByDay]) -> Vec<NaiveDate> {
    let mut out = Vec::new();
    for byday in list {
        match byday.ordinal {
            None => {
                let Some(mut date) = NaiveDate::from_ymd_opt(year, 1, 1) else {
                    continue;
                };
                while date.year() == year {
                    if date.weekday() == byday.weekday {
                        out.push(date);
                    }
                    let Some(next) = date.succ_opt() else { break };
                    date = next;
                }
            }
            Some(n) => {
                let first = first_weekday_on_or_after(year, 1, 1, byday.weekday);
                let last = last_weekday_on_or_before(year, 12, 31, byday.weekday);
                let pick = if n > 0 {
                    first.and_then(|d| d.checked_add_signed(Duration::weeks(i64::from(n - 1))))
                } else {
                    last.and_then(|d| d.checked_sub_signed(Duration::weeks(i64::from(-n - 1))))
                };
                if let Some(date) = pick {
                    if date.year() == year {
                        out.push(date);
                    }
                }
            }
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

fn first_weekday_on_or_after(
    year: i32,
    month: u32,
    day: u32,
    weekday: Weekday,
) -> Option<NaiveDate> {
    let mut date = NaiveDate::from_ymd_opt(year, month, day)?;
    for _ in 0..7 {
        if date.weekday() == weekday {
            return Some(date);
        }
        date = date.succ_opt()?;
    }
    None
}

fn last_weekday_on_or_before(
    year: i32,
    month: u32,
    day: u32,
    weekday: Weekday,
) -> Option<NaiveDate> {
    let mut date = NaiveDate::from_ymd_opt(year, month, day)?;
    for _ in 0..7 {
        if date.weekday() == weekday {
            return Some(date);
        }
        date = date.pred_opt()?;
    }
    None
}

fn week_start(date: NaiveDate, wkst: Weekday) -> NaiveDate {
    let delta = (i64::from(date.weekday().num_days_from_monday())
        - i64::from(wkst.num_days_from_monday()))
    .rem_euclid(7);
    date.checked_sub_signed(Duration::days(delta))
        .unwrap_or(date)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Collect up to `n` starts, honouring the rule's COUNT. `Expander` only
    /// generates candidates; COUNT is the caller's business.
    fn dates(rule: &str, start: &str, n: usize) -> Vec<String> {
        let parsed = Rule::parse(rule).expect("rule parses");
        let count = parsed.count.map(|c| c as usize).unwrap_or(usize::MAX);
        let dtstart = NaiveDateTime::parse_from_str(start, "%Y%m%dT%H%M%S").unwrap();
        let mut ex = Expander::new(parsed, dtstart);
        let mut out = Vec::new();
        while out.len() < n.min(count) {
            let Some((_anchor, candidates)) = ex.next_period() else {
                break;
            };
            for c in candidates {
                if out.len() == n.min(count) {
                    break;
                }
                out.push(c.format("%Y%m%dT%H%M%S").to_string());
            }
        }
        out
    }

    #[test]
    fn daily_interval_and_count() {
        let got = dates("FREQ=DAILY;INTERVAL=3;COUNT=3", "20260101T090000", 5);
        assert_eq!(
            got,
            vec!["20260101T090000", "20260104T090000", "20260107T090000"]
        );
    }

    #[test]
    fn weekly_byday() {
        let got = dates("FREQ=WEEKLY;BYDAY=MO,WE;COUNT=4", "20260105T100000", 6);
        assert_eq!(
            got,
            vec![
                "20260105T100000",
                "20260107T100000",
                "20260112T100000",
                "20260114T100000"
            ]
        );
    }

    #[test]
    fn monthly_byday_and_last_day() {
        let got = dates("FREQ=MONTHLY;BYDAY=2TU;COUNT=3", "20260113T000000", 5);
        assert_eq!(
            got,
            vec!["20260113T000000", "20260210T000000", "20260310T000000"]
        );
        let got = dates("FREQ=MONTHLY;BYMONTHDAY=-1;COUNT=3", "20260131T000000", 5);
        assert_eq!(
            got,
            vec!["20260131T000000", "20260228T000000", "20260331T000000"]
        );
    }

    #[test]
    fn yearly_by_month_day() {
        let got = dates(
            "FREQ=YEARLY;BYMONTH=3;BYMONTHDAY=10;COUNT=2",
            "20260310T120000",
            4,
        );
        assert_eq!(got, vec!["20260310T120000", "20270310T120000"]);
    }

    #[test]
    fn yearly_last_sunday_of_march() {
        let got = dates(
            "FREQ=YEARLY;BYMONTH=3;BYDAY=-1SU;COUNT=3",
            "20260329T020000",
            5,
        );
        assert_eq!(
            got,
            vec!["20260329T020000", "20270328T020000", "20280326T020000"]
        );
    }

    #[test]
    fn rejects_unsupported_or_malformed() {
        for bad in [
            "FREQ=HOURLY",
            "FREQ=DAILY;BYSETPOS=1",
            "FREQ=DAILY;INTERVAL=0",
            "FREQ=DAILY;COUNT=abc",
            "FREQ=DAILY;COUNT=2;UNTIL=20260101T000000Z",
            "COUNT=2",
            "FREQ=WEEKLY;BYDAY=1MO",
            "FREQ=MONTHLY;BYMONTHDAY=0",
        ] {
            assert!(Rule::parse(bad).is_none(), "{bad} must be rejected");
        }
    }
}
