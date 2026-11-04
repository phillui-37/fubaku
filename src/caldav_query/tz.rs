//! Time zone resolution for CalDAV filtering.
//!
//! IANA TZIDs go through `chrono-tz`. When a TZID is not IANA, the offsets and
//! daylight transitions from an embedded `VTIMEZONE` are used. When neither
//! works the resource is invalid: there is no silent UTC fallback.

use std::sync::Arc;

use chrono::{Datelike, Duration, LocalResult, NaiveDateTime, Offset, TimeZone};
use chrono_tz::Tz;

use super::ical::{self, Component};
use super::rrule::{Expander, Rule, Until};

const VTZ_MIN_YEAR: i32 = 1900;
const VTZ_MAX_YEAR: i32 = 2101;
const MAX_TRANSITIONS: usize = 4_000;

#[derive(Clone, Debug)]
pub enum TzSpec {
    Iana(Tz),
    Custom(Arc<Vtz>),
}

impl TzSpec {
    /// RFC 5545 recurrence generation drops nonexistent local times; explicit
    /// DTSTART values still use the pre-gap offset through resolve_local.
    pub fn generated_local_exists(&self, naive: NaiveDateTime) -> Option<bool> {
        match self {
            TzSpec::Iana(tz) => Some(!matches!(tz.from_local_datetime(&naive), LocalResult::None)),
            TzSpec::Custom(vtz) => {
                if !(VTZ_MIN_YEAR..=VTZ_MAX_YEAR).contains(&naive.year()) {
                    return None;
                }
                let local = naive.and_utc().timestamp();
                Some(vtz.offsets.iter().any(|offset| {
                    local
                        .checked_sub(i64::from(*offset))
                        .is_some_and(|utc| vtz.offset_at(utc) == *offset)
                }))
            }
        }
    }

    /// Map a local wall-clock time to a UTC instant.
    ///
    /// Repeated local times (fall-back) resolve to the first occurrence, as
    /// RFC 5545 requires. Skipped local times (spring-forward) use the offset
    /// in effect before the gap.
    pub fn resolve_local(&self, naive: NaiveDateTime) -> Option<i64> {
        match self {
            TzSpec::Iana(tz) => resolve_iana(*tz, naive),
            TzSpec::Custom(vtz) => vtz.resolve_local(naive),
        }
    }

    /// Map a UTC instant to the local wall-clock time in this zone.
    pub fn to_local(&self, instant: i64) -> Option<NaiveDateTime> {
        match self {
            TzSpec::Iana(tz) => tz
                .timestamp_opt(instant, 0)
                .single()
                .map(|dt| dt.naive_local()),
            TzSpec::Custom(vtz) => vtz.to_local(instant),
        }
    }
}

fn resolve_iana(tz: Tz, naive: NaiveDateTime) -> Option<i64> {
    match tz.from_local_datetime(&naive) {
        LocalResult::Single(dt) => Some(dt.timestamp()),
        LocalResult::Ambiguous(first, _second) => Some(first.timestamp()),
        LocalResult::None => {
            // Spring-forward gap: use the offset in effect before the gap.
            for hours in 1..=27i64 {
                let probe = naive.checked_sub_signed(Duration::hours(hours))?;
                if let LocalResult::Single(dt) = tz.from_local_datetime(&probe) {
                    let offset = dt.offset().fix().local_minus_utc();
                    return naive.and_utc().timestamp().checked_sub(i64::from(offset));
                }
            }
            None
        }
    }
}

#[derive(Debug)]
struct Transition {
    utc: i64,
    before: i32,
    after: i32,
}

#[derive(Debug)]
pub struct Vtz {
    transitions: Vec<Transition>,
    offsets: Vec<i32>,
    initial_offset: i32,
}

impl Vtz {
    fn offset_at(&self, utc: i64) -> i32 {
        match self.transitions.binary_search_by_key(&utc, |t| t.utc) {
            Ok(i) => self.transitions[i].after,
            Err(0) => self.initial_offset,
            Err(i) => self.transitions[i - 1].after,
        }
    }

    fn resolve_local(&self, naive: NaiveDateTime) -> Option<i64> {
        if !(VTZ_MIN_YEAR..=VTZ_MAX_YEAR).contains(&naive.year()) {
            return None;
        }
        let target = naive.and_utc().timestamp();
        let mut best: Option<i64> = None;
        for offset in &self.offsets {
            let Some(candidate) = target.checked_sub(i64::from(*offset)) else {
                continue;
            };
            if self.offset_at(candidate) != *offset {
                continue;
            }
            best = Some(match best {
                Some(current) => current.min(candidate),
                None => candidate,
            });
        }
        if best.is_some() {
            return best;
        }
        // Local time in a spring-forward gap: offset before the gap applies.
        for t in &self.transitions {
            if t.after > t.before {
                let gap_start = t.utc.checked_add(i64::from(t.before))?;
                let gap_end = t.utc.checked_add(i64::from(t.after))?;
                if target >= gap_start && target < gap_end {
                    return target.checked_sub(i64::from(t.before));
                }
            }
        }
        None
    }

    fn to_local(&self, instant: i64) -> Option<NaiveDateTime> {
        let local = instant.checked_add(i64::from(self.offset_at(instant)))?;
        let wall = chrono::DateTime::from_timestamp(local, 0)?.naive_utc();
        (VTZ_MIN_YEAR..=VTZ_MAX_YEAR)
            .contains(&wall.year())
            .then_some(wall)
    }
}

/// Resolve an observance RRULE's UNTIL to a UTC instant.
///
/// UNTIL normally carries a `Z`, but a local form is legal. A local UNTIL is
/// converted with the offset in force before the transition (`offset_from`),
/// which is the offset that applies at the moment the observance fires.
fn observance_until(until: Option<Until>, offset_from: i32) -> Option<i64> {
    match until {
        None => None,
        Some(Until::Instant(i)) => Some(i),
        Some(Until::Local(local)) => local
            .and_utc()
            .timestamp()
            .checked_sub(i64::from(offset_from)),
        Some(Until::Date(date)) => date
            .and_hms_opt(0, 0, 0)?
            .and_utc()
            .timestamp()
            .checked_sub(i64::from(offset_from)),
    }
}

struct Observance {
    local_start: NaiveDateTime,
    offset_from: i32,
    offset_to: i32,
    rrule: Option<Rule>,
    rdates: Vec<NaiveDateTime>,
}

pub struct VTimeZone {
    tzid: String,
    observances: Vec<Observance>,
}

impl VTimeZone {
    pub fn parse(comp: &Component) -> Option<VTimeZone> {
        if !comp.name.eq_ignore_ascii_case("VTIMEZONE") {
            return None;
        }
        let tzid = comp.get("TZID")?.value.trim().to_string();
        if tzid.is_empty() {
            return None;
        }
        let mut observances = Vec::new();
        for child in &comp.children {
            if !(child.name.eq_ignore_ascii_case("STANDARD")
                || child.name.eq_ignore_ascii_case("DAYLIGHT"))
            {
                continue;
            }
            let start = ical::parse_time(child.get("DTSTART")?)?;
            if start.kind != ical::TimeKind::Floating || start.is_date {
                return None;
            }
            let offset_from = ical::parse_utc_offset(child.get("TZOFFSETFROM")?.value.trim())?;
            let offset_to = ical::parse_utc_offset(child.get("TZOFFSETTO")?.value.trim())?;
            let mut rrule = None;
            let mut rrule_seen = false;
            for prop in child.all("RRULE") {
                if rrule_seen {
                    return None;
                }
                rrule_seen = true;
                rrule = Some(Rule::parse(&prop.value)?);
            }
            let mut rdates = Vec::new();
            for prop in child.all("RDATE") {
                for value in prop.value.split(',') {
                    let tv = ical::parse_time_value(value, None)?;
                    if tv.kind != ical::TimeKind::Floating || tv.is_date {
                        return None;
                    }
                    rdates.push(tv.naive);
                }
            }
            observances.push(Observance {
                local_start: start.naive,
                offset_from,
                offset_to,
                rrule,
                rdates,
            });
        }
        if observances.is_empty() {
            return None;
        }
        Some(VTimeZone { tzid, observances })
    }

    fn build(&self) -> Option<Vtz> {
        let mut transitions: Vec<Transition> = Vec::new();
        for obs in &self.observances {
            let mut locals = vec![obs.local_start];
            if let Some(rule) = &obs.rrule {
                // An observance RRULE stops at UNTIL. Without this, a
                // VTIMEZONE whose daylight rule ended in the past would keep
                // inventing transitions forever, applying an offset that the
                // producer said no longer holds.
                let until = observance_until(rule.until, obs.offset_from);
                let mut expander = Expander::new(rule.clone(), obs.local_start);
                let mut periods = 0u32;
                while let Some((anchor, candidates)) = expander.next_period() {
                    if anchor.year() > VTZ_MAX_YEAR {
                        break;
                    }
                    let past_until = match until {
                        Some(u) => {
                            let anchor_utc = anchor
                                .and_utc()
                                .timestamp()
                                .checked_sub(i64::from(obs.offset_from));
                            match anchor_utc {
                                Some(a) => a > u,
                                None => true,
                            }
                        }
                        None => false,
                    };
                    if past_until {
                        break;
                    }
                    for candidate in candidates {
                        if candidate.year() < VTZ_MIN_YEAR || candidate.year() > VTZ_MAX_YEAR {
                            continue;
                        }
                        if let Some(u) = until {
                            // UNTIL is a UTC instant; the candidate is a local
                            // wall time, so convert with the offset in force
                            // before the transition.
                            let utc = candidate
                                .and_utc()
                                .timestamp()
                                .checked_sub(i64::from(obs.offset_from));
                            match utc {
                                Some(utc) if utc <= u => {}
                                _ => continue,
                            }
                        }
                        locals.push(candidate);
                    }
                    periods += 1;
                    if periods > 1_000 {
                        return None;
                    }
                }
            }
            for rdate in &obs.rdates {
                if rdate.year() >= VTZ_MIN_YEAR && rdate.year() <= VTZ_MAX_YEAR {
                    locals.push(*rdate);
                }
            }
            for local in locals {
                if local.year() < VTZ_MIN_YEAR || local.year() > VTZ_MAX_YEAR {
                    continue;
                }
                let utc = local
                    .and_utc()
                    .timestamp()
                    .checked_sub(i64::from(obs.offset_from))?;
                transitions.push(Transition {
                    utc,
                    before: obs.offset_from,
                    after: obs.offset_to,
                });
            }
        }
        if transitions.is_empty() || transitions.len() > MAX_TRANSITIONS {
            return None;
        }
        transitions.sort_by_key(|t| t.utc);
        transitions.dedup_by_key(|t| t.utc);
        let initial_offset = transitions[0].before;
        let mut offsets: Vec<i32> = Vec::with_capacity(transitions.len() * 2 + 1);
        offsets.push(initial_offset);
        for t in &transitions {
            offsets.push(t.before);
            offsets.push(t.after);
        }
        offsets.sort_unstable();
        offsets.dedup();
        Some(Vtz {
            transitions,
            offsets,
            initial_offset,
        })
    }
}

/// Resolves TZID parameters against IANA names and embedded VTIMEZONEs.
pub struct Resolver {
    custom: Vec<(String, Arc<Vtz>)>,
}

impl Resolver {
    pub fn new(zones: Vec<VTimeZone>) -> Self {
        let custom = zones
            .into_iter()
            .filter_map(|zone| {
                let tzid = zone.tzid.clone();
                zone.build().map(|vtz| (tzid, Arc::new(vtz)))
            })
            .collect();
        Self { custom }
    }

    pub fn resolve(&self, tzid: &str) -> Option<TzSpec> {
        if let Some(tz) = iana_tz(tzid) {
            return Some(TzSpec::Iana(tz));
        }
        let wanted = tzid.trim().trim_start_matches('/');
        self.custom
            .iter()
            .find(|(name, _)| name.trim().trim_start_matches('/') == wanted)
            .map(|(_, vtz)| TzSpec::Custom(vtz.clone()))
    }
}

fn iana_tz(tzid: &str) -> Option<Tz> {
    let raw = tzid.trim();
    if let Ok(tz) = raw.parse::<Tz>() {
        return Some(tz);
    }
    let trimmed = raw.trim_start_matches('/');
    if trimmed != raw {
        if let Ok(tz) = trimmed.parse::<Tz>() {
            return Some(tz);
        }
    }
    // Some producers prefix the IANA name with their own path, e.g.
    // `/freeassociation.sourceforge.net/Tzfile/Europe/Berlin`.
    let parts: Vec<&str> = trimmed.split('/').collect();
    if parts.len() > 2 {
        let tail = parts[parts.len() - 2..].join("/");
        if let Ok(tz) = tail.parse::<Tz>() {
            return Some(tz);
        }
    }
    None
}
