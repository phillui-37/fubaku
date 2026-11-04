//! Occurrence expansion for the `VEVENT`s of one calendar resource.
//!
//! Shapes handled from RFC 5545:
//!
//! - a non-recurring event is a single instance,
//! - an `RRULE` event expands through [`super::rrule::Expander`],
//! - `EXDATE` removes instances, `RDATE` adds instances,
//! - the master `VEVENT` (no `RECURRENCE-ID`) defines the recurrence set,
//!   overrides (`RECURRENCE-ID`) replace individual instances.
//!
//! Every walk is bounded: by the query window, by [`MAX_PERIODS`], and by
//! [`MAX_INSTANCES`]. Anything malformed or unsupported makes the resource
//! invalid. It is never reported as matching on a guess.

use chrono::{Duration, NaiveDateTime};

use super::ical::{self, Component, TimeKind, TimeValue};
use super::rrule::{Expander, Rule, Until};
use super::tz::{Resolver, TzSpec, VTimeZone};

/// Instances tested per event.
const MAX_INSTANCES: usize = 20_000;
/// Recurrence periods walked per event, so a rule that never lands in the
/// window still terminates.
const MAX_PERIODS: u32 = 100_000;

/// Half-open query window in UTC seconds. A `None` bound is unbounded.
#[derive(Clone, Copy, Debug, Default)]
pub struct Window {
    pub start: Option<i64>,
    pub end: Option<i64>,
}

impl Window {
    fn overlaps(&self, start: i64, end: i64) -> bool {
        let qs = self.start.unwrap_or(i64::MIN);
        let qe = self.end.unwrap_or(i64::MAX);
        start < qe && end > qs
    }
}

/// Outcome of inspecting one calendar resource.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// At least one instance overlaps the window.
    Match,
    /// `VEVENT`s exist, none overlap.
    NoMatch,
    /// No `VEVENT` at all: `VTODO`/`VJOURNAL` only, or an empty calendar.
    NoEvents,
    /// Malformed or unsupported. Never reported as matching.
    Invalid,
}

/// The zone an event's DATE-TIME values are expressed in.
type Zone = Option<TzSpec>;

/// A `VEVENT`'s nominal instance duration in wall-clock terms, so a
/// DST-crossing instance keeps its nominal length.
#[derive(Clone)]
struct Shape {
    /// DTSTART wall-clock.
    start: NaiveDateTime,
    /// DTSTART + length, wall-clock.
    end: NaiveDateTime,
    /// Zone for DTSTART and for generated instance starts.
    zone: Zone,
    /// Zone for DTEND. Kept separate: RFC 5545 gives DTEND its own TZID, and it
    /// may differ from DTSTART's. Using DTSTART's zone for the end would put
    /// the end at the wrong instant whenever the two disagree.
    end_zone: Zone,
}

impl Shape {
    /// The first instance's real duration, in seconds.
    ///
    /// DTSTART and DTEND may sit in different zones, so this must be the
    /// distance between the two instants. A wall-clock subtraction would be
    /// wrong by the offset difference.
    fn length(&self) -> Duration {
        let start_utc = match &self.zone {
            Some(tz) => tz.resolve_local(self.start),
            None => Some(self.start.and_utc().timestamp()),
        };
        let end_utc = match &self.end_zone {
            Some(tz) => tz.resolve_local(self.end),
            None => Some(self.end.and_utc().timestamp()),
        };
        match (start_utc, end_utc) {
            (Some(s), Some(e)) => Duration::seconds(e.saturating_sub(s)),
            _ => Duration::zero(),
        }
    }
}

/// Evaluate a whole `VCALENDAR` body against the window.
pub fn evaluate(calendar: &Component, window: Window) -> Outcome {
    let resolver = Resolver::new(
        calendar
            .children
            .iter()
            .filter(|c| c.name.eq_ignore_ascii_case("VTIMEZONE"))
            .filter_map(VTimeZone::parse)
            .collect(),
    );

    let events: Vec<&Component> = calendar
        .children
        .iter()
        .filter(|c| c.name.eq_ignore_ascii_case("VEVENT"))
        .collect();
    if events.is_empty() {
        return Outcome::NoEvents;
    }

    let mut masters: Vec<&Component> = Vec::new();
    let mut overrides: Vec<&Component> = Vec::new();
    for event in events {
        if event.get("RECURRENCE-ID").is_some() {
            overrides.push(event);
        } else {
            masters.push(event);
        }
    }

    // COLLECTION resources may hold several events, but one event may not have
    // two masters. Duplicate or missing UIDs are ambiguous, so fail closed.
    if masters.len() > 1 {
        let mut uids: Vec<&str> = Vec::new();
        for master in &masters {
            let uid = master.get("UID").map(|p| p.value.trim()).unwrap_or("");
            if uid.is_empty() || uids.contains(&uid) {
                return Outcome::Invalid;
            }
            uids.push(uid);
        }
    }

    // The recurrence domain is the master's DTSTART zone. RECURRENCE-ID values
    // are re-expressed in it so they can be compared with expanded instances.
    let master_zone: Zone = match masters.first() {
        Some(master) => match master.get("DTSTART").and_then(ical::parse_time) {
            Some(dtstart) => match zone_of(&dtstart, &resolver) {
                Some(zone) => zone,
                None => return Outcome::Invalid,
            },
            None => return Outcome::Invalid,
        },
        None => None,
    };

    // Overrides replace the instance at their RECURRENCE-ID. Collect those
    // wall-clock values first so the master's expansion can skip them.
    let mut replaced: Vec<NaiveDateTime> = Vec::new();
    let mut override_match = false;
    for event in &overrides {
        let Some(original) = recurrence_id(event, &resolver, &master_zone) else {
            return Outcome::Invalid;
        };
        replaced.push(original);
        let Some(shape) = shape_of(event, &resolver) else {
            return Outcome::Invalid;
        };
        match instance_utc(&shape, shape.start, shape.end) {
            Some((start, end)) if window.overlaps(start, end) => override_match = true,
            Some(_) => {}
            None => return Outcome::Invalid,
        }
    }
    if override_match {
        return Outcome::Match;
    }
    if masters.is_empty() {
        // Only overrides in this resource: none of them matched.
        return Outcome::NoMatch;
    }

    for master in masters {
        match expand_master(master, &replaced, &resolver, window) {
            Some(Outcome::NoMatch) => {}
            Some(other) => return other,
            None => return Outcome::Invalid,
        }
    }
    Outcome::NoMatch
}

/// The instance a `RECURRENCE-ID` names, as a wall-clock value in the master's
/// domain. UTC and zoned values are resolved to an instant and then rendered
/// in the master's zone, so they can be compared with expanded instances.
fn recurrence_id(event: &Component, resolver: &Resolver, target: &Zone) -> Option<NaiveDateTime> {
    let value = ical::parse_time(event.get("RECURRENCE-ID")?)?;
    let instant = match value.kind {
        TimeKind::Utc => value.naive.and_utc().timestamp(),
        TimeKind::Floating | TimeKind::Date => {
            // Already in the master's domain.
            return Some(value.naive);
        }
        TimeKind::Zoned => {
            let spec = resolver.resolve(value.tzid.as_deref()?)?;
            spec.resolve_local(value.naive)?
        }
    };
    match target {
        Some(tz) => tz.to_local(instant),
        None => chrono::DateTime::from_timestamp(instant, 0).map(|d| d.naive_utc()),
    }
}

/// Resolve DTSTART/DTEND/DURATION into a wall-clock shape.
fn shape_of(event: &Component, resolver: &Resolver) -> Option<Shape> {
    let dtstart = ical::parse_time(event.get("DTSTART")?)?;
    let zone = zone_of(&dtstart, resolver)?;
    let start = dtstart.naive;
    // The end carries its own zone when DTEND is present. DURATION and the
    // implicit default length are expressed in DTSTART's zone.
    let (end, end_zone) = match event.get("DTEND") {
        Some(prop) => {
            let dtend = ical::parse_time(prop)?;
            if dtend.is_date != dtstart.is_date {
                return None;
            }
            // An unknown DTEND TZID must fail closed. Inheriting DTSTART's
            // zone here would silently move the end by the offset difference.
            let ez = zone_of(&dtend, resolver)?;
            (dtend.naive, ez)
        }
        None => {
            let end = match event.get("DURATION") {
                Some(prop) => {
                    let secs = ical::parse_duration(&prop.value)?;
                    if secs < 0 {
                        return None;
                    }
                    start.checked_add_signed(Duration::seconds(secs))?
                }
                None if dtstart.is_date => start.checked_add_signed(Duration::days(1))?,
                None => start,
            };
            (end, zone.clone())
        }
    };
    // DTSTART and DTEND may be in different zones, so the ordering check has to
    // be in UTC terms. Comparing the raw wall clocks would reject a valid event
    // such as 09:00Z .. 05:00 America/New_York (09:00-10:00Z).
    let start_utc = match &zone {
        Some(tz) => tz.resolve_local(start)?,
        None => start.and_utc().timestamp(),
    };
    let end_utc = match &end_zone {
        Some(tz) => tz.resolve_local(end)?,
        None => end.and_utc().timestamp(),
    };
    if end_utc < start_utc {
        return None;
    }
    Some(Shape {
        start,
        end,
        zone,
        end_zone,
    })
}

/// The zone for a value: floating and DATE values are handled as UTC; a
/// zoned value must resolve, or the resource is invalid.
fn zone_of(value: &TimeValue, resolver: &Resolver) -> Option<Zone> {
    match value.kind {
        TimeKind::Utc | TimeKind::Floating | TimeKind::Date => Some(None),
        TimeKind::Zoned => Some(Some(resolver.resolve(value.tzid.as_deref()?)?)),
    }
}

fn local_to_utc(zone: &Zone, wall: NaiveDateTime) -> i64 {
    match zone {
        Some(tz) => tz.resolve_local(wall),
        None => Some(wall.and_utc().timestamp()),
    }
    .unwrap_or(i64::MIN)
}

/// Map a wall-clock instance to a UTC half-open interval.
fn instance_utc(shape: &Shape, start: NaiveDateTime, end: NaiveDateTime) -> Option<(i64, i64)> {
    let start_utc = match &shape.zone {
        Some(tz) => tz.resolve_local(start)?,
        None => start.and_utc().timestamp(),
    };
    // The end is resolved in its own zone. When the end is a derived value
    // (DURATION or the implicit default), `shape.end_zone` is DTSTART's zone.
    let end_utc = match &shape.end_zone {
        Some(tz) => tz.resolve_local(end)?,
        None => end.and_utc().timestamp(),
    };
    // A zero-length instance still needs a positive interval to overlap.
    if end_utc > start_utc {
        Some((start_utc, end_utc))
    } else {
        Some((start_utc, start_utc.saturating_add(1)))
    }
}

/// Expand one master event. `None` means invalid.
fn expand_master(
    master: &Component,
    replaced: &[NaiveDateTime],
    resolver: &Resolver,
    window: Window,
) -> Option<Outcome> {
    let shape = shape_of(master, resolver)?;
    let length = shape.length();

    let rules: Vec<_> = master.all("RRULE").collect();
    if rules.len() > 1 {
        // Union-of-RRULE is legal in RFC 5545 but not produced by the clients
        // we accept, and the semantics are easy to get subtly wrong.
        return None;
    }
    let rdates = collect_dates(master, "RDATE", resolver, &shape.zone)?;
    let exdates = collect_dates(master, "EXDATE", resolver, &shape.zone)?;

    let Some(rule_prop) = rules.first() else {
        // Non-recurring: one instance, plus any RDATE additions.
        let mut starts = vec![shape.start];
        starts.extend(rdates.iter().copied());
        return Some(test(&starts, &shape, length, &exdates, replaced, window));
    };

    let rule = Rule::parse(&rule_prop.value)?;
    let until = until_utc(rule.until, &shape.zone)?;
    // COUNT bounds generation itself. Counting only after the walk, or letting
    // the walk run to MAX_INSTANCES first, turns a small COUNT into a failure:
    // `FREQ=DAILY;COUNT=2` with an open-ended window would otherwise collect
    // 20000 candidates and be reported invalid instead of matching.
    let count_cap = rule.count.map(|c| c as usize);

    // Walk periods until the anchor passes the window and UNTIL. Periods only
    // move forward, so stopping early is exact, not an approximation.
    let mut starts: Vec<NaiveDateTime> = Vec::new();
    let mut expander = Expander::new(rule.clone(), shape.start);
    let mut periods: u32 = 0;
    'outer: while let Some((anchor, candidates)) = expander.next_period() {
        periods += 1;
        if periods > MAX_PERIODS {
            return None;
        }
        let anchor_utc = local_to_utc(&shape.zone, anchor);
        let past_window = match window.end {
            Some(end) => anchor_utc >= end,
            None => false,
        };
        let past_until = match until {
            Some(u) => anchor_utc > u,
            None => false,
        };
        if past_window || past_until {
            break;
        }
        for candidate in candidates {
            if candidate != shape.start {
                if let Some(zone) = &shape.zone {
                    if !zone.generated_local_exists(candidate)? {
                        continue;
                    }
                }
            }
            if let Some(u) = until {
                if local_to_utc(&shape.zone, candidate) > u {
                    continue;
                }
            }
            starts.push(candidate);
            // Stop the moment COUNT is reached. Exceptions are applied later
            // and must not consume the count.
            if let Some(cap) = count_cap {
                if starts.len() >= cap {
                    break 'outer;
                }
            }
            if starts.len() > MAX_INSTANCES {
                return None;
            }
        }
    }

    // COUNT limits the rule's own instances, counted from the first one, not
    // counting RDATE additions.
    if let Some(cap) = count_cap {
        starts.sort_unstable();
        starts.dedup();
        starts.truncate(cap);
    }

    starts.extend(rdates.iter().copied());
    Some(test(&starts, &shape, length, &exdates, replaced, window))
}

/// Resolve an `UNTIL` into a UTC instant comparable with instance starts.
fn until_utc(until: Option<Until>, zone: &Zone) -> Option<Option<i64>> {
    match until {
        None => Some(None),
        // An UNTIL with a Z is UTC. A local UNTIL is in the event's zone.
        Some(Until::Instant(i)) => Some(Some(i)),
        Some(Until::Local(local)) => match zone {
            Some(tz) => Some(Some(tz.resolve_local(local)?)),
            None => Some(Some(local.and_utc().timestamp())),
        },
        Some(Until::Date(date)) => {
            // A DATE UNTIL covers the whole day.
            let end = date
                .and_hms_opt(0, 0, 0)?
                .checked_add_signed(Duration::days(1))?;
            Some(Some(local_to_utc(zone, end)))
        }
    }
}

/// Collect EXDATE/RDATE wall-clock values into the recurrence's own domain.
///
/// Generated instance starts are wall-clock values in `shape.zone`. A DATE-TIME
/// exception may carry a different (or no) TZID, so each value is resolved to
/// an instant and then rendered in the recurrence's zone. Comparing raw local
/// components instead would make `EXDATE;TZID=America/New_York:...T090000`
/// miss a 09:00 start that happens to be expressed differently.
fn collect_dates(
    master: &Component,
    name: &str,
    resolver: &Resolver,
    target: &Zone,
) -> Option<Vec<NaiveDateTime>> {
    let mut out = Vec::new();
    for prop in master.all(name) {
        let tzid = prop.param("TZID");
        for raw in prop.value.split(',') {
            let raw = raw.trim();
            if raw.is_empty() {
                continue;
            }
            let value = ical::parse_time_value(raw, tzid)?;
            // Resolve to an instant using the value's own zone.
            let instant = match value.kind {
                TimeKind::Zoned => {
                    let spec = resolver.resolve(value.tzid.as_deref()?)?;
                    spec.resolve_local(value.naive)?
                }
                TimeKind::Utc => value.naive.and_utc().timestamp(),
                TimeKind::Floating | TimeKind::Date => {
                    // Already expressed in the recurrence's domain.
                    out.push(value.naive);
                    continue;
                }
            };
            // Re-express in the recurrence's zone so it matches a start.
            out.push(match target {
                Some(tz) => tz.to_local(instant)?,
                None => chrono::DateTime::from_timestamp(instant, 0)?.naive_utc(),
            });
        }
    }
    Some(out)
}

/// Test candidate starts against EXDATE, overrides, and the window.
fn test(
    starts: &[NaiveDateTime],
    shape: &Shape,
    length: Duration,
    exdates: &[NaiveDateTime],
    replaced: &[NaiveDateTime],
    window: Window,
) -> Outcome {
    if starts.len() > MAX_INSTANCES {
        return Outcome::Invalid;
    }
    // `length` is the absolute duration of the first instance, in seconds.
    // Applying it to each instance's UTC start keeps the event the same real
    // length even where the start zone has a DST transition between two
    // instances. Re-deriving the end from wall-clock components would drift.
    let length_secs = length.num_seconds();
    for start in starts {
        if exdates.contains(start) || replaced.contains(start) {
            continue;
        }
        let start_utc = match &shape.zone {
            Some(tz) => match tz.resolve_local(*start) {
                Some(v) => v,
                None => return Outcome::Invalid,
            },
            None => start.and_utc().timestamp(),
        };
        let mut end_utc = match start_utc.checked_add(length_secs) {
            Some(v) => v,
            None => return Outcome::Invalid,
        };
        // A zero-length instance still needs a positive interval to overlap.
        if end_utc <= start_utc {
            end_utc = start_utc.saturating_add(1);
        }
        if window.overlaps(start_utc, end_utc) {
            return Outcome::Match;
        }
    }
    Outcome::NoMatch
}
