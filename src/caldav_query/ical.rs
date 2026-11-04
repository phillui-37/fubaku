//! Fail-closed iCalendar parsing for the CalDAV query REPORT.
//!
//! Only the parts that the calendar-query time-range filter needs are parsed.
//! Anything malformed or unsupported makes the resource invalid instead of
//! being guessed at: a bad resource must never be reported as matching.

use chrono::{NaiveDate, NaiveDateTime};

const MAX_LINES: usize = 200_000;
const MAX_DEPTH: u8 = 8;
const MAX_TEXT: usize = 16 * 1024 * 1024;

#[derive(Clone, Debug)]
pub struct Property {
    pub name: String,
    pub params: Vec<(String, String)>,
    pub value: String,
}

impl Property {
    pub fn param(&self, name: &str) -> Option<&str> {
        self.params
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

#[derive(Debug)]
pub struct Component {
    pub name: String,
    pub props: Vec<Property>,
    pub children: Vec<Component>,
}

impl Component {
    pub fn get(&self, name: &str) -> Option<&Property> {
        self.props
            .iter()
            .find(|p| p.name.eq_ignore_ascii_case(name))
    }

    pub fn all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Property> + 'a {
        self.props
            .iter()
            .filter(move |p| p.name.eq_ignore_ascii_case(name))
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TimeKind {
    Date,
    Utc,
    Floating,
    Zoned,
}

#[derive(Clone, Debug)]
pub struct TimeValue {
    pub kind: TimeKind,
    pub naive: NaiveDateTime,
    pub is_date: bool,
    pub tzid: Option<String>,
}

/// Parse an iCalendar body into its `VCALENDAR` component.
pub fn parse(text: &str) -> Option<Component> {
    let lines = unfold(text)?;
    let mut idx = 0usize;
    let root = parse_component(&lines, &mut idx, 0)?;
    if !root.name.eq_ignore_ascii_case("VCALENDAR") {
        return None;
    }
    Some(root)
}

fn unfold(text: &str) -> Option<Vec<String>> {
    if text.len() > MAX_TEXT {
        return None;
    }
    let mut out: Vec<String> = Vec::new();
    for raw in text.split('\n') {
        let line = raw.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            let prev = out.last_mut()?;
            prev.push_str(&line[1..]);
            continue;
        }
        if out.len() >= MAX_LINES {
            return None;
        }
        out.push(line.to_string());
    }
    if out.is_empty() {
        return None;
    }
    Some(out)
}

fn parse_component(lines: &[String], idx: &mut usize, depth: u8) -> Option<Component> {
    if depth > MAX_DEPTH {
        return None;
    }
    let line = lines.get(*idx)?;
    let prop = parse_property(line)?;
    if prop.name != "BEGIN" {
        return None;
    }
    let name = prop.value.trim().to_ascii_uppercase();
    if name.is_empty() {
        return None;
    }
    *idx += 1;
    let mut comp = Component {
        name,
        props: Vec::new(),
        children: Vec::new(),
    };
    while let Some(line) = lines.get(*idx) {
        let prop = parse_property(line)?;
        if prop.name == "BEGIN" {
            let child = parse_component(lines, idx, depth + 1)?;
            comp.children.push(child);
            continue;
        }
        if prop.name == "END" {
            if !prop.value.trim().eq_ignore_ascii_case(&comp.name) {
                return None;
            }
            *idx += 1;
            return Some(comp);
        }
        comp.props.push(prop);
        *idx += 1;
    }
    None
}

fn parse_property(line: &str) -> Option<Property> {
    let mut in_quotes = false;
    let mut colon = None;
    for (i, c) in line.char_indices() {
        match c {
            '"' => in_quotes = !in_quotes,
            ':' if !in_quotes => {
                colon = Some(i);
                break;
            }
            _ => {}
        }
    }
    let colon = colon?;
    let head = &line[..colon];
    let value = line[colon + 1..].to_string();
    let mut parts = split_unquoted(head, ';');
    let name = parts.next()?.trim().to_ascii_uppercase();
    if name.is_empty() {
        return None;
    }
    let mut params = Vec::new();
    for part in parts {
        let (k, v) = part.split_once('=')?;
        let k = k.trim().to_ascii_uppercase();
        if k.is_empty() {
            return None;
        }
        let v = v.trim().trim_matches('"');
        params.push((k, v.to_string()));
    }
    Some(Property {
        name,
        params,
        value,
    })
}

fn split_unquoted(text: &str, sep: char) -> impl Iterator<Item = &str> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut in_quotes = false;
    for (i, c) in text.char_indices() {
        if c == '"' {
            in_quotes = !in_quotes;
        } else if c == sep && !in_quotes {
            parts.push(&text[start..i]);
            start = i + c.len_utf8();
        }
    }
    parts.push(&text[start..]);
    parts.into_iter()
}

/// Parse a DATE or DATE-TIME value with an optional TZID.
pub fn parse_time_value(raw: &str, tzid: Option<&str>) -> Option<TimeValue> {
    let raw = raw.trim();
    if raw.is_empty() || raw.contains('/') {
        // PERIOD values are not supported.
        return None;
    }
    let upper = raw.to_ascii_uppercase();
    if !upper.contains('T') {
        if raw.len() != 8 {
            return None;
        }
        let date = NaiveDate::parse_from_str(raw, "%Y%m%d").ok()?;
        if tzid.is_some() {
            return None;
        }
        return Some(TimeValue {
            kind: TimeKind::Date,
            naive: date.and_hms_opt(0, 0, 0)?,
            is_date: true,
            tzid: None,
        });
    }
    let is_utc = upper.ends_with('Z');
    let body = if is_utc { &raw[..raw.len() - 1] } else { raw };
    if body.len() != 15 || body.as_bytes().get(8) != Some(&b'T') {
        return None;
    }
    let naive = NaiveDateTime::parse_from_str(body, "%Y%m%dT%H%M%S").ok()?;
    if is_utc {
        if tzid.is_some() {
            return None;
        }
        return Some(TimeValue {
            kind: TimeKind::Utc,
            naive,
            is_date: false,
            tzid: None,
        });
    }
    let (kind, tzid) = match tzid {
        Some(t) if !t.is_empty() => (TimeKind::Zoned, Some(t.to_string())),
        _ => (TimeKind::Floating, None),
    };
    Some(TimeValue {
        kind,
        naive,
        is_date: false,
        tzid,
    })
}

pub fn parse_time(prop: &Property) -> Option<TimeValue> {
    let value_type = prop.param("VALUE").map(|v| v.to_ascii_uppercase());
    let has_time = prop.value.contains('T');
    match value_type.as_deref() {
        Some("DATE") if has_time => return None,
        Some("DATE-TIME") if !has_time => return None,
        Some("DATE") | Some("DATE-TIME") | None => {}
        Some(_) => return None,
    }
    parse_time_value(&prop.value, prop.param("TZID"))
}

/// Parse an ISO-8601 duration (P#W / P#DT#H#M#S) into seconds.
pub fn parse_duration(value: &str) -> Option<i64> {
    let mut s = value.trim().to_ascii_uppercase();
    let mut sign = 1i64;
    if let Some(rest) = s.strip_prefix('-') {
        sign = -1;
        s = rest.to_string();
    } else if let Some(rest) = s.strip_prefix('+') {
        s = rest.to_string();
    }
    let body = s.strip_prefix('P')?;
    if body.is_empty() {
        return None;
    }
    let bytes = body.as_bytes();
    let mut i = 0usize;
    let mut total = 0i64;
    let mut in_time = false;
    let mut any = false;
    while i < bytes.len() {
        if bytes[i] == b'T' && !in_time {
            in_time = true;
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if start == i || i >= bytes.len() {
            return None;
        }
        let n: i64 = body[start..i].parse().ok()?;
        let designator = bytes[i] as char;
        i += 1;
        let secs = match (in_time, designator) {
            (false, 'W') => n.checked_mul(604_800)?,
            (false, 'D') => n.checked_mul(86_400)?,
            (true, 'H') => n.checked_mul(3_600)?,
            (true, 'M') => n.checked_mul(60)?,
            (true, 'S') => n,
            _ => return None,
        };
        total = total.checked_add(secs)?;
        any = true;
    }
    if !any {
        return None;
    }
    Some(sign * total)
}

/// Parse a UTC offset such as `+0100` or `-050000` into seconds.
pub fn parse_utc_offset(value: &str) -> Option<i32> {
    let v = value.trim();
    let (sign, rest) = match v.as_bytes().first()? {
        b'+' => (1i32, &v[1..]),
        b'-' => (-1i32, &v[1..]),
        _ => return None,
    };
    if rest.is_empty() || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let (h, m, s) = match rest.len() {
        4 => (
            rest[0..2].parse::<i32>().ok()?,
            rest[2..4].parse::<i32>().ok()?,
            0,
        ),
        6 => (
            rest[0..2].parse::<i32>().ok()?,
            rest[2..4].parse::<i32>().ok()?,
            rest[4..6].parse::<i32>().ok()?,
        ),
        _ => return None,
    };
    if h > 23 || m > 59 || s > 59 {
        return None;
    }
    Some(sign * (h * 3_600 + m * 60 + s))
}
