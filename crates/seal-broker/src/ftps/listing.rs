//! A directory's entries, from an `MLSD` listing (RFC 3659), which says what each entry
//! is in a form meant to be read, or else from `LIST`, whose form the server chooses:
//! the Unix `ls -l` form most servers use, or the DOS form of IIS.

/// What an entry is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FtpEntryKind {
    /// A file.
    File,
    /// A directory.
    Directory,
    /// A symbolic link.
    Link,
    /// Anything else the server lists.
    Other,
}

/// One entry of a directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FtpEntry {
    /// Its name, without the directory.
    pub name: String,
    /// What it is.
    pub kind: FtpEntryKind,
    /// Its size in bytes, where the server says.
    pub size: Option<u64>,
    /// When it last changed, in seconds since the Unix epoch, where the server says so
    /// unambiguously: from `MLSD` only, since `LIST` leaves out the year or the zone.
    pub modified: Option<u64>,
}

/// The longest line a listing may have, in bytes. Any valid path is at most 1024 bytes,
/// so a line over this is either malformed or hostile; bounding it also keeps every
/// entry well under a single gRPC message.
pub(crate) const MAX_LINE_BYTES: usize = 4096;

/// The entries of an `MLSD` listing. The directory itself and its parent are left out,
/// and so is a line that cannot be read.
#[cfg(test)]
pub(crate) fn mlsd(listing: &str) -> Vec<FtpEntry> {
    listing.lines().filter_map(parse_mlsd_line).collect()
}

/// Parses one line of an `MLSD` listing.
///
/// `fact=value;fact=value; name`: facts, a space, and the name, which may hold spaces
/// and semicolons.
pub(crate) fn parse_mlsd_line(line: &str) -> Option<FtpEntry> {
    let line = line.strip_suffix('\r').unwrap_or(line);
    let (facts, name) = line.split_once(' ')?;
    if name.is_empty() || name == "." || name == ".." {
        return None;
    }
    let mut kind = FtpEntryKind::Other;
    let mut size = None;
    let mut modified = None;
    for fact in facts.split(';').filter(|fact| !fact.is_empty()) {
        let (fact, value) = fact.split_once('=')?;
        match fact.to_ascii_lowercase().as_str() {
            "type" => {
                kind = match value.to_ascii_lowercase().as_str() {
                    "file" => FtpEntryKind::File,
                    "dir" => FtpEntryKind::Directory,
                    // The directory listed, and its parent.
                    "cdir" | "pdir" => return None,
                    // Unix servers say what a link is this way.
                    link if link.starts_with("os.unix=slink") => FtpEntryKind::Link,
                    _ => FtpEntryKind::Other,
                };
            }
            "size" => size = value.parse().ok(),
            "modify" => modified = timestamp(value),
            _ => {}
        }
    }
    Some(FtpEntry {
        name: name.to_owned(),
        kind,
        size,
        modified,
    })
}

/// An RFC 3659 time, `YYYYMMDDHHMMSS` in UTC with optional fractions, in seconds since
/// the Unix epoch.
fn timestamp(value: &str) -> Option<u64> {
    let whole = value.split('.').next()?;
    if whole.len() != 14 || !whole.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let number = |range: std::ops::Range<usize>| whole[range].parse::<u64>().ok();
    let (year, month, day) = (number(0..4)?, number(4..6)?, number(6..8)?);
    let (hour, minute, second) = (number(8..10)?, number(10..12)?, number(12..14)?);
    if !(1970..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || !(1..=days_in_month(year, month)).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    let days = days_from_epoch(year, month, day);
    Some(days * 86_400 + hour * 3600 + minute * 60 + second)
}

fn is_leap(year: u64) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

fn days_in_month(year: u64, month: u64) -> u64 {
    match month {
        2 if is_leap(year) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Days from 1970-01-01 to a date on or after it, in constant time (Howard Hinnant's
/// civil-to-days formula).
fn days_from_epoch(year: u64, month: u64, day: u64) -> u64 {
    let (y, m) = if month <= 2 {
        (year - 1, month + 9)
    } else {
        (year, month - 3)
    };
    let era = y / 400;
    let yoe = y - era * 400;
    let doy = (153 * m + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    (era * 146_097 + doe) - 719_468
}

/// The entries of a `LIST` listing, in the Unix or the DOS form. A line in neither,
/// such as `total 12`, is left out, and so are the directory itself and its parent.
#[cfg(test)]
pub(crate) fn list(listing: &str) -> Vec<FtpEntry> {
    listing.lines().filter_map(parse_list_line).collect()
}

/// Parses one line of a `LIST` listing, in the Unix or the DOS form.
pub(crate) fn parse_list_line(line: &str) -> Option<FtpEntry> {
    let line = line.strip_suffix('\r').unwrap_or(line);
    let entry = unix_line(line).or_else(|| dos_line(line))?;
    (entry.name != "." && entry.name != "..").then_some(entry)
}

/// The words of a line, each with where it starts.
fn words(line: &str) -> impl Iterator<Item = (usize, &str)> {
    line.split(' ')
        .scan(0, |offset, word| {
            let start = *offset;
            *offset += word.len() + 1;
            Some((start, word))
        })
        .filter(|(_, word)| !word.is_empty())
}

/// `drwxr-xr-x 2 owner group 4096 Dec 16 22:04 name`: the mode, the link count, the
/// owner, the group, the size, three words of date, then the name to the end of the
/// line. Some servers leave the group out.
fn unix_line(line: &str) -> Option<FtpEntry> {
    let mode = line.split(' ').next()?;
    if mode.len() < 10 || !"-dlbcps".contains(mode.chars().next()?) {
        return None;
    }
    let kind = match mode.as_bytes()[0] {
        b'-' => FtpEntryKind::File,
        b'd' => FtpEntryKind::Directory,
        b'l' => FtpEntryKind::Link,
        _ => FtpEntryKind::Other,
    };
    // The date is a month name, a day, and a time or a year: find it, since the
    // words before it vary. Only the prefix up to the start of the name is needed.
    let words: Vec<(usize, &str)> = words(line).take(16).collect();
    let month = words.iter().position(|(_, word)| is_month(word))?;
    if month < 3 || month + 3 >= words.len() {
        return None;
    }
    let size = words[month - 1].1.parse().ok()?;
    let name_start = words[month + 3].0;
    let mut name = &line[name_start..];
    if kind == FtpEntryKind::Link {
        name = name.split(" -> ").next().unwrap_or(name);
    }
    (!name.is_empty()).then(|| FtpEntry {
        name: name.to_owned(),
        kind,
        size: Some(size),
        modified: None,
    })
}

fn is_month(word: &str) -> bool {
    [
        "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
    ]
    .contains(&word.to_ascii_lowercase().as_str())
}

/// `12-16-26  10:04PM       <DIR>          name`, or a size in place of `<DIR>`.
fn dos_line(line: &str) -> Option<FtpEntry> {
    let mut iter = words(line);
    let (_, date) = iter.next()?;
    let (_, time) = iter.next()?;
    let (_, what) = iter.next()?;
    let (name_start, _) = iter.next()?;
    let is_date = date.len() >= 8
        && date
            .bytes()
            .all(|byte| byte.is_ascii_digit() || byte == b'-');
    let is_time = time.contains(':');
    if !is_date || !is_time {
        return None;
    }
    let (kind, size) = if what.eq_ignore_ascii_case("<DIR>") {
        (FtpEntryKind::Directory, None)
    } else {
        (
            FtpEntryKind::File,
            Some(what.replace(',', "").parse().ok()?),
        )
    };
    Some(FtpEntry {
        name: line[name_start..].to_owned(),
        kind,
        size,
        modified: None,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn entry(name: &str, kind: FtpEntryKind, size: Option<u64>, modified: Option<u64>) -> FtpEntry {
        FtpEntry {
            name: name.to_owned(),
            kind,
            size,
            modified,
        }
    }

    #[test]
    fn reads_an_mlsd_listing() {
        let listing = "type=cdir;modify=20261216220400; .\r\n\
                       type=pdir;modify=20261216220400; ..\r\n\
                       type=file;size=220000;modify=20261216220412.123;UNIX.mode=0644; report 2026; final.csv\r\n\
                       Type=DIR;Modify=20000229000000; incoming\r\n\
                       type=OS.unix=slink:/srv/x;size=5; latest\r\n\
                       type=file;size=many; odd\r\n\
                       no facts\r\n\
                       type=file;size=1;\r\n";
        assert_eq!(
            mlsd(listing),
            [
                entry(
                    "report 2026; final.csv",
                    FtpEntryKind::File,
                    Some(220_000),
                    Some(1_797_458_652)
                ),
                entry("incoming", FtpEntryKind::Directory, None, Some(951_782_400)),
                entry("latest", FtpEntryKind::Link, Some(5), None),
                entry("odd", FtpEntryKind::File, None, None),
            ]
        );
    }

    #[test]
    fn mlsd_times_are_utc_and_checked() {
        assert_eq!(timestamp("19700101000000"), Some(0));
        assert_eq!(timestamp("20261216220412"), Some(1_797_458_652));
        assert_eq!(timestamp("20240229235959"), Some(1_709_251_199));
        assert_eq!(timestamp("99991231235959"), Some(253_402_300_799));
        // Constant-time days_from_epoch matches day-by-day counting across leap years.
        let mut expected_days = 0_u64;
        for year in 1970..=2105 {
            for month in 1..=12 {
                assert_eq!(days_from_epoch(year, month, 1), expected_days);
                expected_days += days_in_month(year, month);
            }
        }
        for invalid in [
            "20230229000000",
            "20261316000000",
            "2026121622041",
            "1969123123595x",
            "19691231235959",
        ] {
            assert_eq!(timestamp(invalid), None, "{invalid}");
        }
    }

    #[test]
    fn reads_a_unix_list_listing() {
        let listing = "total 12\r\n\
                       drwxr-xr-x    2 1000     1000         4096 Dec 16 22:04 .\r\n\
                       drwxr-xr-x    3 0        0            4096 Dec 16 22:04 ..\r\n\
                       -rw-r--r--    1 1000     1000       220000 Dec 16 22:04 f0.txt\r\n\
                       -rw-r--r--    1 ftp      ftp             3 Jan  1  2025 a name  with spaces\r\n\
                       drwxr-xr-x    2 1000     1000         4096 Dec 16 22:04 incoming\r\n\
                       lrwxrwxrwx    1 1000     1000            6 Dec 16 22:04 latest -> f0.txt\r\n\
                       -rw-r--r-- 1 owner 9 May 30 12:00 no-group.bin\r\n";
        assert_eq!(
            list(listing),
            [
                entry("f0.txt", FtpEntryKind::File, Some(220_000), None),
                entry("a name  with spaces", FtpEntryKind::File, Some(3), None),
                entry("incoming", FtpEntryKind::Directory, Some(4096), None),
                entry("latest", FtpEntryKind::Link, Some(6), None),
                entry("no-group.bin", FtpEntryKind::File, Some(9), None),
            ]
        );
    }

    #[test]
    fn reads_a_dos_list_listing() {
        let listing = "12-16-26  10:04PM       <DIR>          incoming\r\n\
                       12-16-2026  10:04PM            220,000 report final.csv\r\n\
                       garbage line\r\n";
        assert_eq!(
            list(listing),
            [
                entry("incoming", FtpEntryKind::Directory, None, None),
                entry("report final.csv", FtpEntryKind::File, Some(220_000), None),
            ]
        );
    }
}
