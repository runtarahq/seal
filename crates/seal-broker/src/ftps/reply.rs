//! FTP replies on the control connection (RFC 959, section 4.2), read with limits: the
//! server is not trusted to keep its lines short or its replies few.

use tokio::io::{AsyncBufRead, AsyncBufReadExt};

/// The longest line a reply may have, with its line end.
const MAX_LINE: usize = 4096;

/// The most lines one reply may have, such as a long `FEAT` or greeting.
const MAX_LINES: usize = 256;

/// One reply: its code and its text. The text is the server's and is never passed on:
/// seal reads only what it needs from it, such as a passive port, and reports the code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Reply {
    pub code: u16,
    /// Each line's text: the first after its code, the others as they came.
    pub lines: Vec<String>,
}

impl Reply {
    /// A preliminary reply: the server will send another.
    pub fn is_preliminary(&self) -> bool {
        (100..200).contains(&self.code)
    }

    /// The operation was done.
    pub fn is_completion(&self) -> bool {
        (200..300).contains(&self.code)
    }

    /// The first line's text.
    pub fn text(&self) -> &str {
        self.lines.first().map_or("", String::as_str)
    }
}

/// Why a reply could not be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReplyError {
    /// The connection ended or failed.
    Closed,
    /// Not a reply, or one over the limits.
    Invalid,
}

/// Reads one reply. A multi-line reply (`123-` … `123 `) is read to its end.
pub(crate) async fn read<R: AsyncBufRead + Unpin>(reader: &mut R) -> Result<Reply, ReplyError> {
    let first = read_line(reader).await?;
    let (code, separator, text) = split(&first).ok_or(ReplyError::Invalid)?;
    let mut lines = vec![text.to_owned()];
    if separator == b' ' {
        return Ok(Reply { code, lines });
    }
    loop {
        if lines.len() >= MAX_LINES {
            return Err(ReplyError::Invalid);
        }
        let line = read_line(reader).await?;
        // The last line repeats the code with a space; any other line is text, even
        // one that starts with digits.
        if let Some((last, b' ', text)) = split(&line)
            && last == code
        {
            lines.push(text.to_owned());
            return Ok(Reply { code, lines });
        }
        lines.push(line);
    }
}

/// A line without its end. The server's text may be in any encoding; what is not
/// UTF-8 is replaced, since seal reads only digits and punctuation from it.
async fn read_line<R: AsyncBufRead + Unpin>(reader: &mut R) -> Result<String, ReplyError> {
    let mut line = Vec::new();
    loop {
        let available = reader.fill_buf().await.map_err(|_| ReplyError::Closed)?;
        if available.is_empty() {
            return Err(ReplyError::Closed);
        }
        let (taken, ended) = match available.iter().position(|byte| *byte == b'\n') {
            Some(end) => (end + 1, true),
            None => (available.len(), false),
        };
        if line.len() + taken > MAX_LINE {
            return Err(ReplyError::Invalid);
        }
        line.extend_from_slice(&available[..taken]);
        reader.consume(taken);
        if ended {
            break;
        }
    }
    line.pop();
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    Ok(String::from_utf8_lossy(&line).into_owned())
}

/// A line's code, the separator after it, and its text, if it starts as a reply does:
/// three digits, the first 1 to 5, then a space or a hyphen.
fn split(line: &str) -> Option<(u16, u8, &str)> {
    let bytes = line.as_bytes();
    if bytes.len() < 3
        || !bytes[..3].iter().all(u8::is_ascii_digit)
        || !(b'1'..=b'5').contains(&bytes[0])
    {
        return None;
    }
    let code = line[..3].parse().ok()?;
    match bytes.get(3) {
        None => Some((code, b' ', "")),
        Some(separator @ (b' ' | b'-')) => Some((code, *separator, &line[4..])),
        Some(_) => None,
    }
}

/// The lowest port a passive data reply may name: well-known privileged ports are
/// refused so a server cannot bounce a data connection onto another service (such as
/// HTTPS on 443) sharing the same host.
const MIN_PASSIVE_PORT: u16 = 1024;

/// The port an `EPSV` reply (229) names, as `(|||port|)` (RFC 2428).
pub(crate) fn extended_passive_port(reply: &Reply) -> Option<u16> {
    let text = reply.text();
    let start = text.find('(')?;
    let end = start + text[start..].find(')')?;
    let inner = &text[start + 1..end];
    let delimiter = inner.chars().next()?;
    if !('!'..='~').contains(&delimiter) {
        return None;
    }
    let fields: Vec<&str> = inner.split(delimiter).collect();
    // Empty, empty, empty, the port, empty: no protocol or address of its own.
    match fields.as_slice() {
        ["", "", "", port, ""] => port.parse().ok().filter(|port| *port >= MIN_PASSIVE_PORT),
        _ => None,
    }
}

/// The port a `PASV` reply (227) names, as `h1,h2,h3,h4,p1,p2`. The address is not
/// returned: seal connects to the address it already checked, whatever the server says,
/// so that a server cannot point a data connection elsewhere.
pub(crate) fn passive_port(reply: &Reply) -> Option<u16> {
    let text = reply.text();
    // The numbers are the first six after the code, wherever the server puts them.
    let start = text.find(|c: char| c.is_ascii_digit())?;
    let numbers: Vec<u16> = text[start..]
        .split(|c: char| !c.is_ascii_digit())
        .filter(|part| !part.is_empty())
        .take(6)
        .map(|part| part.parse::<u16>().ok().filter(|value| *value <= 255))
        .collect::<Option<_>>()?;
    let [_, _, _, _, high, low] = numbers.as_slice() else {
        return None;
    };
    let port = high * 256 + low;
    (port >= MIN_PASSIVE_PORT).then_some(port)
}

/// The facts an `MLSD` listing can give, if `FEAT` lists `MLST`.
pub(crate) fn offers_mlsd(feat: &Reply) -> bool {
    feat.lines
        .iter()
        .any(|line| line.trim_start().to_ascii_uppercase().starts_with("MLST"))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    async fn parse(text: &str) -> Result<Reply, ReplyError> {
        let mut reader = tokio::io::BufReader::new(text.as_bytes());
        read(&mut reader).await
    }

    #[tokio::test]
    async fn reads_single_and_multi_line_replies() {
        let reply = parse("220 (vsFTPd 3.0.5)\r\n").await.unwrap();
        assert_eq!(reply.code, 220);
        assert_eq!(reply.text(), "(vsFTPd 3.0.5)");
        assert!(reply.is_completion());

        let reply = parse("211-Features:\r\n EPSV\r\n MLST type*;size*;\r\n211 End\r\n")
            .await
            .unwrap();
        assert_eq!(reply.code, 211);
        assert_eq!(
            reply.lines,
            ["Features:", " EPSV", " MLST type*;size*;", "End"]
        );
        assert!(offers_mlsd(&reply));

        // A line in the middle that starts with another code, or this one and a
        // hyphen, is text.
        let reply = parse("230-Welcome\n230-still\n150 not the end\n230 Logged in\n")
            .await
            .unwrap();
        assert_eq!(reply.lines.len(), 4);
        assert_eq!(reply.code, 230);
        // A bare code is a reply.
        assert_eq!(parse("200\r\n").await.unwrap().code, 200);
        assert!(parse("150 Opening\r\n").await.unwrap().is_preliminary());
    }

    #[tokio::test]
    async fn refuses_what_is_not_a_reply_or_is_too_long() {
        for text in [
            "hello\r\n",
            "20 short\r\n",
            "620 no\r\n",
            "220x\r\n",
            "\r\n",
            "２２０ wide\r\n",
        ] {
            assert_eq!(parse(text).await, Err(ReplyError::Invalid), "{text:?}");
        }
        assert_eq!(parse("").await, Err(ReplyError::Closed));
        assert_eq!(parse("220 no line end").await, Err(ReplyError::Closed));
        assert_eq!(
            parse("211-unended\r\n more\r\n").await,
            Err(ReplyError::Closed)
        );
        let long = format!("220 {}\r\n", "a".repeat(MAX_LINE));
        assert_eq!(parse(&long).await, Err(ReplyError::Invalid));
        let many = format!("211-a\r\n{}211 end\r\n", " x\r\n".repeat(MAX_LINES));
        assert_eq!(parse(&many).await, Err(ReplyError::Invalid));
    }

    #[tokio::test]
    async fn reads_replies_one_after_another() {
        let mut reader = tokio::io::BufReader::new(&b"331 Password\r\n230 OK\r\n"[..]);
        assert_eq!(read(&mut reader).await.unwrap().code, 331);
        assert_eq!(read(&mut reader).await.unwrap().code, 230);
    }

    fn reply(code: u16, text: &str) -> Reply {
        Reply {
            code,
            lines: vec![text.to_owned()],
        }
    }

    #[test]
    fn reads_passive_ports_and_never_an_address() {
        let epsv = |text| extended_passive_port(&reply(229, text));
        assert_eq!(
            epsv("Entering Extended Passive Mode (|||31001|)"),
            Some(31001)
        );
        assert_eq!(epsv("Extended Passive (!!!1024!)"), Some(1024));
        // Privileged ports (< 1024), addresses, and malformed replies are refused.
        assert_eq!(epsv("Extended Passive (!!!21!)"), None);
        assert_eq!(epsv("Extended Passive (|||443|)"), None);
        assert_eq!(epsv("(|1|10.0.0.1|31001|)"), None);
        assert_eq!(epsv("(|||0|)"), None);
        assert_eq!(epsv("(|||70000|)"), None);
        assert_eq!(epsv("(|||x|)"), None);
        assert_eq!(epsv("no parentheses"), None);

        let pasv = |text| passive_port(&reply(227, text));
        assert_eq!(
            pasv("Entering Passive Mode (127,0,0,1,121,25)."),
            Some(121 * 256 + 25)
        );
        // The address is ignored, wherever it points; privileged ports are refused.
        assert_eq!(
            pasv("Entering Passive Mode (169,254,169,254,4,0)"),
            Some(1024)
        );
        assert_eq!(pasv("Entering Passive Mode (169,254,169,254,0,80)"), None);
        assert_eq!(pasv("Entering Passive Mode (127,0,0,1,1,187)"), None);
        assert_eq!(pasv("=10,0,0,1,4,1"), Some(1025));
        assert_eq!(pasv("(127,0,0,1,256,1)"), None);
        assert_eq!(pasv("(127,0,0,1,0,0)"), None);
        assert_eq!(pasv("(127,0,0,1,4)"), None);
    }
}
