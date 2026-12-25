use std::cmp::Reverse;
use std::collections::HashMap;
use std::fmt::Write as _;
use std::io::{self, ErrorKind, Read, Write};

use aho_corasick::{AhoCorasick, AhoCorasickKind, MatchKind};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};

/// Values and encoded variants shorter than this are not masked: short strings occur in
/// ordinary output and masking them would corrupt it.
pub const MIN_LEN: usize = 6;

pub struct Masker {
    patterns: Vec<Vec<u8>>,
    markers: Vec<String>,
    all: Index,
    /// Base64 patterns only. Searched on a copy of the input with `\n` and `\r` removed, so a
    /// wrapped encoding matches at any column width. Other spellings stay contiguous: a line
    /// break there is part of the text, not an encoder's wrap.
    folded: Index,
}

impl Masker {
    /// Takes `(entry name, value)` pairs; a match of any variant of a value is replaced with
    /// `***<entry name>***`.
    pub fn new<'a>(secrets: impl IntoIterator<Item = (&'a str, &'a str)>) -> Self {
        let mut seen = HashMap::new();
        let mut patterns: Vec<Vec<u8>> = Vec::new();
        let mut markers = Vec::new();
        let mut folds = Vec::new();
        for (name, value) in secrets {
            if value.len() < MIN_LEN {
                continue;
            }
            for (p, fold) in variants(value) {
                if p.len() < MIN_LEN {
                    continue;
                }
                if let Some(&i) = seen.get(&p) {
                    // The same bytes can be the raw value and a base64 form. Folding then still
                    // matches the encoding when an encoder wraps it.
                    folds[i] |= fold;
                    continue;
                }
                seen.insert(p.clone(), patterns.len());
                patterns.push(p);
                markers.push(format!("***{name}***"));
                folds.push(fold);
            }
        }
        let all = Index::new(&patterns, 0..patterns.len());
        let folded = Index::new(&patterns, (0..patterns.len()).filter(|&i| folds[i]));
        let mut masker = Masker {
            patterns,
            markers,
            all,
            folded,
        };
        // The output is not masked again, so a marker that contains a pattern (a value equal to
        // its entry's name, say) would print it; `***` is shorter than any pattern.
        let mut prints_a_value = HashMap::new();
        for marker in &masker.markers {
            if !prints_a_value.contains_key(marker) {
                let bytes = marker.as_bytes();
                let found = masker.find(bytes, &masker.flat(bytes)).next().is_some();
                prints_a_value.insert(marker.clone(), found);
            }
        }
        for marker in &mut masker.markers {
            if prints_a_value[marker] {
                *marker = "***".into();
            }
        }
        masker
    }

    /// The matches in `buf`, leftmost first, the longest one at each offset, none overlapping.
    /// `flat` is `self.flat(buf)`.
    fn find<'b>(&'b self, buf: &'b [u8], flat: &'b Flat) -> impl Iterator<Item = Match> + 'b {
        let mut contiguous = self.all.starts(buf).peekable();
        let mut folded = self.folded.starts(&flat.bytes).peekable();
        let mut pos = 0;
        // Both searches advance together: a match found by one drops only the matches of the other
        // that overlap it, never one that starts after it.
        std::iter::from_fn(move || {
            loop {
                let a = contiguous.peek().map(|c| c.start);
                let b = folded.peek().map(|c| flat.offsets[c.start]);
                let start = match (a, b) {
                    (Some(a), Some(b)) => a.min(b),
                    (a, b) => a.or(b)?,
                };
                let here = contiguous.next_if(|_| a == Some(start));
                let wrapped = folded.next_if(|_| b == Some(start));
                if start < pos {
                    continue;
                }
                let here = here.and_then(|c| {
                    let pattern = self.all.longest(&self.patterns, &c, buf)?;
                    Some((start + self.patterns[pattern].len(), pattern))
                });
                let wrapped = wrapped.and_then(|c| {
                    let pattern = self.folded.longest(&self.patterns, &c, &flat.bytes)?;
                    let last = c.start + self.patterns[pattern].len() - 1;
                    Some((flat.offsets[last] + 1, pattern))
                });
                let Some((end, pattern)) = here
                    .into_iter()
                    .chain(wrapped)
                    .min_by_key(|&(end, pattern)| (Reverse(end), pattern))
                else {
                    continue;
                };
                pos = end;
                return Some(Match {
                    pattern,
                    start,
                    end,
                });
            }
        })
    }

    /// What the folded patterns are searched in: nothing when `buf` has no line break, as each of
    /// their matches is then a contiguous one too.
    fn flat(&self, buf: &[u8]) -> Flat {
        if self.folded.max_len > 0 && buf.iter().any(|&b| is_line_break(b)) {
            Flat::new(buf)
        } else {
            Flat::default()
        }
    }

    pub fn stream(&self) -> Stream<'_> {
        Stream {
            masker: self,
            held: Vec::new(),
        }
    }

    /// Copies `r` to `w` masked, flushing after each read so interactive output stays live.
    pub fn copy(&self, mut r: impl Read, mut w: impl Write) -> io::Result<()> {
        let mut stream = self.stream();
        let mut buf = vec![0; 8192];
        let mut out = Vec::new();
        loop {
            let n = match r.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            };
            out.clear();
            stream.push(&buf[..n], &mut out);
            w.write_all(&out)?;
            w.flush()?;
        }
        out.clear();
        stream.finish(&mut out);
        w.write_all(&out)?;
        w.flush()
    }

    /// Start of the shortest tail of `buf` that may still grow into a pattern. Those bytes wait
    /// for more input. For base64, `\n` and `\r` inside that tail do not end it.
    fn hold_point(&self, buf: &[u8]) -> usize {
        let contiguous = self.all.hold_point(&self.patterns, buf);
        let flat = self.flat(buf);
        let folded = self.folded.hold_point(&self.patterns, &flat.bytes);
        flat.offsets
            .get(folded)
            .map_or(contiguous, |&folded| folded.min(contiguous))
    }
}

/// Finds some of the patterns by their first `MIN_LEN` bytes, then compares the whole ones.
/// An automaton of the whole patterns has a state per byte of every variant of the vault, and
/// building it was nearly all of the time of a `scrub`, which agents run on each tool result.
struct Index {
    prefixes: Option<AhoCorasick>,
    /// The patterns that start with each prefix, longest first.
    by_prefix: Vec<Vec<usize>>,
    by_first_byte: Vec<Vec<usize>>,
    max_len: usize,
}

/// An offset where the first `MIN_LEN` bytes of some patterns are.
struct Start {
    start: usize,
    prefix: usize,
}

impl Index {
    fn new(patterns: &[Vec<u8>], ids: impl Iterator<Item = usize>) -> Self {
        let mut prefix_ids = HashMap::new();
        let mut prefixes = Vec::new();
        let mut by_prefix: Vec<Vec<usize>> = Vec::new();
        let mut by_first_byte = vec![Vec::new(); 256];
        let mut max_len = 0;
        for i in ids {
            let p = &patterns[i];
            let prefix = &p[..MIN_LEN];
            let id = *prefix_ids.entry(prefix).or_insert_with(|| {
                prefixes.push(prefix);
                by_prefix.push(Vec::new());
                by_prefix.len() - 1
            });
            by_prefix[id].push(i);
            by_first_byte[usize::from(p[0])].push(i);
            max_len = max_len.max(p.len());
        }
        for ids in &mut by_prefix {
            ids.sort_by_key(|&i| Reverse(patterns[i].len()));
        }
        let prefixes = (!prefixes.is_empty()).then(|| {
            // Standard: the only kind that reports overlapping matches, which `starts` needs.
            AhoCorasick::builder()
                .match_kind(MatchKind::Standard)
                .kind(Some(AhoCorasickKind::ContiguousNFA))
                .build(&prefixes)
                .expect("prefixes are small enough for aho-corasick")
        });
        Index {
            prefixes,
            by_prefix,
            by_first_byte,
            max_len,
        }
    }

    /// In order: prefixes all have the same length, so their matches come by their start.
    fn starts<'b>(&'b self, buf: &'b [u8]) -> impl Iterator<Item = Start> + 'b {
        self.prefixes
            .iter()
            .flat_map(move |ac| ac.find_overlapping_iter(buf))
            .map(|m| Start {
                start: m.start(),
                prefix: m.pattern().as_usize(),
            })
    }

    fn longest(&self, patterns: &[Vec<u8>], at: &Start, buf: &[u8]) -> Option<usize> {
        let tail = &buf[at.start..];
        let ids = &self.by_prefix[at.prefix];
        ids.iter()
            .copied()
            .find(|&p| tail.starts_with(&patterns[p]))
    }

    /// Start of the shortest tail of `buf` that is a proper prefix of some pattern: those bytes
    /// may be the start of a value cut by the read boundary, so they wait for more input.
    fn hold_point(&self, patterns: &[Vec<u8>], buf: &[u8]) -> usize {
        let from = buf.len().saturating_sub(self.max_len.saturating_sub(1));
        (from..buf.len())
            .find(|&i| {
                let tail = &buf[i..];
                self.by_first_byte[usize::from(tail[0])].iter().any(|&p| {
                    let p = &patterns[p];
                    p.len() > tail.len() && p.starts_with(tail)
                })
            })
            .unwrap_or(buf.len())
    }
}

fn is_line_break(b: u8) -> bool {
    matches!(b, b'\n' | b'\r')
}

/// A buffer without its `\n` and `\r`, and where each kept byte sat.
#[derive(Default)]
struct Flat {
    bytes: Vec<u8>,
    offsets: Vec<usize>,
}

impl Flat {
    fn new(buf: &[u8]) -> Self {
        let kept = buf.iter().enumerate().filter(|&(_, &b)| !is_line_break(b));
        let (offsets, bytes) = kept.map(|(i, &b)| (i, b)).unzip();
        Flat { bytes, offsets }
    }
}

struct Match {
    pattern: usize,
    start: usize,
    end: usize,
}

pub struct Stream<'a> {
    masker: &'a Masker,
    held: Vec<u8>,
}

impl Stream<'_> {
    pub fn push(&mut self, chunk: &[u8], out: &mut Vec<u8>) {
        self.held.extend_from_slice(chunk);
        let hold = self.masker.hold_point(&self.held);
        self.process(hold, out);
    }

    pub fn finish(&mut self, out: &mut Vec<u8>) {
        self.process(self.held.len(), out);
    }

    /// Masks what is held and writes it out, except the bytes from `hold` on, which wait for more
    /// input.
    fn process(&mut self, hold: usize, out: &mut Vec<u8>) {
        let buf = std::mem::take(&mut self.held);
        // A match starting before the hold point is final: any longer pattern starting at the
        // same offset would either be complete in `buf` or move the hold point before it.
        let mut pos = 0;
        for m in self.masker.find(&buf, &self.masker.flat(&buf)) {
            if m.start >= hold {
                break;
            }
            out.extend_from_slice(&buf[pos..m.start]);
            out.extend_from_slice(self.masker.markers[m.pattern].as_bytes());
            pos = m.end;
        }
        let cut = pos.max(hold);
        out.extend_from_slice(&buf[pos..cut]);
        self.held = buf[cut..].to_vec();
    }
}

/// `(bytes, fold line breaks)`. Line breaks fold only for base64: a wrapped encoding may break
/// at any column, and `\n` / `\r` are not characters of that encoding.
fn variants(value: &str) -> Vec<(Vec<u8>, bool)> {
    let v = value.as_bytes();
    let mut out = vec![(v.to_vec(), false)];
    // Inside a larger base64 blob (e.g. `user:password`), the value's encoding depends on its
    // alignment, so encode it from each of the three offsets and keep only the characters that
    // do not depend on the bytes that follow it.
    for offset in 0..3.min(v.len()) {
        let tail = &v[offset..];
        let determined = tail.len() * 4 / 3;
        for engine in [STANDARD_NO_PAD, URL_SAFE_NO_PAD] {
            if determined >= MIN_LEN || tail.len().is_multiple_of(3) {
                let mut encoded = engine.encode(tail);
                encoded.truncate(determined);
                out.push((encoded.into_bytes(), true));
                continue;
            }
            // Too short to mask alone: add the next character, which mixes the tail's last bits
            // with the following byte, in each form that byte can give it.
            let mut padded = tail.to_vec();
            padded.push(0);
            for next in 0..=u8::MAX {
                *padded.last_mut().expect("just pushed") = next;
                let mut encoded = engine.encode(&padded);
                encoded.truncate(determined + 1);
                out.push((encoded.into_bytes(), true));
            }
        }
    }
    out.push((hex::encode(v).into_bytes(), false));
    out.push((hex::encode_upper(v).into_bytes(), false));
    let json = serde_json::to_string(value).expect("a string always serializes");
    let json = &json[1..json.len() - 1];
    for ascii in [false, true] {
        for slash in [false, true] {
            let spelled = json_variant(json, ascii, slash);
            out.push((go_html_escapes(&spelled).into_bytes(), false));
            out.push((spelled.into_bytes(), false));
        }
    }
    for upper in [true, false] {
        out.push((percent_encode(v, upper, b"").into_bytes(), false));
        // `encodeURIComponent` also leaves these unescaped.
        out.push((percent_encode(v, upper, b"!*'()").into_bytes(), false));
    }
    out
}

/// Go's `encoding/json` writes `&`, `<` and `>` as `\u0026`, `\u003c` and `\u003e`.
fn go_html_escapes(json: &str) -> String {
    let mut s = String::with_capacity(json.len());
    for c in json.chars() {
        match c {
            '&' => s.push_str("\\u0026"),
            '<' => s.push_str("\\u003c"),
            '>' => s.push_str("\\u003e"),
            c => s.push(c),
        }
    }
    s
}

/// `serde_json`'s escaping, with non-ASCII as lower-case `\uXXXX` (surrogate pairs above
/// U+FFFF, as Python's `json.dumps` writes it) and/or `/` as `\/` (as PHP's `json_encode` does).
#[expect(
    clippy::fn_params_excessive_bools,
    reason = "private, and `variants` passes every combination of the two flags"
)]
fn json_variant(json: &str, ascii: bool, slash: bool) -> String {
    let mut s = String::with_capacity(json.len());
    for c in json.chars() {
        match c {
            '/' if slash => s.push_str("\\/"),
            c if ascii && !c.is_ascii() => {
                let mut units = [0u16; 2];
                for unit in c.encode_utf16(&mut units) {
                    write!(s, "\\u{unit:04x}").expect("writing to a String cannot fail");
                }
            }
            c => s.push(c),
        }
    }
    s
}

#[expect(
    clippy::fn_params_excessive_bools,
    reason = "private, and `variants` passes both cases"
)]
fn percent_encode(v: &[u8], upper: bool, also_literal: &[u8]) -> String {
    let mut s = String::new();
    for &b in v {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) || also_literal.contains(&b) {
            s.push(char::from(b));
        } else if upper {
            write!(s, "%{b:02X}").expect("writing to a String cannot fail");
        } else {
            write!(s, "%{b:02x}").expect("writing to a String cannot fail");
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "s3cr3t-Value/with+odd=chars\"q\\";

    fn mask(m: &Masker, chunks: &[&[u8]]) -> String {
        let mut stream = m.stream();
        let mut out = Vec::new();
        for c in chunks {
            stream.push(c, &mut out);
        }
        stream.finish(&mut out);
        String::from_utf8(out).unwrap()
    }

    fn masker() -> Masker {
        Masker::new([("tok", SECRET)])
    }

    #[test]
    fn masks_plain_value() {
        assert_eq!(
            mask(&masker(), &[format!("a {SECRET} b").as_bytes()]),
            "a ***tok*** b"
        );
    }

    #[test]
    fn masks_value_split_at_every_offset() {
        let m = masker();
        let text = format!("before {SECRET} after {SECRET}");
        for i in 0..text.len() {
            for j in i..text.len() {
                let b = text.as_bytes();
                let out = mask(&m, &[&b[..i], &b[i..j], &b[j..]]);
                assert_eq!(out, "before ***tok*** after ***tok***", "split at {i},{j}");
            }
        }
    }

    #[test]
    fn masks_byte_by_byte_input() {
        let text = format!("x{SECRET}y");
        let chunks: Vec<&[u8]> = text.as_bytes().chunks(1).collect();
        assert_eq!(mask(&masker(), &chunks), "x***tok***y");
    }

    #[test]
    fn holds_back_only_a_possible_value_prefix() {
        let m = masker();
        let mut stream = m.stream();
        let mut out = Vec::new();
        stream.push(b"hello s3cr", &mut out);
        assert_eq!(out, b"hello ");
        out.clear();
        stream.push(b"ap", &mut out);
        assert_eq!(out, b"s3crap");
        out.clear();
        stream.push(b"s3cr", &mut out);
        stream.finish(&mut out);
        assert_eq!(out, b"s3cr");
    }

    #[test]
    fn masks_base64_at_every_alignment() {
        let m = masker();
        for prefix in ["", "u:", "user:", "a"] {
            let blob = format!("{prefix}{SECRET}tail");
            for engine in [
                base64::engine::general_purpose::STANDARD,
                base64::engine::general_purpose::URL_SAFE,
            ] {
                let encoded = engine.encode(&blob);
                let out = mask(&m, &[encoded.as_bytes()]);
                assert!(out.contains("***tok***"), "prefix {prefix:?}: {out}");
            }
        }
    }

    #[test]
    fn masks_base64_of_a_six_byte_value_at_every_alignment() {
        let m = Masker::new([("short", "s3cr3t")]);
        for prefix in ["", "a", "ab", "abcd"] {
            for tail in ["", "tail"] {
                let encoded = base64::engine::general_purpose::STANDARD
                    .encode(format!("{prefix}s3cr3t{tail}"));
                let out = mask(&m, &[encoded.as_bytes()]);
                assert!(out.contains("***short***"), "{prefix:?}+{tail:?}: {out}");
            }
        }
    }

    #[test]
    fn a_marker_that_would_print_a_value_is_shortened() {
        let m = Masker::new([("github", "github"), ("other", "***oth")]);
        assert_eq!(mask(&m, &[b"x github y ***oth z"]), "x *** y *** z");
    }

    #[test]
    fn masks_base64_of_value_at_end_of_input() {
        let encoded = base64::engine::general_purpose::STANDARD.encode(SECRET);
        let out = mask(&masker(), &[format!("{encoded}\n").as_bytes()]);
        assert!(out.starts_with("***tok***"), "{out}");
        assert!(!out.contains(&encoded));
    }

    #[test]
    fn masks_hex_json_and_url_encodings() {
        let m = masker();
        let json = serde_json::to_string(&serde_json::json!({ "k": SECRET })).unwrap();
        for text in [
            hex::encode(SECRET),
            hex::encode_upper(SECRET),
            json,
            format!(
                "https://x/?t={}",
                percent_encode(SECRET.as_bytes(), true, b"")
            ),
        ] {
            let out = mask(&m, &[text.as_bytes()]);
            assert!(out.contains("***tok***"), "{text} -> {out}");
        }
    }

    #[test]
    fn short_values_are_not_masked() {
        let m = Masker::new([("pin", "12345")]);
        assert_eq!(mask(&m, &[b"pin 12345"]), "pin 12345");
    }

    #[test]
    fn longest_value_wins_when_one_extends_another() {
        let m = Masker::new([("short", "abcdefgh"), ("long", "abcdefgh-ijkl")]);
        assert_eq!(
            mask(&m, &[b"abcdefgh-ij", b"kl abcdefgh."]),
            "***long*** ***short***."
        );
    }

    /// A multiple of 3 so the base64 has no `=` padding, and longer than 57 bytes so a
    /// 76-column encoder wraps it. `+` and `/` make the standard and URL-safe forms differ.
    fn wrapped_value() -> String {
        let mut value = String::from("wrap+secret/value?0123456789abcdefghijklmnopqrstuvwxyz!!");
        while value.len() < 60 || !value.len().is_multiple_of(3) {
            value.push('x');
        }
        value
    }

    fn wrap_columns(encoded: &str, width: usize, sep: &str) -> String {
        let mut out = String::new();
        for (i, chunk) in encoded.as_bytes().chunks(width).enumerate() {
            if i > 0 {
                out.push_str(sep);
            }
            out.push_str(std::str::from_utf8(chunk).unwrap());
        }
        out
    }

    #[test]
    fn masks_base64_wrapped_on_any_column() {
        let value = wrapped_value();
        let m = Masker::new([("tok", value.as_str())]);
        for width in [1, 13, 64, 76] {
            for sep in ["\n", "\r\n"] {
                for engine in [
                    base64::engine::general_purpose::STANDARD,
                    base64::engine::general_purpose::URL_SAFE,
                ] {
                    let encoded = engine.encode(&value);
                    let wrapped = wrap_columns(&encoded, width, sep);
                    assert!(wrapped.contains(sep), "width {width}");
                    let out = mask(&m, &[wrapped.as_bytes()]);
                    assert_eq!(out, "***tok***", "width {width} sep {sep:?}: {out}");
                }
            }
        }
    }

    #[test]
    fn masks_wrapped_base64_split_at_every_byte() {
        let value = wrapped_value();
        let m = Masker::new([("tok", value.as_str())]);
        let encoded = base64::engine::general_purpose::STANDARD.encode(&value);
        let wrapped = wrap_columns(&encoded, 64, "\r\n");
        let bytes = wrapped.as_bytes();
        for i in 0..bytes.len() {
            let out = mask(&m, &[&bytes[..i], &bytes[i..]]);
            assert_eq!(out, "***tok***", "split at {i}: {out}");
        }
        let chunks: Vec<&[u8]> = bytes.chunks(1).collect();
        assert_eq!(mask(&m, &chunks), "***tok***");
        let out = mask(&m, &[format!("{wrapped}\n").as_bytes()]);
        assert_eq!(out, "***tok***\n");
    }

    #[test]
    fn masks_base64_wrapped_inside_a_larger_blob() {
        let value = wrapped_value();
        let m = Masker::new([("tok", value.as_str())]);
        for prefix in ["", "q", "qq", "prefix-bytes:"] {
            let blob = format!("{prefix}{value}tail");
            let encoded = base64::engine::general_purpose::STANDARD.encode(&blob);
            let wrapped = wrap_columns(&encoded, 76, "\n");
            let out = mask(&m, &[wrapped.as_bytes()]);
            assert!(out.contains("***tok***"), "prefix {prefix:?}: {out}");
        }
    }

    #[test]
    fn masks_wrapped_base64_split_on_the_read_size() {
        let mut value = String::new();
        for i in 0..1800 {
            write!(value, "{i:04x}").unwrap();
        }
        assert_eq!(value.len(), 7200);
        let m = Masker::new([("tok", value.as_str())]);
        let encoded = base64::engine::general_purpose::STANDARD.encode(&value);
        let wrapped = wrap_columns(&encoded, 76, "\n");
        assert!(wrapped.len() > 8192, "{}", wrapped.len());
        let b = wrapped.as_bytes();
        let out = mask(&m, &[&b[..8192], &b[8192..]]);
        assert!(
            out == "***tok***",
            "split on 8192 was not masked ({} bytes out)",
            out.len()
        );
    }

    #[test]
    fn a_wrapped_match_does_not_uncover_the_value_after_it() {
        let value = wrapped_value();
        let encoded = base64::engine::general_purpose::STANDARD.encode(&value);
        // Starts inside the encoding and overlaps the value that follows it.
        let bridge = format!("{}-mid", &encoded[encoded.len() - 4..]);
        let m = Masker::new([
            ("tok", value.as_str()),
            ("bridge", bridge.as_str()),
            ("next", "mid-secret"),
        ]);
        let text = format!("{}-mid-secret", wrap_columns(&encoded, 64, "\n"));
        assert_eq!(mask(&m, &[text.as_bytes()]), "***tok***-***next***");
    }

    #[test]
    fn a_line_break_does_not_join_a_raw_or_hex_spelling() {
        let m = masker();
        let broken_raw = SECRET.replace("Value", "Val\nue");
        assert_eq!(mask(&m, &[broken_raw.as_bytes()]), broken_raw);
        let hexed = hex::encode(SECRET);
        let broken_hex = format!("{}\n{}", &hexed[..8], &hexed[8..]);
        assert_eq!(mask(&m, &[broken_hex.as_bytes()]), broken_hex);
    }

    #[test]
    fn masks_go_json_escapes_and_encode_uri_component() {
        let value = "a&b<c>d/e!f*g(h)i'j";
        let m = Masker::new([("tok", value)]);
        let go = value
            .replace('&', "\\u0026")
            .replace('<', "\\u003c")
            .replace('>', "\\u003e");
        assert_ne!(go, value);
        let js = |upper: bool| {
            let mut s = String::new();
            for &b in value.as_bytes() {
                let literal = b.is_ascii_alphanumeric()
                    || matches!(
                        b,
                        b'-' | b'.' | b'_' | b'~' | b'!' | b'*' | b'\'' | b'(' | b')'
                    );
                if literal {
                    s.push(char::from(b));
                } else if upper {
                    write!(s, "%{b:02X}").unwrap();
                } else {
                    write!(s, "%{b:02x}").unwrap();
                }
            }
            s
        };
        let js_lower = js(false);
        assert_ne!(js_lower, percent_encode(value.as_bytes(), false, b""));
        assert_ne!(js_lower, value);
        let mut missed = Vec::new();
        for text in [go, js_lower, js(true)] {
            let out = mask(&m, &[format!("<{text}>").as_bytes()]);
            if out != "<***tok***>" {
                missed.push(format!("{text} -> {out}"));
            }
        }
        assert!(missed.is_empty(), "{missed:?}");
    }
}
