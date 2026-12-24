use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::io::{self, ErrorKind, Read, Write};

use aho_corasick::{AhoCorasick, AhoCorasickKind, MatchKind};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};

/// Values and encoded variants shorter than this are not masked: short strings occur in
/// ordinary output and masking them would corrupt it.
pub const MIN_LEN: usize = 6;

pub struct Masker {
    /// Finds the first `MIN_LEN` bytes of the patterns; `find` then compares the whole ones.
    /// An automaton of the whole patterns has a state per byte of every variant of the vault, and
    /// building it was nearly all of the time of a `scrub`, which agents run on each tool result.
    prefixes: Option<AhoCorasick>,
    /// The patterns that start with each prefix, longest first.
    by_prefix: Vec<Vec<usize>>,
    patterns: Vec<Vec<u8>>,
    markers: Vec<String>,
    by_first_byte: Vec<Vec<usize>>,
    max_len: usize,
}

impl Masker {
    /// Takes `(entry name, value)` pairs; a match of any variant of a value is replaced with
    /// `***<entry name>***`.
    pub fn new<'a>(secrets: impl IntoIterator<Item = (&'a str, &'a str)>) -> Self {
        let mut seen = HashSet::new();
        let mut patterns = Vec::new();
        let mut markers = Vec::new();
        for (name, value) in secrets {
            if value.len() < MIN_LEN {
                continue;
            }
            for p in variants(value) {
                if p.len() >= MIN_LEN && seen.insert(p.clone()) {
                    patterns.push(p);
                    markers.push(format!("***{name}***"));
                }
            }
        }
        let mut by_first_byte = vec![Vec::new(); 256];
        for (i, p) in patterns.iter().enumerate() {
            by_first_byte[usize::from(p[0])].push(i);
        }
        let mut prefix_ids = HashMap::new();
        let mut prefixes = Vec::new();
        let mut by_prefix: Vec<Vec<usize>> = Vec::new();
        for (i, p) in patterns.iter().enumerate() {
            let prefix = &p[..MIN_LEN];
            let id = *prefix_ids.entry(prefix).or_insert_with(|| {
                prefixes.push(prefix);
                by_prefix.push(Vec::new());
                by_prefix.len() - 1
            });
            by_prefix[id].push(i);
        }
        for ids in &mut by_prefix {
            ids.sort_by_key(|&i| Reverse(patterns[i].len()));
        }
        let prefixes = (!prefixes.is_empty()).then(|| {
            // Standard: the only kind that reports overlapping matches, which `find` needs.
            AhoCorasick::builder()
                .match_kind(MatchKind::Standard)
                .kind(Some(AhoCorasickKind::ContiguousNFA))
                .build(&prefixes)
                .expect("prefixes are small enough for aho-corasick")
        });
        let max_len = patterns.iter().map(Vec::len).max().unwrap_or(0);
        let mut masker = Masker {
            prefixes,
            by_prefix,
            patterns,
            markers,
            by_first_byte,
            max_len,
        };
        // The output is not masked again, so a marker that contains a pattern (a value equal to
        // its entry's name, say) would print it; `***` is shorter than any pattern.
        let mut prints_a_value = HashMap::new();
        for marker in &masker.markers {
            if !prints_a_value.contains_key(marker) {
                let found = masker.find(marker.as_bytes()).next().is_some();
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

    /// The matches in `buf`, leftmost first, the longest pattern at each offset, none overlapping.
    fn find<'b>(&'b self, buf: &'b [u8]) -> impl Iterator<Item = Match> + 'b {
        let mut pos = 0;
        self.prefixes
            .iter()
            // Prefixes all have the same length, so their matches come in the order of their start.
            .flat_map(move |ac| ac.find_overlapping_iter(buf))
            .filter_map(move |m| {
                if m.start() < pos {
                    return None;
                }
                let tail = &buf[m.start()..];
                let pattern = *self.by_prefix[m.pattern().as_usize()]
                    .iter()
                    .find(|&&p| tail.starts_with(&self.patterns[p]))?;
                pos = m.start() + self.patterns[pattern].len();
                Some(Match {
                    pattern,
                    start: m.start(),
                    end: pos,
                })
            })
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

    /// Start of the shortest tail of `buf` that is a proper prefix of some pattern: those bytes
    /// may be the start of a value cut by the read boundary, so they wait for more input.
    fn hold_point(&self, buf: &[u8]) -> usize {
        let from = buf.len().saturating_sub(self.max_len.saturating_sub(1));
        (from..buf.len())
            .find(|&i| {
                let tail = &buf[i..];
                self.by_first_byte[usize::from(tail[0])].iter().any(|&p| {
                    let p = &self.patterns[p];
                    p.len() > tail.len() && p.starts_with(tail)
                })
            })
            .unwrap_or(buf.len())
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
        for m in self.masker.find(&buf) {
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

fn variants(value: &str) -> Vec<Vec<u8>> {
    let v = value.as_bytes();
    let mut out = vec![v.to_vec()];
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
                out.push(encoded.into_bytes());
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
                out.push(encoded.into_bytes());
            }
        }
    }
    out.push(hex::encode(v).into_bytes());
    out.push(hex::encode_upper(v).into_bytes());
    let json = serde_json::to_string(value).expect("a string always serializes");
    let json = &json[1..json.len() - 1];
    for ascii in [false, true] {
        for slash in [false, true] {
            out.push(json_variant(json, ascii, slash).into_bytes());
        }
    }
    out.push(percent_encode(v, true).into_bytes());
    out.push(percent_encode(v, false).into_bytes());
    out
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
fn percent_encode(v: &[u8], upper: bool) -> String {
    let mut s = String::new();
    for &b in v {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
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
            format!("https://x/?t={}", percent_encode(SECRET.as_bytes(), true)),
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
}
