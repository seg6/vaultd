//! Translate Qt streams and attribute types to and from stored values.

use super::{KIND_ATTR, Read};
use std::collections::BTreeMap;
use vaultd_proto::Attrs;

/// What kind of entry a program stores, in KWallet's numbers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    Password,
    Stream,
    Map,
}

impl Kind {
    pub(super) fn from_number(number: i32) -> Option<Kind> {
        match number {
            1 => Some(Kind::Password),
            2 => Some(Kind::Stream),
            3 => Some(Kind::Map),
            _ => None,
        }
    }

    pub(super) fn number(self) -> i32 {
        match self {
            Kind::Password => 1,
            Kind::Stream => 2,
            Kind::Map => 3,
        }
    }

    /// The word KWallet's daemon writes into the `type` attribute.
    pub(super) fn stored(self) -> &'static str {
        match self {
            Kind::Password => "plaintext",
            Kind::Stream => "base64",
            Kind::Map => "map",
        }
    }
}

/// How an item holds its entry, going by its `type` attribute.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Stored {
    /// Text as it is. Also what an item without the attribute is taken
    /// for, which is every item some other program stored.
    Plain,
    /// Bytes in base64.
    Base64,
    /// Bytes as they are: what older versions of the daemon wrote.
    Binary,
    /// A JSON object of strings.
    Map,
}

impl Stored {
    pub(super) fn of(attrs: &Attrs) -> Stored {
        match attrs.get(KIND_ATTR).map(String::as_str) {
            Some("map") => Stored::Map,
            Some("base64") => Stored::Base64,
            Some("binary") => Stored::Binary,
            _ => Stored::Plain,
        }
    }

    pub(super) fn kind(self) -> Kind {
        match self {
            Stored::Plain => Kind::Password,
            Stored::Base64 | Stored::Binary => Kind::Stream,
            Stored::Map => Kind::Map,
        }
    }
}

const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let group = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let bits = u32::from(group[0]) << 16 | u32::from(group[1]) << 8 | u32::from(group[2]);
        for (place, shift) in [18, 12, 6, 0].into_iter().enumerate() {
            if place <= chunk.len() {
                out.push(BASE64[(bits >> shift) as usize & 63]);
            } else {
                out.push(b'=');
            }
        }
    }
    out
}

/// Reads base64 the way Qt does: what is not part of it is passed over,
/// and it ends at the padding.
fn from_base64(text: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len() / 4 * 3);
    let (mut bits, mut count) = (0u32, 0u32);
    for byte in text {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => break,
            _ => continue,
        };
        bits = bits << 6 | u32::from(value);
        count += 6;
        if count >= 8 {
            count -= 8;
            out.push((bits >> count) as u8);
        }
    }
    out
}

/// One string from a `QDataStream`: its length in bytes, then UTF-16 with
/// the high byte first. A length of all ones is Qt's null string.
fn stream_string(bytes: &mut &[u8]) -> Option<String> {
    let (length, rest) = bytes.split_first_chunk::<4>()?;
    let length = u32::from_be_bytes(*length);
    *bytes = rest;
    if length == u32::MAX {
        return Some(String::new());
    }
    let length = usize::try_from(length).ok()?;
    if length % 2 != 0 || length > bytes.len() {
        return None;
    }
    let (text, rest) = bytes.split_at(length);
    *bytes = rest;
    let (pairs, _) = text.as_chunks::<2>();
    let units = pairs.iter().map(|pair| u16::from_be_bytes(*pair));
    char::decode_utf16(units)
        .collect::<Result<String, _>>()
        .ok()
}

/// The map a program passes to `writeMap`: a `QMap<QString, QString>` as
/// Qt writes it to a `QDataStream`, which is a count and then each key
/// and value.
fn map_from_stream(mut bytes: &[u8]) -> Option<BTreeMap<String, String>> {
    let (count, rest) = bytes.split_first_chunk::<4>()?;
    let count = u32::from_be_bytes(*count);
    bytes = rest;
    let mut map = BTreeMap::new();
    for _ in 0..count {
        // Runs out of bytes long before a made-up count is reached.
        let key = stream_string(&mut bytes)?;
        let value = stream_string(&mut bytes)?;
        map.insert(key, value);
    }
    Some(map)
}

fn map_to_stream(map: &BTreeMap<String, String>) -> Vec<u8> {
    fn string(out: &mut Vec<u8>, text: &str) {
        let units: Vec<u16> = text.encode_utf16().collect();
        out.extend(((units.len() * 2) as u32).to_be_bytes());
        for unit in units {
            out.extend(unit.to_be_bytes());
        }
    }
    let mut out = Vec::new();
    out.extend((map.len() as u32).to_be_bytes());
    for (key, value) in map {
        string(&mut out, key);
        string(&mut out, value);
    }
    out
}

/// The map in an item's secret: a JSON object. What is not a string in it
/// reads as an empty one, as it does to KWallet's daemon.
fn map_from_json(json: &[u8]) -> BTreeMap<String, String> {
    let object: serde_json::Map<String, serde_json::Value> =
        serde_json::from_slice(json).unwrap_or_default();
    object
        .into_iter()
        .map(|(key, value)| match value {
            serde_json::Value::String(value) => (key, value),
            _ => (key, String::new()),
        })
        .collect()
}

/// What an item's secret is for a value a program wrote. `None` for a map
/// that is not one.
pub(super) fn to_stored(kind: Kind, value: &[u8]) -> Option<Vec<u8>> {
    match kind {
        // The daemon reads a password as text and writes that text.
        Kind::Password => Some(String::from_utf8_lossy(value).into_owned().into_bytes()),
        Kind::Stream => Some(base64(value)),
        Kind::Map => serde_json::to_vec(&map_from_stream(value)?).ok(),
    }
}

/// What a reading call hands back for an item's secret. `None` where the
/// entry is not of the kind the call reads.
pub(super) fn from_stored(stored: Stored, how: Read, secret: &[u8]) -> Option<Vec<u8>> {
    match (how, stored) {
        (Read::Password | Read::Entry, Stored::Plain) | (Read::Entry, Stored::Binary) => {
            Some(secret.to_vec())
        }
        (Read::Entry, Stored::Base64) => Some(from_base64(secret)),
        (Read::Entry | Read::Map, Stored::Map) => Some(map_to_stream(&map_from_json(secret))),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::super::pairs;
    use super::*;

    fn map(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect()
    }

    #[test]
    fn base64_is_the_padded_kind_and_reads_back() {
        for (plain, encoded) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64(plain.as_bytes()), encoded.as_bytes());
            assert_eq!(from_base64(encoded.as_bytes()), plain.as_bytes());
        }
        assert_eq!(base64(&[0xfb, 0xff, 0xfe]), b"+//+");
        // Line breaks and whatever follows the padding are passed over.
        assert_eq!(from_base64(b"Zm9v\nYmE=\njunk"), b"fooba");
    }

    #[test]
    fn a_map_is_read_from_qts_stream_and_written_back_the_same() {
        // QMap{"a": "b", "é": ""} as QDataStream writes it.
        let stream = [
            0, 0, 0, 2, // two entries
            0, 0, 0, 2, 0, b'a', 0, 0, 0, 2, 0, b'b', // "a" -> "b"
            0, 0, 0, 2, 0, 0xe9, 0, 0, 0, 0, // "é" -> ""
        ];
        let read = map_from_stream(&stream).unwrap();
        assert_eq!(read, map(&[("a", "b"), ("é", "")]));
        assert_eq!(map_to_stream(&read), stream);

        // A null string reads as an empty one.
        let null = [0, 0, 0, 1, 0, 0, 0, 2, 0, b'k', 0xff, 0xff, 0xff, 0xff];
        assert_eq!(map_from_stream(&null).unwrap(), map(&[("k", "")]));
    }

    #[test]
    fn a_stream_that_is_no_map_is_refused() {
        assert_eq!(map_from_stream(&[]), None);
        assert_eq!(map_from_stream(&[0, 0, 0]), None);
        // A count with nothing behind it, and a length past the end.
        assert_eq!(map_from_stream(&[0xff, 0xff, 0xff, 0xfe]), None);
        assert_eq!(map_from_stream(&[0, 0, 0, 1, 0, 0, 1, 0, 0, b'a']), None);
        // Half a character, and half a surrogate pair.
        assert_eq!(map_from_stream(&[0, 0, 0, 1, 0, 0, 0, 1, b'a']), None);
        let lone = [0, 0, 0, 1, 0, 0, 0, 2, 0xd8, 0, 0, 0, 0, 0];
        assert_eq!(map_from_stream(&lone), None);
    }

    #[test]
    fn each_kind_is_kept_the_way_kwallets_daemon_keeps_it() {
        assert_eq!(to_stored(Kind::Password, b"hunter2").unwrap(), b"hunter2");
        assert_eq!(to_stored(Kind::Stream, &[0, 255]).unwrap(), b"AP8=");
        let stream = map_to_stream(&map(&[("user", "ada"), ("quote", "say \"hi\"")]));
        assert_eq!(
            to_stored(Kind::Map, &stream).unwrap(),
            br#"{"quote":"say \"hi\"","user":"ada"}"#
        );
        assert_eq!(to_stored(Kind::Map, b"not a map"), None);
    }

    #[test]
    fn a_reading_call_gets_what_it_reads_and_nothing_of_another_kind() {
        let json = br#"{"user":"ada","n":5}"#;
        let stream = map_to_stream(&map(&[("user", "ada"), ("n", "")]));
        assert_eq!(
            from_stored(Stored::Map, Read::Map, json),
            Some(stream.clone())
        );
        assert_eq!(from_stored(Stored::Map, Read::Entry, json), Some(stream));
        assert_eq!(from_stored(Stored::Map, Read::Password, json), None);

        assert_eq!(
            from_stored(Stored::Base64, Read::Entry, b"AP8="),
            Some(vec![0, 255])
        );
        assert_eq!(
            from_stored(Stored::Binary, Read::Entry, &[0, 255]),
            Some(vec![0, 255])
        );
        assert_eq!(from_stored(Stored::Base64, Read::Password, b"AP8="), None);

        assert_eq!(
            from_stored(Stored::Plain, Read::Password, b"pw"),
            Some(b"pw".to_vec())
        );
        assert_eq!(
            from_stored(Stored::Plain, Read::Entry, b"pw"),
            Some(b"pw".to_vec())
        );
        assert_eq!(from_stored(Stored::Plain, Read::Map, b"pw"), None);
    }

    #[test]
    fn the_kind_is_what_the_type_attribute_says() {
        let of = |word: &str| Stored::of(&pairs(&[(KIND_ATTR, word)]));
        assert_eq!(of("plaintext"), Stored::Plain);
        assert_eq!(of("map"), Stored::Map);
        assert_eq!(of("base64"), Stored::Base64);
        assert_eq!(of("binary"), Stored::Binary);
        // What some other program stored has no such attribute.
        assert_eq!(Stored::of(&Attrs::new()), Stored::Plain);
        for kind in [Kind::Password, Kind::Stream, Kind::Map] {
            assert_eq!(of(kind.stored()).kind(), kind);
            assert_eq!(Kind::from_number(kind.number()), Some(kind));
        }
        assert_eq!(Kind::from_number(0), None);
    }
}
