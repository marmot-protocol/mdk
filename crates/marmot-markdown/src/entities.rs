//! HTML named and numeric entity decoding.

use crate::tables::is_alnum;

/// Decoded entity payload: either a static UTF-8 slice or a stack-encoded scalar.
pub(crate) enum DecodedEntity {
    Static(&'static str),
    Scalar([u8; 4], u8),
}

impl DecodedEntity {
    #[inline(always)]
    pub(crate) fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Static(s) => s.as_bytes(),
            Self::Scalar(buf, len) => &buf[..usize::from(*len)],
        }
    }
}

/// Decode a named or numeric HTML entity starting at `s[i] == b'&'`.
/// Returns `(decoded, next_byte_index)` on success.
#[inline]
pub(crate) fn decode_entity(s: &[u8], i: usize) -> Option<(DecodedEntity, usize)> {
    if i + 2 >= s.len() || s[i] != b'&' {
        return None;
    }
    if s[i + 1] != b'#' {
        let start = i + 1;
        let mut j = start;
        let limit = s.len().min(start + 33);
        while j < limit && is_alnum(s[j]) {
            j += 1;
        }
        if j == start || j - start > 32 || j >= s.len() || s[j] != b';' {
            return None;
        }
        let name = &s[start..j];
        let idx = NAMED_ENTITIES
            .binary_search_by(|(k, _)| k.as_bytes().cmp(name))
            .ok()?;
        return Some((DecodedEntity::Static(NAMED_ENTITIES[idx].1), j + 1));
    }

    let mut start = i + 2;
    let hex = start < s.len() && (s[start] == b'x' || s[start] == b'X');
    if hex {
        start += 1;
    }
    let (max_digits, base) = if hex {
        (6usize, 16u32)
    } else {
        (7usize, 10u32)
    };
    let mut code = 0u32;
    let mut k = start;
    while k < s.len() {
        let b = s[k];
        let digit = if b.is_ascii_digit() {
            u32::from(b - b'0')
        } else if hex && (b'a'..=b'f').contains(&b) {
            u32::from(b - b'a') + 10
        } else if hex && (b'A'..=b'F').contains(&b) {
            u32::from(b - b'A') + 10
        } else {
            break;
        };
        code = code * base + digit;
        k += 1;
        if k - start > max_digits {
            return None;
        }
    }
    if k == start || k >= s.len() || s[k] != b';' {
        return None;
    }
    if code <= 8
        || (0x0b..=0x1f).contains(&code)
        || (0x7f..=0x9f).contains(&code)
        || (0xd800..=0xdfff).contains(&code)
        || code > 0x10_ffff
    {
        code = 0xfffd;
    }
    let ch = char::from_u32(code).unwrap_or('\u{fffd}');
    let mut buf = [0u8; 4];
    let len = ch.encode_utf8(&mut buf).len() as u8;
    Some((DecodedEntity::Scalar(buf, len), k + 1))
}

const NAMED_ENTITIES: &[(&str, &str)] = &[
    ("AElig", "Æ"),
    ("Aacute", "Á"),
    ("Acirc", "Â"),
    ("Agrave", "À"),
    ("Aring", "Å"),
    ("Atilde", "Ã"),
    ("Auml", "Ä"),
    ("Ccedil", "Ç"),
    ("ETH", "Ð"),
    ("Eacute", "É"),
    ("Ecirc", "Ê"),
    ("Egrave", "È"),
    ("Euml", "Ë"),
    ("Iacute", "Í"),
    ("Icirc", "Î"),
    ("Igrave", "Ì"),
    ("Iuml", "Ï"),
    ("Ntilde", "Ñ"),
    ("Oacute", "Ó"),
    ("Ocirc", "Ô"),
    ("Ograve", "Ò"),
    ("Oslash", "Ø"),
    ("Otilde", "Õ"),
    ("Ouml", "Ö"),
    ("THORN", "Þ"),
    ("Uacute", "Ú"),
    ("Ucirc", "Û"),
    ("Ugrave", "Ù"),
    ("Uuml", "Ü"),
    ("Yacute", "Ý"),
    ("aacute", "á"),
    ("acirc", "â"),
    ("acute", "´"),
    ("aelig", "æ"),
    ("agrave", "à"),
    ("amp", "&"),
    ("apos", "'"),
    ("aring", "å"),
    ("atilde", "ã"),
    ("auml", "ä"),
    ("brvbar", "¦"),
    ("bull", "•"),
    ("ccedil", "ç"),
    ("cedil", "¸"),
    ("cent", "¢"),
    ("copy", "©"),
    ("curren", "¤"),
    ("deg", "°"),
    ("divide", "÷"),
    ("eacute", "é"),
    ("ecirc", "ê"),
    ("egrave", "è"),
    ("eth", "ð"),
    ("euml", "ë"),
    ("euro", "€"),
    ("frac12", "½"),
    ("frac14", "¼"),
    ("frac34", "¾"),
    ("gt", ">"),
    ("hellip", "…"),
    ("iacute", "í"),
    ("icirc", "î"),
    ("iexcl", "¡"),
    ("igrave", "ì"),
    ("iquest", "¿"),
    ("iuml", "ï"),
    ("laquo", "«"),
    ("ldquo", "“"),
    ("lsquo", "‘"),
    ("lt", "<"),
    ("macr", "¯"),
    ("mdash", "—"),
    ("micro", "µ"),
    ("middot", "·"),
    ("nbsp", "\u{a0}"),
    ("ndash", "–"),
    ("not", "¬"),
    ("ntilde", "ñ"),
    ("oacute", "ó"),
    ("ocirc", "ô"),
    ("ograve", "ò"),
    ("ordf", "ª"),
    ("ordm", "º"),
    ("oslash", "ø"),
    ("otilde", "õ"),
    ("ouml", "ö"),
    ("para", "¶"),
    ("plusmn", "±"),
    ("pound", "£"),
    ("quot", "\""),
    ("raquo", "»"),
    ("rdquo", "”"),
    ("reg", "®"),
    ("rsquo", "’"),
    ("sect", "§"),
    ("shy", "\u{ad}"),
    ("sup1", "¹"),
    ("sup2", "²"),
    ("sup3", "³"),
    ("szlig", "ß"),
    ("thorn", "þ"),
    ("times", "×"),
    ("trade", "™"),
    ("uacute", "ú"),
    ("ucirc", "û"),
    ("ugrave", "ù"),
    ("uml", "¨"),
    ("uuml", "ü"),
    ("yacute", "ý"),
    ("yen", "¥"),
    ("yuml", "ÿ"),
];
