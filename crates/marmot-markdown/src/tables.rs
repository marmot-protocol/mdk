//! Static ASCII classification tables and Unicode lowercase mappings.

/// Byte classification flags packed into a single `[u8; 256]` lookup table.
pub(crate) const F_ASCII_PUNCT: u8 = 1 << 0;
pub(crate) const F_ALNUM: u8 = 1 << 1;
pub(crate) const F_ALPHA: u8 = 1 << 2;
pub(crate) const F_INLINE_WS: u8 = 1 << 3;
pub(crate) const F_EMAIL_LOCAL: u8 = 1 << 4;
pub(crate) const F_BARE_TRAIL_PUNCT: u8 = 1 << 5;
pub(crate) const F_SCHEME_CONT: u8 = 1 << 6;
pub(crate) const F_ATTR_CONT: u8 = 1 << 7;

/// Inline special-byte classes for fast literal-span scanning.
pub(crate) const SP_NONE: u8 = 0;
pub(crate) const SP_ALWAYS: u8 = 1;
pub(crate) const SP_BANG: u8 = 2;
pub(crate) const SP_NOSTR_N: u8 = 3;
pub(crate) const SP_BARE_START: u8 = 4;

pub(crate) const BYTE_FLAGS: [u8; 256] = {
    let mut table = [0u8; 256];
    let mut i = 0usize;
    while i < 256 {
        let b = i as u8;
        let mut f = 0u8;
        if (b >= b'!' && b <= b'/')
            || (b >= b':' && b <= b'@')
            || (b >= b'[' && b <= b'`')
            || (b >= b'{' && b <= b'~')
        {
            f |= F_ASCII_PUNCT;
        }
        let is_alpha = b.is_ascii_alphabetic();
        let is_alnum = b.is_ascii_alphanumeric();
        if is_alpha {
            f |= F_ALPHA;
        }
        if is_alnum {
            f |= F_ALNUM;
        }
        if matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 11 | 12) {
            f |= F_INLINE_WS;
        }
        if is_alnum
            || matches!(
                b,
                b'.' | b'!'
                    | b'#'
                    | b'$'
                    | b'%'
                    | b'&'
                    | b'\''
                    | b'*'
                    | b'+'
                    | b'/'
                    | b'='
                    | b'?'
                    | b'^'
                    | b'_'
                    | b'`'
                    | b'{'
                    | b'|'
                    | b'}'
                    | b'~'
                    | b'-'
            )
        {
            f |= F_EMAIL_LOCAL;
        }
        if matches!(
            b,
            b'.' | b',' | b';' | b':' | b'!' | b'?' | b'*' | b'_' | b'~'
        ) {
            f |= F_BARE_TRAIL_PUNCT;
        }
        if is_alnum || matches!(b, b'+' | b'-' | b'.') {
            f |= F_SCHEME_CONT;
        }
        if is_alnum || matches!(b, b'-' | b'_' | b':') {
            f |= F_ATTR_CONT;
        }
        table[i] = f;
        i += 1;
    }
    table
};

pub(crate) const INLINE_SPECIAL: [u8; 256] = {
    let mut table = [SP_NONE; 256];
    table[b'\\' as usize] = SP_ALWAYS;
    table[b'`' as usize] = SP_ALWAYS;
    table[b'$' as usize] = SP_ALWAYS;
    table[b'&' as usize] = SP_ALWAYS;
    table[b'[' as usize] = SP_ALWAYS;
    table[b'*' as usize] = SP_ALWAYS;
    table[b'_' as usize] = SP_ALWAYS;
    table[b'~' as usize] = SP_ALWAYS;
    table[b']' as usize] = SP_ALWAYS;
    table[b'<' as usize] = SP_ALWAYS;
    table[b'@' as usize] = SP_ALWAYS;
    table[b'\n' as usize] = SP_ALWAYS;
    table[b'!' as usize] = SP_BANG;
    table[b'n' as usize] = SP_NOSTR_N;
    table[b'h' as usize] = SP_BARE_START;
    table[b'm' as usize] = SP_BARE_START;
    table[b't' as usize] = SP_BARE_START;
    table[b'w' as usize] = SP_BARE_START;
    table
};

/// NIP-19 lowercase bech32 value table; `0xff` means not a valid bech32 data byte.
pub(crate) const BECH32_VALUES: [u8; 256] = {
    let mut table = [0xffu8; 256];
    const ALPHABET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    let mut i = 0usize;
    while i < 32 {
        table[ALPHABET[i] as usize] = i as u8;
        i += 1;
    }
    table
};

#[inline(always)]
pub(crate) fn is_ascii_punct(b: u8) -> bool {
    BYTE_FLAGS[b as usize] & F_ASCII_PUNCT != 0
}

#[inline(always)]
pub(crate) fn is_alpha(b: u8) -> bool {
    BYTE_FLAGS[b as usize] & F_ALPHA != 0
}

#[inline(always)]
pub(crate) fn is_alnum(b: u8) -> bool {
    BYTE_FLAGS[b as usize] & F_ALNUM != 0
}

#[inline(always)]
pub(crate) fn is_inline_ws(b: u8) -> bool {
    BYTE_FLAGS[b as usize] & F_INLINE_WS != 0
}

#[inline(always)]
pub(crate) fn is_email_local(b: u8) -> bool {
    BYTE_FLAGS[b as usize] & F_EMAIL_LOCAL != 0
}

#[inline(always)]
pub(crate) fn is_bare_trail_punct(b: u8) -> bool {
    BYTE_FLAGS[b as usize] & F_BARE_TRAIL_PUNCT != 0
}

#[inline(always)]
pub(crate) fn is_scheme_cont(b: u8) -> bool {
    BYTE_FLAGS[b as usize] & F_SCHEME_CONT != 0
}

#[inline(always)]
pub(crate) fn is_attr_cont(b: u8) -> bool {
    BYTE_FLAGS[b as usize] & F_ATTR_CONT != 0
}

#[inline(always)]
pub(crate) fn is_boundary_byte(b: u8) -> bool {
    !is_alnum(b) && b != b'_' && b != b'/'
}

#[inline(always)]
pub(crate) fn left_boundary_ok(bytes: &[u8], i: usize) -> bool {
    i == 0 || is_boundary_byte(bytes[i - 1])
}

#[inline(always)]
pub(crate) fn is_blank(s: &[u8]) -> bool {
    s.iter().all(|&b| b == b' ' || b == b'\t')
}

#[inline(always)]
pub(crate) fn measure_indent(s: &[u8]) -> (usize, usize) {
    let mut col = 0usize;
    let mut off = 0usize;
    while off < s.len() {
        match s[off] {
            b' ' => col += 1,
            b'\t' => col += 4 - (col & 3),
            _ => break,
        }
        off += 1;
    }
    (col, off)
}

#[inline(always)]
pub(crate) fn skip_inline_ws(s: &[u8], mut i: usize) -> usize {
    while i < s.len() && (s[i] == b' ' || s[i] == b'\t') {
        i += 1;
    }
    i
}

#[inline(always)]
pub(crate) fn skip_ws_and_one_newline(s: &[u8], start: usize) -> usize {
    let mut i = skip_inline_ws(s, start);
    if i < s.len() && s[i] == b'\n' {
        i = skip_inline_ws(s, i + 1);
    }
    i
}

#[inline(always)]
pub(crate) fn trim_ascii_ws(s: &str) -> &str {
    let b = s.as_bytes();
    let mut lo = 0;
    let mut hi = b.len();
    while lo < hi && (b[lo] == b' ' || b[lo] == b'\t') {
        lo += 1;
    }
    while hi > lo && (b[hi - 1] == b' ' || b[hi - 1] == b'\t') {
        hi -= 1;
    }
    &s[lo..hi]
}

#[inline(always)]
pub(crate) fn is_control_char(c: char) -> bool {
    let code = c as u32;
    code <= 0x1f || (0x7f..=0x9f).contains(&code)
}

/// Normalize a CommonMark reference label (Unicode lowercase + collapse ASCII
/// whitespace ` `, `\t`, `\n` + trim). Fast path avoids intermediate allocations
/// for ASCII labels.
pub(crate) fn normalize_label(label: &str) -> String {
    let bytes = label.as_bytes();
    if bytes.is_ascii() {
        let mut out = Vec::with_capacity(bytes.len());
        let mut prev_ws = true;
        for &b in bytes {
            if b == b' ' || b == b'\t' || b == b'\n' {
                if !prev_ws {
                    out.push(b' ');
                    prev_ws = true;
                }
            } else {
                out.push(b.to_ascii_lowercase());
                prev_ws = false;
            }
        }
        if out.last() == Some(&b' ') {
            out.pop();
        }
        // SAFETY: `bytes` is ASCII and every pushed byte is ASCII.
        return String::from_utf8(out).unwrap_or_default();
    }

    let mut out = String::with_capacity(label.len());
    let mut prev_ws = true;
    for ch in label.chars() {
        if matches!(ch, ' ' | '\t' | '\n') {
            if !prev_ws {
                out.push(' ');
                prev_ws = true;
            }
        } else {
            for lc in ch.to_lowercase() {
                out.push(lc);
            }
            prev_ws = false;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

/// Normalize a CommonMark reference label and pass it to `f` without heap
/// allocation for ASCII labels up to 64 bytes.
#[inline]
pub(crate) fn with_normalized_label<R>(label: &str, f: impl FnOnce(&str) -> R) -> R {
    let bytes = label.as_bytes();
    if bytes.len() <= 64 && bytes.is_ascii() {
        let mut buf = [0u8; 64];
        let mut len = 0usize;
        let mut prev_ws = true;
        for &b in bytes {
            if b == b' ' || b == b'\t' || b == b'\n' {
                if !prev_ws {
                    buf[len] = b' ';
                    len += 1;
                    prev_ws = true;
                }
            } else {
                buf[len] = b.to_ascii_lowercase();
                len += 1;
                prev_ws = false;
            }
        }
        if len > 0 && buf[len - 1] == b' ' {
            len -= 1;
        }
        let s = std::str::from_utf8(&buf[..len]).unwrap_or("");
        return f(s);
    }
    let owned = normalize_label(label);
    f(&owned)
}
