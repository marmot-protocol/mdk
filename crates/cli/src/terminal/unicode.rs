// Unicode 17.0.0, see LICENSE-UNICODE.
// Regenerate with bash scripts/generate_terminal_unicode.sh

pub(super) fn is_format(ch: char) -> bool {
    matches!(
        ch as u32,
        0x00AD
            | 0x0600..=0x0605
            | 0x061C
            | 0x06DD
            | 0x070F
            | 0x0890..=0x0891
            | 0x08E2
            | 0x180E
            | 0x200B..=0x200F
            | 0x202A..=0x202E
            | 0x2060..=0x2064
            | 0x2066..=0x206F
            | 0xFEFF
            | 0xFFF9..=0xFFFB
            | 0x110BD
            | 0x110CD
            | 0x13430..=0x1343F
            | 0x1BCA0..=0x1BCA3
            | 0x1D173..=0x1D17A
            | 0xE0001
            | 0xE0020..=0xE007F
    )
}

pub(super) fn is_mongolian_letter(ch: char) -> bool {
    matches!(
        ch as u32,
        0x1820..=0x1842
            | 0x1843
            | 0x1844..=0x1878
            | 0x1880..=0x1884
            | 0x1887..=0x18A8
            | 0x18AA
    )
}
