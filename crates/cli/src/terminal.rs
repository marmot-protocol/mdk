//! Terminal-safe rendering for untrusted human-facing CLI text.
//!
//! Shared by non-JSON CLI/daemon writers. Machine-readable
//! `--json` and IPC serialization stay lossless.

use unicode_properties::{GeneralCategory, UnicodeGeneralCategory};

pub(crate) fn terminal_safe_text(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut prev = None;
    for ch in value.chars() {
        let keep = if is_mongolian_free_variation_selector(ch) {
            prev.is_some_and(is_mongolian_letter)
        } else {
            is_terminal_safe(ch)
        };
        if keep {
            out.push(ch);
        }
        prev = Some(ch);
    }
    out
}

/// Sanitize freshly serialized JSON for a human-facing dump.
///
/// Split on trusted layout LFs, sanitize each line, and rejoin with LF. JSON
/// encoding already escapes embedded C0/newlines, so only formatter-owned
/// newlines survive. Never apply this to `--json` or IPC serialization, and
/// never sanitize a cloned JSON object's keys.
pub(crate) fn terminal_safe_json_display(serialized: &str) -> String {
    serialized
        .split('\n')
        .map(terminal_safe_text)
        .collect::<Vec<_>>()
        .join("\n")
}

/// Decide whether a single `char` may be rendered in untrusted terminal text
/// (message bodies, sender names, chat labels).
///
/// This replaces the earlier hardcoded BiDi/zero-width denylist (see #201 /
/// PR #459) with a width-aware whitelist, as #201 anticipated. The denylist
/// inevitably drifted: a residual class of invisible / format characters
/// (SOFT HYPHEN, the invisible math operators, language-tag characters, the
/// interlinear-annotation controls, the Hangul fillers, BRAILLE PATTERN BLANK,
/// ...) still flowed through and enabled the same homograph / hidden-content
/// spoofing. See #473.
///
/// Policy:
/// - Drop every C0/C1 control (`char::is_control()`), preserving the prior
///   behavior of stripping ANSI/OSC escapes, newlines, and tabs.
/// - Drop the entire Unicode `Cf` (Format) general category. This subsumes
///   every BiDi override, zero-width joiner/space, word joiner, invisible
///   operator (U+2061–U+2064), deprecated shaping control (U+206A–U+206F),
///   interlinear-annotation control (U+FFF9–U+FFFB), SOFT HYPHEN, MONGOLIAN
///   VOWEL SEPARATOR, the musical-beam formatter, the BOM, and the language
///   tag / tag characters (U+E0001, U+E0020–U+E007F) — now and for any future
///   `Cf` additions, so the guard no longer drifts as Unicode evolves.
/// - Drop a small, explicit set of invisible scalars that are *not* `Cf` (so a
///   category-only rule would miss them) and cannot be distinguished from
///   legitimate text by category alone: the Hangul fillers (category `Lo`,
///   alongside real CJK), BRAILLE PATTERN BLANK (category `So`, alongside real
///   emoji), and the unconditionally invisible `Default_Ignorable_Code_Point`
///   nonspacing marks (category `Mn`: COMBINING GRAPHEME JOINER U+034F and
///   Khmer inherent vowels U+17B4–U+17B5).
/// - Drop Mongolian free variation selectors (U+180B–U+180D, U+180F, category
///   `Mn`) unless they immediately follow a Mongolian letter (U+1820–U+18AA,
///   category `Lo`/`Lm`), so standalone or misplaced selectors cannot spoof
///   non-Mongolian text while legitimate Mongolian shaping (e.g., U+182D U+180B
///   U+1820 U+182F, Unicode 17 Figure 13-8) is preserved.
///
/// Legitimate zero-width characters are intentionally kept: visible combining
/// marks (categories `Mn`/`Mc`/`Me`, e.g. accents, the Devanagari virama,
/// Arabic vowel marks), Mongolian free variation selectors attached to a
/// Mongolian letter, and emoji/text variation selectors (U+FE00–U+FE0F,
/// U+E0100–U+E01EF) render as part of a visible base glyph and must not be
/// stripped, or accented/Indic/Arabic/Mongolian/emoji text would be mangled.
fn is_terminal_safe(ch: char) -> bool {
    if ch.is_control() {
        return false;
    }
    if matches!(ch.general_category(), GeneralCategory::Format) {
        return false;
    }
    !is_invisible_non_format_glyph(ch)
}

/// Mongolian free variation selectors (category `Mn`), which are valid shaping
/// selectors immediately after a Mongolian letter but invisible spoofing
/// characters elsewhere.
fn is_mongolian_free_variation_selector(ch: char) -> bool {
    matches!(ch, '\u{180b}'..='\u{180d}' | '\u{180f}')
}

/// Mongolian block base letters (Mongolian, Todo, Sibe, Manchu, Ali Gali)
/// excluding unassigned code points and combining marks (`U+1885..=U+1886`,
/// `U+18A9`).
fn is_mongolian_letter(ch: char) -> bool {
    matches!(ch, '\u{1820}'..='\u{18aa}')
        && matches!(
            ch.general_category(),
            GeneralCategory::OtherLetter | GeneralCategory::ModifierLetter
        )
}

/// Invisible scalars that are not Unicode `Cf` and therefore are not caught by
/// the general-category rule, yet render blank or zero-width and can be used
/// for the same name/label spoofing. Enumerated explicitly because their
/// categories (`Lo`, `So`, `Mn`) also contain legitimate, visible text and
/// combining marks (CJK, emoji, accents, variation selectors).
fn is_invisible_non_format_glyph(ch: char) -> bool {
    matches!(
        ch,
        // Hangul fillers (category Lo) — render invisible.
        '\u{115f}' | '\u{1160}' | '\u{3164}' | '\u{ffa0}'
        // BRAILLE PATTERN BLANK (category So) — renders as a blank cell.
            | '\u{2800}'
        // Unconditionally invisible Default_Ignorable_Code_Point nonspacing
        // marks (category Mn): COMBINING GRAPHEME JOINER and Khmer inherent
        // vowels.
            | '\u{034f}'
            | '\u{17b4}'..='\u{17b5}'
    )
}

#[cfg(test)]
mod tests {
    use super::{terminal_safe_json_display, terminal_safe_text};

    #[test]
    fn terminal_safe_text_strips_osc_and_csi_sequences() {
        assert_eq!(
            terminal_safe_text("pre\u{1b}]52;c;YXR0YWNr\u{7}post"),
            "pre]52;c;YXR0YWNrpost"
        );
        assert_eq!(
            terminal_safe_text("\u{1b}]8;;https://evil.example\u{7}click"),
            "]8;;https://evil.exampleclick"
        );
        assert_eq!(
            terminal_safe_text("\u{1b}]8;;https://evil.example\u{1b}\\click"),
            "]8;;https://evil.example\\click"
        );
        assert_eq!(terminal_safe_text("hi\u{1b}[2Jbob"), "hi[2Jbob");
        assert_eq!(terminal_safe_text("\u{1b}[Hforged"), "[Hforged");
        assert_eq!(terminal_safe_text("part\u{9b}31mial\u{7}"), "part31mial");
    }

    #[test]
    fn terminal_safe_text_strips_c0_c1_and_del() {
        let mut input = String::new();
        let mut expected = String::new();
        for byte in 0u8..=0x1f {
            input.push(char::from(byte));
            input.push('x');
            expected.push('x');
        }
        input.push('\u{7f}');
        input.push('y');
        expected.push('y');
        for code in 0x80u32..=0x9f {
            input.push(char::from_u32(code).expect("C1 scalar"));
            input.push('z');
            expected.push('z');
        }
        assert_eq!(terminal_safe_text(&input), expected);
    }

    #[test]
    fn terminal_safe_text_strips_bidi_and_zero_width_format_characters() {
        assert_eq!(
            terminal_safe_text(
                "safe\u{202a}name\u{202b}\u{202c}\u{202d}\u{202e}\u{2066}\u{2067}\u{2068}\u{2069}\u{200b}\u{200c}\u{200d}\u{200e}\u{200f}\u{feff}done",
            ),
            "safenamedone"
        );
    }

    #[test]
    fn terminal_safe_text_strips_residual_invisible_and_format_spoofing_characters() {
        let format_class_cf: &[(char, &str)] = &[
            ('\u{00ad}', "SOFT HYPHEN"),
            ('\u{2061}', "FUNCTION APPLICATION"),
            ('\u{2062}', "INVISIBLE TIMES"),
            ('\u{2063}', "INVISIBLE SEPARATOR"),
            ('\u{2064}', "INVISIBLE PLUS"),
            ('\u{206a}', "INHIBIT SYMMETRIC SWAPPING"),
            ('\u{206f}', "NOMINAL DIGIT SHAPES"),
            ('\u{fff9}', "INTERLINEAR ANNOTATION ANCHOR"),
            ('\u{fffa}', "INTERLINEAR ANNOTATION SEPARATOR"),
            ('\u{fffb}', "INTERLINEAR ANNOTATION TERMINATOR"),
            ('\u{180e}', "MONGOLIAN VOWEL SEPARATOR"),
            ('\u{1d173}', "MUSICAL SYMBOL BEGIN BEAM"),
            ('\u{061c}', "ARABIC LETTER MARK"),
            ('\u{e0001}', "LANGUAGE TAG"),
            ('\u{e0020}', "TAG SPACE"),
            ('\u{e007e}', "TAG TILDE"),
            ('\u{e007f}', "CANCEL TAG"),
        ];
        let invisible_non_cf: &[(char, &str)] = &[
            ('\u{115f}', "HANGUL CHOSEONG FILLER"),
            ('\u{1160}', "HANGUL JUNGSEONG FILLER"),
            ('\u{3164}', "HANGUL FILLER"),
            ('\u{ffa0}', "HALFWIDTH HANGUL FILLER"),
            ('\u{2800}', "BRAILLE PATTERN BLANK"),
        ];

        for (ch, name) in format_class_cf.iter().chain(invisible_non_cf) {
            let input = format!("a{ch}b");
            assert_eq!(
                terminal_safe_text(&input),
                "ab",
                "expected {name} (U+{:04X}) to be stripped",
                *ch as u32
            );
        }
    }

    #[test]
    fn terminal_safe_text_strips_default_ignorable_combining_marks() {
        let default_ignorable_mn: &[(char, &str)] = &[
            ('\u{034f}', "COMBINING GRAPHEME JOINER"),
            ('\u{17b4}', "KHMER VOWEL INHERENT AQ"),
            ('\u{17b5}', "KHMER VOWEL INHERENT AA"),
            ('\u{180b}', "MONGOLIAN FREE VARIATION SELECTOR ONE"),
            ('\u{180c}', "MONGOLIAN FREE VARIATION SELECTOR TWO"),
            ('\u{180d}', "MONGOLIAN FREE VARIATION SELECTOR THREE"),
            ('\u{180f}', "MONGOLIAN FREE VARIATION SELECTOR FOUR"),
        ];

        for (ch, name) in default_ignorable_mn {
            let input = format!("a{ch}b");
            assert_eq!(
                terminal_safe_text(&input),
                "ab",
                "expected {name} (U+{:04X}) to be stripped",
                *ch as u32
            );
            assert_eq!(
                terminal_safe_text(&ch.to_string()),
                "",
                "expected standalone {name} (U+{:04X}) to be stripped",
                *ch as u32
            );
            let json_line = format!("{{\n  \"name\": \"a{ch}b\"\n}}");
            assert_eq!(
                terminal_safe_json_display(&json_line),
                "{\n  \"name\": \"ab\"\n}",
                "expected {name} (U+{:04X}) to be stripped from JSON display",
                *ch as u32
            );
        }

        // Legitimate Mongolian shaping uses FVS1–FVS4 immediately after a
        // Mongolian letter (e.g., Unicode 17 Figure 13-8 "fire": GA + FVS1 + A + LA).
        let mongolian_fire = "\u{182d}\u{180b}\u{1820}\u{182f}";
        assert_eq!(terminal_safe_text(mongolian_fire), mongolian_fire);
        let mongolian_json = format!("{{\n  \"name\": \"{mongolian_fire}\"\n}}");
        assert_eq!(terminal_safe_json_display(&mongolian_json), mongolian_json);

        // Chained selectors or a selector separated by a dropped format char
        // do not immediately follow a Mongolian letter and must be stripped.
        assert_eq!(
            terminal_safe_text("\u{182d}\u{180b}\u{180c}\u{1820}\u{182f}"),
            mongolian_fire
        );
        assert_eq!(
            terminal_safe_text("\u{182d}\u{200b}\u{180b}\u{1820}\u{182f}"),
            "\u{182d}\u{1820}\u{182f}"
        );
    }

    #[test]
    fn terminal_safe_text_preserves_legitimate_visible_and_combining_text() {
        let preserved = [
            "plain ascii",
            "中文 日本語 한국어",
            "café",
            "cafe\u{0301}",
            "नमस्ते",
            "سَلَام",
            "\u{182d}\u{180b}\u{1820}\u{182f}",
            "❤\u{fe0f}",
            "a\u{fe00}",
            "葛\u{e0100}",
            "emoji 😀 ok",
            "a b\u{00a0}c",
        ];
        for sample in preserved {
            assert_eq!(
                terminal_safe_text(sample),
                sample,
                "expected {sample:?} to pass through unchanged"
            );
        }
        assert_eq!(
            terminal_safe_text("with\ttab-was-control"),
            "withtab-was-control"
        );
    }

    #[test]
    fn terminal_safe_text_empty_and_control_only_are_blank() {
        assert_eq!(terminal_safe_text(""), "");
        assert_eq!(terminal_safe_text("\u{1b}\u{7}\u{9b}\n\t\u{202e}"), "");
        // CSI parameters are printable leftovers after the introducer is dropped.
        assert_eq!(terminal_safe_text("\u{1b}[2J"), "[2J");
    }

    #[test]
    fn terminal_safe_text_is_idempotent() {
        let input = "safe\u{1b}]52;c;YXR0YWNr\u{7}name\u{202e}中文";
        let once = terminal_safe_text(input);
        assert_eq!(terminal_safe_text(&once), once);
        assert_eq!(once, "safe]52;c;YXR0YWNrname中文");
    }

    #[test]
    fn terminal_safe_json_display_preserves_layout_and_printable_escapes() {
        let value = serde_json::json!({
            "name": "a\u{1b}b\u{202e}c",
            "nested": { "ok": true }
        });
        let serialized =
            serde_json::to_string_pretty(&value).expect("pretty JSON serialization cannot fail");
        let displayed = terminal_safe_json_display(&serialized);
        assert!(displayed.contains('\n'));
        assert!(displayed.contains("\\u001b") || displayed.contains("\\u001B"));
        assert!(!displayed.contains('\u{1b}'));
        assert!(!displayed.contains('\u{202e}'));
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&serialized).expect("serialized JSON"),
            value
        );
        assert_eq!(
            displayed,
            "{\n  \"name\": \"a\\u001bbc\",\n  \"nested\": {\n    \"ok\": true\n  }\n}"
        );
    }

    #[test]
    fn terminal_safe_json_display_strips_raw_controls_from_serialized_lines() {
        let hostile = "{\n  \"name\": \"ok\"\u{9b}\u{202e}\u{2800}\n}";
        assert_eq!(
            terminal_safe_json_display(hostile),
            "{\n  \"name\": \"ok\"\n}"
        );
    }
}
