//! Shared Unicode invisibility predicates used by untrusted-text sanitizers
//! (`link_safety`, `relay_caps`, and onboarding `client_label`).

/// Unicode's `Default_Ignorable_Code_Point` property (`DerivedCoreProperties`):
/// characters that render as nothing unless a font or script gives them a job
/// (including bidirectional controls, zero-width spaces and joiners, variation
/// selectors, and unassigned code points reserved in those ranges).
pub(crate) fn is_default_ignorable(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180B}'..='\u{180F}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{FFF0}'..='\u{FFF8}'
            | '\u{1BCA0}'..='\u{1BCA3}'
            | '\u{1D173}'..='\u{1D17A}'
            | '\u{E0000}'..='\u{E0FFF}'
    )
}

/// Unicode interlinear annotation format controls (`U+FFF9..=U+FFFB`), which
/// are excluded from `Default_Ignorable_Code_Point` yet draw nothing in plain
/// host labels or link text.
pub(crate) fn is_interlinear_annotation(c: char) -> bool {
    matches!(c, '\u{FFF9}'..='\u{FFFB}')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_ignorable_and_interlinear_partition_fff0_through_fffb() {
        for cp in 0xFFF0u32..=0xFFF8 {
            let c = char::from_u32(cp).unwrap();
            assert!(is_default_ignorable(c));
            assert!(!is_interlinear_annotation(c));
        }
        for cp in 0xFFF9u32..=0xFFFB {
            let c = char::from_u32(cp).unwrap();
            assert!(!is_default_ignorable(c));
            assert!(is_interlinear_annotation(c));
        }
        assert!(!is_default_ignorable('\u{FFFC}'));
        assert!(!is_interlinear_annotation('\u{FFFC}'));
    }
}
