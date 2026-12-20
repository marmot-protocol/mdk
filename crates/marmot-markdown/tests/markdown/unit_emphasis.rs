use crate::common::{
    NPUB, assert_blocks, assert_inlines, assert_literal, em, inline_paragraph, npub, strike,
    strong, t,
};

// ----- Emphasis: `*` ---------------------------------------------------

#[test]
fn star_emphasis() {
    assert_inlines("*foo*", &[em(vec![t("foo")])]);
}

#[test]
fn star_strong() {
    assert_inlines("**foo**", &[strong(vec![t("foo")])]);
}

#[test]
fn star_em_wrapping_strong() {
    // Per CommonMark spec example 444, `***foo***` → Em(Strong).
    assert_blocks(
        "***foo***",
        &[inline_paragraph(vec![em(vec![strong(vec![t("foo")])])])],
    );
}

#[test]
fn star_em_inside_strong() {
    assert_inlines(
        "**a *b* c**",
        &[strong(vec![t("a "), em(vec![t("b")]), t(" c")])],
    );
}

#[test]
fn star_with_surrounding_text() {
    assert_inlines("foo *bar* baz", &[t("foo "), em(vec![t("bar")]), t(" baz")]);
}

#[test]
fn star_unmatched_is_literal() {
    assert_literal("*foo");
}

#[test]
fn star_intraword_works() {
    // `*` allows intraword emphasis.
    assert_inlines("a*b*c", &[t("a"), em(vec![t("b")]), t("c")]);
}

// ----- Emphasis: `_` ---------------------------------------------------

#[test]
fn underscore_emphasis() {
    assert_inlines("_foo_", &[em(vec![t("foo")])]);
}

#[test]
fn underscore_strong() {
    assert_inlines("__foo__", &[strong(vec![t("foo")])]);
}

#[test]
fn underscore_intraword_does_not_emphasize() {
    // `_` does NOT support intraword emphasis (CommonMark §6.3 rule).
    assert_literal("a_b_c");
}

#[test]
fn emphasis_openers_bottom_updates_after_compaction() {
    assert_inlines("_*_*a*a", &[em(vec![t("*")]), em(vec![t("a")]), t("a")]);
}

// ----- Strikethrough: `~~` --------------------------------------------

#[test]
fn strikethrough_simple() {
    assert_inlines("~~foo~~", &[strike(vec![t("foo")])]);
}

#[test]
fn strikethrough_single_tilde_does_not_match() {
    assert_literal("~foo~");
}

#[test]
fn strikethrough_with_text() {
    assert_inlines("a ~~b~~ c", &[t("a "), strike(vec![t("b")]), t(" c")]);
}

// ----- Interactions ---------------------------------------------------

#[test]
fn em_inside_strikethrough() {
    assert_inlines("~~*foo*~~", &[strike(vec![em(vec![t("foo")])])]);
}

#[test]
fn strikethrough_inside_emphasis() {
    assert_inlines("*~~foo~~*", &[em(vec![strike(vec![t("foo")])])]);
}

#[test]
fn wrapped_text_runs_are_coalesced() {
    assert_inlines("*a**b*", &[em(vec![t("a**b")])]);
}

#[test]
fn emphasis_around_nostr_mention() {
    // *@npub1...*  → Emph wrapping NostrMention.
    assert_inlines(&format!("*@{NPUB}*"), &[em(vec![npub(NPUB)])]);
}
