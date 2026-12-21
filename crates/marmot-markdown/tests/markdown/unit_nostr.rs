use marmot_markdown::{Inline, NostrHrp};

use crate::common::{
    NEVENT, NPUB, NPUB_BODY, assert_inlines, assert_literal, npub, nuri, parse_inlines, t,
};

#[expect(
    dead_code,
    reason = "the shared identity vectors include fixtures these tests do not use"
)]
mod identities {
    include!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../marmot-app/tests/support/identity_reference_vectors.rs"
    ));
}

// ----- Bare @npub mentions -------------------------------------------

#[test]
fn npub_at_start_of_paragraph() {
    assert_inlines(&format!("@{NPUB}"), &[npub(NPUB)]);
}

#[test]
fn npub_after_whitespace() {
    assert_inlines(&format!("hello @{NPUB}"), &[t("hello "), npub(NPUB)]);
}

#[test]
fn npub_after_punctuation() {
    assert_inlines(&format!("(@{NPUB})"), &[t("("), npub(NPUB), t(")")]);
}

#[test]
fn npub_after_letter_rejected() {
    // `foo@npub1...` must NOT match — left boundary fails.
    let s = format!("foo@{NPUB}");
    let parsed = parse_inlines(&s);
    // Should be a single text run with no NostrMention.
    assert_eq!(parsed, vec![t(&s)]);
}

#[test]
fn npub_after_digit_rejected() {
    assert_literal(&format!("a1@{NPUB}"));
}

#[test]
fn npub_after_underscore_rejected() {
    assert_literal(&format!("a_@{NPUB}"));
}

#[test]
fn npub_after_slash_rejected() {
    assert_literal(&format!("/@{NPUB}"));
}

#[test]
fn at_with_no_bech32_is_literal() {
    assert_literal("@@@");
}

#[test]
fn at_with_short_bech32_rejected() {
    // `npub1abc` is < 8 chars total, fails length check.
    assert_literal("@npub1ab");
}

#[test]
fn at_with_uppercase_rejected() {
    assert_literal(&format!("@NPUB1{NPUB_BODY}"));
}

#[test]
fn nostr_entity_length_boundary() {
    let entity = format!("npub1{}", "q".repeat(1019));
    assert_inlines(
        &format!("nostr:{entity}."),
        &[nuri(NostrHrp::Npub, &entity), t(".")],
    );

    let overlong = format!("nostr:{entity}q.");
    assert_literal(&overlong);

    assert_inlines("nostr:npub1qqqqqq", &[nuri(NostrHrp::Npub, "npub1qqqqqq")]);
    assert_literal("nostr:npub1qqqqq");
}

#[test]
fn at_nevent_rejected_in_bare_form() {
    // Only `@npub` triggers bare-mention; `@nevent...` is just text.
    assert_literal(&format!("@{NEVENT}"));
    let token = identities::NEVENT_EVENT_HRP;
    assert_inlines(token, &[nuri(NostrHrp::Nevent, token)]);
    assert_literal(&format!("@{token}"));
}

#[test]
fn npub_in_heading() {
    use marmot_markdown::{Block, parse};
    let s = format!("# Hi @{NPUB}");
    let blocks = parse(&s).blocks;
    assert_eq!(
        blocks,
        vec![Block::Heading {
            level: 1,
            inlines: vec![t("Hi "), npub(NPUB)],
        }]
    );
}

// ----- nostr:<hrp>1… URIs --------------------------------------------

#[test]
fn nostr_npub_uri() {
    assert_inlines(&format!("nostr:{NPUB}"), &[nuri(NostrHrp::Npub, NPUB)]);
}

#[test]
fn nostr_nevent_uri() {
    assert_inlines(
        &format!("nostr:{NEVENT}"),
        &[nuri(NostrHrp::Nevent, NEVENT)],
    );
}

#[test]
fn nostr_uri_after_letter_rejected() {
    assert_literal(&format!("foonostr:{NPUB}"));
}

#[test]
fn nostr_uri_in_parens() {
    assert_inlines(
        &format!("(nostr:{NEVENT})"),
        &[t("("), nuri(NostrHrp::Nevent, NEVENT), t(")")],
    );
}

#[test]
fn nostr_nsec_rejected() {
    // `nsec1…` must never match.
    assert_literal(&format!("nostr:nsec1{NPUB_BODY}"));
}

#[test]
fn nostr_unknown_hrp_rejected() {
    assert_literal(&format!("nostr:nfoo1{NPUB_BODY}"));
}

#[test]
fn nostr_mixed_case_rejected() {
    assert_literal(&format!("nostr:Npub1{NPUB_BODY}"));
}

#[test]
fn nostr_terminator_punctuation() {
    // Period after the URI should NOT consume into the bech32.
    assert_inlines(
        &format!("see nostr:{NEVENT}."),
        &[t("see "), nuri(NostrHrp::Nevent, NEVENT), t(".")],
    );
}

#[test]
fn nostr_n_alone_is_text() {
    // `n` not followed by `ostr:` or `pub1` is just literal text.
    assert_literal("nope");
}

// ----- Bare npub mentions (no `@` prefix) ----------------------------

#[test]
fn bare_npub_at_start_of_paragraph() {
    assert_inlines(NPUB, &[npub(NPUB)]);
}

#[test]
fn bare_npub_after_whitespace() {
    assert_inlines(&format!("hello {NPUB}"), &[t("hello "), npub(NPUB)]);
}

#[test]
fn bare_npub_after_punctuation() {
    assert_inlines(&format!("({NPUB})"), &[t("("), npub(NPUB), t(")")]);
}

#[test]
fn bare_npub_after_colon_is_allowed() {
    assert_inlines(&format!("see:{NPUB}"), &[t("see:"), npub(NPUB)]);
}

#[test]
fn bare_npub_terminator_punctuation() {
    assert_inlines(&format!("see {NPUB}."), &[t("see "), npub(NPUB), t(".")]);
}

#[test]
fn bare_npub_after_letter_rejected() {
    // `foonpub1...` must NOT match — left boundary fails.
    assert_literal(&format!("foo{NPUB}"));
}

#[test]
fn bare_npub_after_digit_rejected() {
    assert_literal(&format!("1{NPUB}"));
}

#[test]
fn bare_npub_fused_trailing_word_is_rejected() {
    assert_literal(&format!("{NPUB}hello"));
}

#[test]
fn bare_nsec_rejected() {
    // `nsec1…` must never match in bare form either.
    assert_literal(&format!("nsec1{NPUB_BODY}"));
}

#[test]
fn bare_events_recognized() {
    for (hrp, token) in [
        (NostrHrp::Note, identities::NOTE_EVENT_HRP),
        (NostrHrp::Nevent, identities::NEVENT_EVENT_HRP),
        (NostrHrp::Nevent, identities::NEVENT_RELAY_HINT_EVENT_HRP),
        (NostrHrp::Nevent, identities::NEVENT_SIZE_1023),
        (NostrHrp::Naddr, identities::NADDR_EVENT_HRP),
    ] {
        for (prefix, suffix) in [("", ""), ("see ", "."), ("(", ")"), ("see:", "!")] {
            let input = format!("{prefix}{token}{suffix}");
            let mut expected = Vec::new();
            if !prefix.is_empty() {
                expected.push(t(prefix));
            }
            expected.push(nuri(hrp, token));
            if !suffix.is_empty() {
                expected.push(t(suffix));
            }
            assert_eq!(parse_inlines(&input), expected, "{input}");
        }
    }
}

#[test]
fn bare_events_reject_invalid() {
    for token in [
        identities::NOTE_EVENT_HRP,
        identities::NEVENT_EVENT_HRP,
        identities::NADDR_EVENT_HRP,
    ] {
        for prefix in ["x", "1", "_", "/", "@", "foonostr:"] {
            let input = format!("{prefix}{token}");
            assert_literal(&input);
        }
        for input in [
            format!("{token}hello"),
            format!("{token}qq"),
            token.to_uppercase(),
            token.replacen('q', "Q", 1),
            format!("{}q", &token[..token.len() - 1]),
        ] {
            assert_literal(&input);
        }
    }
    for input in [
        NEVENT,
        "footnote1",
        identities::NEVENT_SIZE_1025,
        identities::NSEC_SYNTHETIC_REJECTION,
        identities::NO_RELAY_NPROFILE,
        identities::NRELAY_EXAMPLE,
        identities::EVENT_ID_32_HEX,
    ] {
        assert_literal(input);
    }
}

#[test]
fn bare_events_preserve_contexts() {
    let token = identities::NOTE_EVENT_HRP;
    assert_eq!(
        parse_inlines(&format!("`{token}`")),
        vec![Inline::Code(token.to_owned())]
    );
    assert_inlines(
        &format!("[event]({token})"),
        &[Inline::Link {
            children: vec![t("event")],
            dest: token.to_owned(),
            title: None,
            classification: marmot_markdown::LinkDestinationKind::Nostr,
        }],
    );
}

#[test]
fn bare_npub_uppercase_rejected() {
    assert_literal(&format!("NPUB1{NPUB_BODY}"));
}

#[test]
fn nostr_long_real_world_nevent() {
    // A real-world 122-char `nevent` URI (TLV-encoded with relay hints).
    // BIP-173's 90-char cap is waived for nostr per NIP-19.
    let bech32 = "nevent1qgsxve63trnr8rlgnldyrrjz5zlj573tzvjsfhf50uq45xyhrdjygvqqyqcpwgravr6f5r4d0pu225w32jn45u5ufdqefv7hmzyjetaavj0mv9hhk69";
    assert_inlines(
        &format!("see nostr:{bech32} here"),
        &[t("see "), nuri(NostrHrp::Nevent, bech32), t(" here")],
    );
}
