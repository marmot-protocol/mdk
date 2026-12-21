//! Regression tests for mdk#208 — unbounded inline emphasis nesting
//! depth crashed the recipient via a stack-overflow abort.
//!
//! The block parser caps container nesting at `MAX_CONTAINER_DEPTH`, but inline
//! emphasis / strong / strikethrough nesting was unbounded. Input of the shape
//! `'*' * N + 'a' + '*' * N` builds a chain of nested Strong/Emph nodes of
//! depth ~N/2, which then overflowed the thread stack inside `parse()` itself
//! (recursive `coalesce_text_runs`), the derived serde (de)serialization, and
//! the `marmot-uniffi` `From` conversions — a fatal, uncatchable abort that
//! any group member could trigger on others with one message.
//!
//! The fix caps inline nesting depth at parse time, leaving excess delimiters
//! as literal text. These tests pin that behavior: a process abort would crash
//! the test binary (SIGABRT), so simply returning from `parse()` is the pass
//! condition for the pathological inputs.

use crate::common::walk_block_inlines;
use marmot_markdown::{Block, Inline, parse};

/// Maximum inline nesting depth the parser is allowed to emit. Mirrors the
/// crate-internal `MAX_INLINE_NESTING_DEPTH`; kept as a local constant because
/// the parser's value is not part of the public API.
const DEPTH_CEILING: usize = 96;

/// Iteratively measure the deepest inline nesting in a document. Recursive
/// measurement would itself risk overflowing on a hostile tree, so this uses
/// an explicit stack.
fn max_inline_depth(doc: &marmot_markdown::Document) -> usize {
    let mut max = 0;
    walk_block_inlines(&doc.blocks, |_, depth| max = max.max(depth));
    max
}

fn nested_stars(n: usize) -> String {
    let mut s = String::with_capacity(2 * n + 1);
    s.push_str(&"*".repeat(n));
    s.push('a');
    s.push_str(&"*".repeat(n));
    s
}

/// `"![" * n + "a" + "](x)" * n` — the nested-image attack shape from the
/// adversarial review of mdk#208. Each `](x)` closes one image and
/// wraps the prior content as its alt text, building image nesting of depth
/// ~n+1 unless capped.
fn nested_images(n: usize) -> String {
    let mut s = String::with_capacity(6 * n + 1);
    s.push_str(&"![".repeat(n));
    s.push('a');
    s.push_str(&"](x)".repeat(n));
    s
}

#[test]
fn deeply_nested_emphasis_does_not_overflow_parse() {
    // Pre-fix: aborts with "stack overflow" at this size on a 2 MiB stack.
    let doc = parse(&nested_stars(100_000));
    // Reaching here means parse() did not abort. Depth must be bounded.
    assert!(
        max_inline_depth(&doc) <= DEPTH_CEILING,
        "inline depth exceeded the cap"
    );
}

#[test]
fn deeply_nested_emphasis_serializes_without_overflow() {
    // Pre-fix: serde_json *serialization* aborts at N≈48000 on a 2 MiB stack
    // (a fatal, uncatchable SIGABRT). The fix bounds tree depth so serialize
    // always completes. Reaching the assert means no abort occurred.
    let doc = parse(&nested_stars(48_000));
    let json = serde_json::to_string(&doc).expect("serialize");
    assert!(!json.is_empty());

    // Deserialization of a max-depth tree is *catchably* rejected by
    // serde_json's own recursion limit (128 JSON levels) — never a crash. The
    // pre-existing block-container cap (MAX_CONTAINER_DEPTH = 96) has the exact
    // same property, so this is established, accepted behavior: the security
    // contract is "no abort", not "round-trips at max depth". Accept either a
    // successful parse or a graceful recursion-limit error.
    match serde_json::from_str::<marmot_markdown::Document>(&json) {
        Ok(back) => assert!(max_inline_depth(&back) <= DEPTH_CEILING),
        Err(e) => assert!(
            e.to_string().contains("recursion limit"),
            "unexpected deserialize error: {e}"
        ),
    }
}

#[test]
fn deeply_nested_strikethrough_does_not_overflow() {
    let n = 100_000;
    let mut s = String::with_capacity(2 * n + 1);
    s.push_str(&"~".repeat(n));
    s.push('a');
    s.push_str(&"~".repeat(n));
    let doc = parse(&s);
    assert!(max_inline_depth(&doc) <= DEPTH_CEILING);
}

#[test]
fn deeply_nested_images_do_not_overflow_parse() {
    // Adversarial review of mdk#208: the emphasis-only cap left the
    // link/image wrapping path (`absorb_link`) unguarded, so `"![" * N + "a"
    // + "](x)" * N` still built image nesting of depth ~N and aborted in
    // parse()/serde/uniffi. Run on a deliberately small (1 MiB) stack so an
    // unbounded tree reliably overflows — matching the original attack model
    // (recipient threads with modest stacks). Reaching the assert means no
    // abort; depth must be bounded by the cap.
    let handle = std::thread::Builder::new()
        .stack_size(1024 * 1024)
        .spawn(|| {
            let doc = parse(&nested_images(48_000));
            let depth = max_inline_depth(&doc);
            assert!(
                depth <= DEPTH_CEILING,
                "image nesting depth {depth} exceeded the cap"
            );
            // Serialization walks the same tree and previously aborted too.
            let json = serde_json::to_string(&doc).expect("serialize");
            assert!(!json.is_empty());
        })
        .expect("spawn");
    handle
        .join()
        .expect("nested-image parse panicked or aborted");
}

#[test]
fn excess_image_delimiters_stay_literal_not_dropped() {
    let n = 4_000;
    let doc = parse(&nested_images(n));
    let mut images = 0;
    let mut literal = String::new();
    walk_block_inlines(&doc.blocks, |inline, _| match inline {
        Inline::Image { dest, title, .. } => {
            assert_eq!(dest, "x");
            assert_eq!(title, &None);
            images += 1;
        }
        Inline::Text(text) => literal.push_str(text),
        _ => panic!("unexpected inline in nested images"),
    });
    assert_eq!(images, DEPTH_CEILING - 1);
    assert_eq!(literal, nested_images(n - images));
}

#[test]
fn shallow_image_nesting_still_parses_normally() {
    // A modestly nested image (well under the cap) must still wrap as an
    // Image with the inner image as its alt content.
    let doc = parse("![![a](inner)](outer)");
    let Block::Paragraph { inlines } = &doc.blocks[0] else {
        panic!("expected paragraph");
    };
    let Inline::Image { alt, dest, .. } = &inlines[0] else {
        panic!("expected outer image, got {:?}", inlines[0]);
    };
    assert_eq!(dest, "outer");
    assert!(
        matches!(alt.as_slice(), [Inline::Image { .. }]),
        "outer image alt should contain the inner image"
    );
}

#[test]
fn image_nesting_can_reach_depth_ceiling_without_off_by_one() {
    // Link/image delimiter tracking is capped to the same value as emitted
    // inline nesting. A cap one lower would reject the legitimate max-depth
    // image tree; a cap one higher would keep useless openers that can never
    // produce a deeper display tree.
    let doc = parse(&nested_images(DEPTH_CEILING - 1));
    assert_eq!(max_inline_depth(&doc), DEPTH_CEILING);
}

#[test]
fn excess_emphasis_delimiters_stay_literal_not_dropped() {
    assert_strong_nesting(100_000, DEPTH_CEILING - 1);
}

fn assert_strong_nesting(stars_per_side: usize, wrappers: usize) {
    let doc = parse(&nested_stars(stars_per_side));
    let [Block::Paragraph { inlines }] = doc.blocks.as_slice() else {
        panic!("expected one paragraph");
    };
    let excess = stars_per_side - 2 * wrappers;
    let mut inner = inlines.as_slice();
    if excess > 0 {
        let [Inline::Text(left), strong, Inline::Text(right)] = inner else {
            panic!("expected literal stars on both sides of the strong run");
        };
        assert_eq!(left, &"*".repeat(excess));
        assert_eq!(right, left);
        inner = std::slice::from_ref(strong);
    }
    for depth in 1..=wrappers {
        let [Inline::Strong(children)] = inner else {
            panic!("expected strong at depth {depth}");
        };
        inner = children;
    }
    assert!(matches!(inner, [Inline::Text(text)] if text == "a"));
}

#[test]
fn nesting_just_under_cap_is_preserved() {
    for wrappers in [5, DEPTH_CEILING - 2, DEPTH_CEILING - 1] {
        assert_strong_nesting(2 * wrappers, wrappers);
    }
    assert_strong_nesting(2 * DEPTH_CEILING, DEPTH_CEILING - 1);
}
