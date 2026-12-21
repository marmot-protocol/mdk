//! Verify serde on every AST type by round-tripping a parsed document through
//! JSON.

use crate::common::{NPUB, list_items, quote_parts};
use marmot_markdown::{Document, parse};
use serde_json::{Value, json};

#[track_caller]
fn roundtrip(md: &str) -> Value {
    let doc = parse(md);
    let json = serde_json::to_string(&doc).expect("serialize");
    let back: Document = serde_json::from_str(&json).expect("deserialize");
    assert_eq!(doc, back, "round-trip mismatch for input {md:?}");
    serde_json::from_str(&json).expect("JSON document")
}

#[test]
fn legacy_ast_without_source_gaps_deserializes_with_empty_metadata() {
    let document: Document = serde_json::from_str(r#"{"blocks":[]}"#).expect("deserialize");

    assert!(document.blank_lines_before.is_empty());
}

#[test]
fn legacy_nested_block_owners_deserialize_with_empty_metadata() {
    let json = r#"{
        "blocks": [
            {"BlockQuote": {"blocks": []}},
            {"List": {
                "kind": {"Bullet": {"marker": 45}},
                "tight": true,
                "items": [{"blocks": [], "checked": null}]
            }}
        ]
    }"#;
    let document: Document = serde_json::from_str(json).expect("deserialize");
    let (_, blank_lines_before) = quote_parts(&document.blocks[0]);
    let items = list_items(&document.blocks[1]);
    assert!(blank_lines_before.is_empty());
    assert!(items[0].blank_lines_before.is_empty());
}

#[test]
fn roundtrip_heading_and_paragraph() {
    let doc = roundtrip("# Title\n\nA paragraph with *em*, **strong**, and `code`.");
    assert_eq!(
        doc["blocks"],
        json!([
            {"Heading":{"level":1,"inlines":[{"Text":"Title"}]}},
            {"Paragraph":{"inlines":[{"Text":"A paragraph with "},{"Emph":[{"Text":"em"}]},
                {"Text":", "},{"Strong":[{"Text":"strong"}]},{"Text":", and "},{"Code":"code"},{"Text":"."}]}}
        ])
    );
}

#[test]
fn roundtrip_lists() {
    let doc = roundtrip("- a\n- [x] b\n  - nested\n\n1. one\n2. two");
    let list = &doc["blocks"][0]["List"];
    assert_eq!(list["kind"], json!({"Bullet":{"marker":45}}));
    assert_eq!(list["items"][0].get("checked"), Some(&Value::Null));
    let task = &list["items"][1];
    assert_eq!(task["checked"], true);
    assert_eq!(
        task["blocks"][1]["List"]["items"][0]["blocks"][0],
        json!({"Paragraph":{"inlines":[{"Text":"nested"}]}})
    );
    assert_eq!(
        doc["blocks"][1]["List"]["kind"],
        json!({"Ordered":{"start":1,"delimiter":46}})
    );
}

#[test]
fn roundtrip_blockquote_and_code() {
    let doc = roundtrip("> quoted\n> text\n\n```rust\nfn x() {}\n```");
    assert_eq!(
        doc["blocks"],
        json!([
            {"BlockQuote":{"blocks":[{"Paragraph":{"inlines":[{"Text":"quoted"},"SoftBreak",{"Text":"text"}]}}],
                "blank_lines_before":[0]}},
            {"CodeBlock":{"kind":"Fenced","info":"rust","content":"fn x() {}\n"}}
        ])
    );
}

#[test]
fn roundtrip_link_image_autolink() {
    let doc = roundtrip("[a](/u \"t\") and ![alt](/img.png) and <https://x> and <a@b.com>");
    assert_eq!(
        doc["blocks"][0]["Paragraph"]["inlines"],
        json!([
            {"Link":{"dest":"/u","title":"t","children":[{"Text":"a"}],"classification":"Relative"}},
            {"Text":" and "},
            {"Image":{"dest":"/img.png","title":null,"alt":[{"Text":"alt"}],"classification":"Relative"}},
            {"Text":" and "},
            {"Autolink":{"url":"https://x","kind":"Uri","classification":"Web"}},
            {"Text":" and "},
            {"Autolink":{"url":"a@b.com","kind":"Email","classification":"Contact"}}
        ])
    );
}

#[test]
fn roundtrip_table_with_alignments() {
    let doc = roundtrip("| a | b | c |\n| :- | :-: | -: |\n| 1 | *2* | 3 |");
    let table = &doc["blocks"][0]["Table"];
    assert_eq!(table["alignments"], json!(["Left", "Center", "Right"]));
    assert_eq!(table["header"][1], json!({"inlines":[{"Text":"b"}]}));
    assert_eq!(
        table["rows"][0][1],
        json!({"inlines":[{"Emph":[{"Text":"2"}]}]})
    );
}

#[test]
fn roundtrip_math_and_html() {
    let doc = roundtrip("Inline $x+1$ and:\n\n$$\nE=mc^2\n$$\n\n<div>raw</div>");
    assert_eq!(
        doc["blocks"],
        json!([
            {"Paragraph":{"inlines":[{"Text":"Inline "},{"Math":"x+1"},{"Text":" and:"}]}},
            {"MathBlock":{"content":"E=mc^2\n"}},
            {"Paragraph":{"inlines":[{"Text":"<div>raw</div>"}]}}
        ])
    );
}

#[test]
fn roundtrip_details() {
    let doc =
        roundtrip("<details open>\n<summary>*More*</summary>\n\ninner **bold**\n\n</details>");
    assert_eq!(
        doc["blocks"][0]["Details"],
        json!({
            "open":true, "summary":[{"Emph":[{"Text":"More"}]}], "blank_lines_before":[1],
            "body":[{"Paragraph":{"inlines":[{"Text":"inner "},{"Strong":[{"Text":"bold"}]}]}}]
        })
    );
}

#[test]
fn legacy_details_without_gaps_deserializes() {
    let json = r#"{
        "blocks": [
            {"Details": {"summary": [], "open": false, "body": []}}
        ]
    }"#;
    let document: Document = serde_json::from_str(json).expect("deserialize");
    let marmot_markdown::Block::Details {
        blank_lines_before, ..
    } = &document.blocks[0]
    else {
        panic!("expected details");
    };
    assert!(blank_lines_before.is_empty());
}

#[test]
fn roundtrip_nostr_mention_and_uri() {
    let md = format!("Hello @{NPUB} via nostr:{NPUB}.");
    let doc = roundtrip(&md);
    assert_eq!(
        doc["blocks"][0]["Paragraph"]["inlines"],
        json!([
            {"Text":"Hello "},{"NostrMention":{"hrp":"Npub","bech32":NPUB}},
            {"Text":" via "},{"NostrUri":{"hrp":"Npub","bech32":NPUB}},{"Text":"."}
        ])
    );
}

#[test]
fn roundtrip_complex_document() {
    let md = "\
# Demo

A paragraph with **bold**, *em*, ~~strike~~, and a [link](/u).

> A blockquote
> with two lines.

- [ ] task one
- [x] task two
  - nested

```rust
fn x() { 1 + 1 }
```

| h | k |
| - | - |
| 1 | 2 |
";
    let doc = roundtrip(md);
    let blocks = &doc["blocks"];
    assert_eq!(
        blocks[0]["Heading"],
        json!({"level":1,"inlines":[{"Text":"Demo"}]})
    );
    let prose = &blocks[1]["Paragraph"]["inlines"];
    assert_eq!(prose[1], json!({"Strong":[{"Text":"bold"}]}));
    assert_eq!(prose[3], json!({"Emph":[{"Text":"em"}]}));
    assert_eq!(prose[5], json!({"Strikethrough":[{"Text":"strike"}]}));
    assert_eq!(prose[7]["Link"]["dest"], "/u");
    assert_eq!(
        blocks[2]["BlockQuote"]["blocks"][0]["Paragraph"]["inlines"],
        json!([{"Text":"A blockquote"},"SoftBreak",{"Text":"with two lines."}])
    );
    let tasks = &blocks[3]["List"]["items"];
    assert_eq!(tasks[0]["checked"], false);
    assert_eq!(tasks[1]["checked"], true);
    assert_eq!(
        tasks[1]["blocks"][1]["List"]["kind"],
        json!({"Bullet":{"marker":45}})
    );
    assert_eq!(
        blocks[4]["CodeBlock"],
        json!({"kind":"Fenced","info":"rust","content":"fn x() { 1 + 1 }\n"})
    );
    assert_eq!(
        blocks[5]["Table"]["rows"][0],
        json!([{"inlines":[{"Text":"1"}]},{"inlines":[{"Text":"2"}]}])
    );
}
