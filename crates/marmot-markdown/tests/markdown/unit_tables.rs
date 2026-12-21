use marmot_markdown::{Alignment, Block, TableCell, parse};

use crate::common::{
    NPUB, assert_blocks, bullet, cell, em, item, npub, paragraph, parse_blocks, simple_table, t,
    table,
};

#[test]
fn table_simple() {
    assert_blocks(
        "| a | b |\n| - | - |\n| 1 | 2 |",
        &[simple_table(["a", "b"], ["1", "2"])],
    );
}

#[test]
fn table_alignments() {
    assert_blocks(
        "| a | b | c | d |\n| :- | :-: | -: | - |\n| 1 | 2 | 3 | 4 |",
        &[table(
            [
                Alignment::Left,
                Alignment::Center,
                Alignment::Right,
                Alignment::None,
            ],
            ["a", "b", "c", "d"],
            [cell("1"), cell("2"), cell("3"), cell("4")],
        )],
    );
}

#[test]
fn table_no_outer_pipes() {
    assert_blocks(
        "a | b\n- | -\n1 | 2",
        &[simple_table(["a", "b"], ["1", "2"])],
    );
}

#[test]
fn table_escaped_pipe_in_cell() {
    assert_blocks(
        "| a | b |\n| - | - |\n| 1 \\| x | 2 |",
        &[simple_table(["a", "b"], ["1 | x", "2"])],
    );
}

#[test]
fn table_ragged_row_padded() {
    assert_blocks(
        "| a | b | c |\n| - | - | - |\n| 1 |",
        &[simple_table(["a", "b", "c"], ["1", "", ""])],
    );
}

#[test]
fn table_ragged_row_truncated() {
    assert_blocks("| a |\n| - |\n| 1 | 2 | 3 |", &[simple_table(["a"], ["1"])]);
}

fn assert_table_then_paragraph(input: &str) {
    assert_blocks(input, &[simple_table(["a"], ["1"]), paragraph("foo")]);
}

#[test]
fn table_closed_by_blank_then_paragraph() {
    let input = "| a |\n| - |\n| 1 |\n\nfoo";
    assert_table_then_paragraph(input);
}

#[test]
fn table_closed_by_non_row_line() {
    // A line without `|` closes the table.
    let input = "| a |\n| - |\n| 1 |\nfoo";
    assert_table_then_paragraph(input);
}

#[test]
fn table_delimiter_column_mismatch_is_paragraph() {
    // Header has 2 cells, delimiter has 3 → not a table.
    let input = "| a | b |\n| - | - | - |";
    let parsed = parse(input).blocks;
    // Should be a paragraph (no table).
    assert!(matches!(parsed.as_slice(), [Block::Paragraph { .. }]));
}

#[test]
fn table_over_column_cap_degrades_to_paragraph() {
    let at_cap = format!(
        "{}cell\n| {}- |\n| one |",
        "cell | ".repeat(127),
        "- | ".repeat(127)
    );
    let mut row = [""; 128];
    row[0] = "one";
    assert_blocks(&at_cap, &[simple_table(["cell"; 128], row)]);

    let header = format!("{}cell", "cell | ".repeat(128));
    let delimiter = format!("{}-", "- | ".repeat(128));
    let input = format!("{header}\n| {delimiter} |\n| one |");
    assert_blocks(&input, &[paragraph(&input)]);

    let unpiped = format!("{header}\n{delimiter}\n| one |");
    let body = format!("{}\n| one |", delimiter.strip_prefix("- ").unwrap());
    assert_blocks(
        &unpiped,
        &[
            paragraph(&header),
            bullet(b'-', true, vec![item(None, vec![paragraph(&body)])]),
        ],
    );
}

#[test]
fn table_cell_contains_emphasis() {
    assert_blocks(
        "| a |\n| - |\n| *b* |",
        &[table(
            [Alignment::None],
            ["a"],
            [TableCell {
                inlines: vec![em(vec![t("b")])],
            }],
        )],
    );
}

#[test]
fn table_cells_preserve_non_ascii_utf8() {
    assert_blocks(
        "| 日本 | 語 |\n| - | - |\n| あ🦫 | い🦫 |",
        &[simple_table(["日本", "語"], ["あ🦫", "い🦫"])],
    );
}

#[test]
fn table_cell_contains_nostr_mention() {
    let input = format!("| who |\n| - |\n| @{NPUB} |");
    assert_blocks(
        &input,
        &[table(
            [Alignment::None],
            ["who"],
            [TableCell {
                inlines: vec![npub(NPUB)],
            }],
        )],
    );
}

#[test]
fn table_delimiter_cells_trim_form_feed_and_vertical_tab() {
    for ws in ['\u{000c}', '\u{000b}'] {
        let input = format!("| Name |\n| {ws}--- |\n| Alice |");
        assert_eq!(
            parse_blocks(&input),
            vec![simple_table(["Name"], ["Alice"])],
            "delimiter row with {ws:?} must parse as a table"
        );
    }
}
