# marmot-markdown-ast

Owned Markdown document types and their serde implementations. The parser re-exports these types through
`marmot_markdown::ast` and its existing top-level exports.

This crate contains only the AST data model and serde implementations so downstream crates can share the types without
depending on the parser implementation in [`marmot-markdown`](../marmot-markdown/README.md). Clean-build measurements
rebuild both crates.
