### Breaking changes

- `cgka-conformance-simulator` no longer exports `proptest_support`. Tests that imported its strategies must define their own. The simulator keeps its generators in `tests/support/proptest_support.rs`.
