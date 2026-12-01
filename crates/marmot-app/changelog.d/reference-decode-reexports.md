### Added

- `marmot_app` re-exports the shared reference decoder at the crate root — `decode_reference`, `DecodedReference`,
  `ReferenceContext`, `ReferenceDecodeError` and `ReferenceTarget` — as the surface the UniFFI/C bindings consume
  (mdk#2362).
