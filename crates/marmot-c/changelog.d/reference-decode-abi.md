### Added

- The C ABI gains `marmot_decode_reference`: a client-free decode of one Nostr reference token for a `MarmotReferenceContext`
  discriminant (0 Identity, 1 Event, 2 Prose), writing an owned `MarmotDecodedReference` (typed target plus untrusted relay,
  author and kind hints) or, for a bounded failure, NULL with a `MarmotReferenceDecodeError` reason while still returning
  `MARMOT_STATUS_OK`. Free the record with the new `marmot_decoded_reference_free` (mdk#2362). A reference that decodes but
  whose target or a hint carries a U+0000 byte — which a NUL-terminated C string cannot hold unaltered — returns the new
  `MARMOT_STATUS_REFERENCE_UNREPRESENTABLE` (136) and writes nothing, instead of silently altering the identifier; the uniffi
  surface is unaffected. Matching headers/libraries required.
