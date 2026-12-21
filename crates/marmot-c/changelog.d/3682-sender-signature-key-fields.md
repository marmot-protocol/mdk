### Breaking changes

- `MarmotAppMessageRecord` gains `sender_signature_key_hex` and `MarmotUnrecognizedSignIn` gains `signature_key_hex` (lowercase hex `char *`, null when absent), mirroring the UniFFI fields of the same names (mdk#3682). The record layouts changed, so clients must recompile against the matching header and library.
