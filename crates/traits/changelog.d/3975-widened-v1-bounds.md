### Changed

- Widened `DEVICE_ROSTER_TAG_SIGNATURE_KEY_MAX_LEN`, `DEVICE_ROSTER_RESERVED_KEY_MAX_LEN`, and `DEVICE_TAG_VECTOR_MAX_LEN` from 255 to 8,192 bytes over existing QUIC varints while keeping `<= 255`-byte `0x0001` encodings byte-identical (`#3975`).
