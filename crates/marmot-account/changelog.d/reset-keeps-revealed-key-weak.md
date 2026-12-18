### Fixed

- **A setup reset no longer makes a revealed key look unrevealed (`marmot-account`)**: `reset_incomplete_setup_preserving_credential` moves the whole account directory away, including `key-security.json`, and the same key is imported again right after. A key the user had already revealed (NIP-49 byte 0x00) came back as the unknown default (0x02), so the next encrypted export no longer said it was handled insecurely. The reset now writes the 0x00 marker back into the fresh directory. An explicit account removal still forgets it.
