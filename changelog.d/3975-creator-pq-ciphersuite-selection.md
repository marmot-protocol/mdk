### Added

- Implemented spec-compliant creator PQ ciphersuite selection (`foundation/key-packages.md#selection-and-lifecycle` step 3) behind the default-off `#3973` Option A gate: multi-suite founding group candidate ranking and device preservation in `nostr-directory`, explicit founding ciphersuite group creation in `cgka-engine`/`marmot-session`, creator suite selection across invitees and own-account linked siblings in `marmot-app` (preserving `#3516` external ratchet trees and `FoundingCreate` durable plans), and ordered multi-suite pairing fallback in `marmot-app` (`#3975`).
