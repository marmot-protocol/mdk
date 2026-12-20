### Fixed

- Record and schedule an owed push token snapshot when adding a linked sibling device to an existing chat (`add_sibling_to_chat`), restoring prior owed state on refusal or relay rejection, so newly linked devices receive current peer push tokens promptly instead of waiting for a slow repair cycle (`#4667`).
- Re-queue and re-share a monotonic `marmot-push-v1` token (clearing any stale local v1 retirement tombstone) when a non-`0xf2e3` leaf joins a coexistence group after v1 retirement without firing `MemberAdded` (`#4667`).
