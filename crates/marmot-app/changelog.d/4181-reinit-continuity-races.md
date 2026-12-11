### Fixed

- Resolved a chat's `ReInit` head inside the storage transaction for drafts, mutes, pins and the presented chat list, so a stitch that commits between the lookup and the write cannot leave a draft or mute on the hidden predecessor; `PinOrderChanged` names the chat the transaction pinned (#4181).
- `MarmotAppRuntime::abandon_uploaded_media` releases staging bound to any hop of the chat's `ReInit` chain, `invite_plans` lists plans from every hop, a draft send retried after a stitch returns its stored acceptance instead of `MessageDraftRevisionConflict`, and `discard_failed_send` waits on the sends of the hop the failed send was made in (#4181).
