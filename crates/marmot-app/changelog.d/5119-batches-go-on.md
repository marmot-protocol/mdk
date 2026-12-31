### Fixed

- Recent messages no longer wait behind older gaps when several chats catch up together. A request for up to 16 chats covered only the oldest missing period, and the recent one waited until every other chat had its turn. The same turn now goes on to the next period (`#5119`).
