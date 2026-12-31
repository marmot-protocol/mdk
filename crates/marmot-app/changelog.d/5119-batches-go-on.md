### Fixed

- Recent messages arrive sooner when several chats catch up together and the relay answers with complete, small, quick replies. Previously, a request for up to 16 chats covered only the oldest missing period, and the recent one waited until every other chat had its turn; the same turn now goes on to the next period while replies stay complete, small, and quick (`#5119`).
