### Fixed

- Fixed spurious account-wide recovery coverage loss during in-place group subscription repacks (`transport-nostr-adapter`): when a retiring batch still has an unfinished replay stream holding buffered history copies that a replacement batch already asks for on the same route and relay from no later a floor, those copies are now tracked as owed `replayed` obligations until delivered or settled instead of being discarded as immediate loss (#3917).
