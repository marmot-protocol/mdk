### Fixed

- A device now follows a group upgrade (`ReInit`) that newly requires the post-quantum account proof `0x8011` once every member's leaf advertises support for it, as the spec says. It used to refuse the upgrade unless every member already carried that proof in the old group, and then stayed behind in the old group. The proofs are still checked on the new group before joining it, and this engine still starts such an upgrade only when every member carries the proof.
