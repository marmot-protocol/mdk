### Fixed

- A group that still uses the legacy account-proof format (`0xf2f1`) no longer starts the post-quantum upgrade. The
  upgrade ended the old chat and then could not create the new one. Upgrade requests, offers and ReInit Commits for such
  a group are now refused.
