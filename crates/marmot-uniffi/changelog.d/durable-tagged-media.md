### Added

- `Marmot::submit_tagged_media` durably admits a kind-9 message with uploaded
  attachments and application tags. Reusing the original client token and
  payload recovers the same local send identity.
