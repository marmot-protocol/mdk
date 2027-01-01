### Fixed

- Photos and files that came with a sibling device's history open with the key that came with them, even when this device
  holds a media secret for the same epoch number. That secret can belong to a branch the device has since left; it was
  tried first, so those attachments failed to decrypt, also on every retry.
