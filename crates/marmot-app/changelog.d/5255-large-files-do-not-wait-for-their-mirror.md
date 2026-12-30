### Changed

- File uploads with more than 8 MiB of ciphertext to mirror return, and send their message, as soon as the primary
  server has everything. The best-effort mirror to a deployment media server then runs in the background with the same
  ciphertext, upload key and 30-second budget; before, a slow mirror server could hold the send for those 30 seconds.
  Smaller uploads, payloads handed over as bytes, and a further large upload while two are being mirrored still wait for
  their mirror. Receivers on older versions under `TrustedServersOnly` may park a large attachment at `UntrustedHost`
  until tapped if the message arrives before the background mirror finishes (`#5255`).
