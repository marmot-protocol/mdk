### Security

- Linked-device history bundle (`kind:473`) Blossom uploads now authorize each ciphertext bundle with a fresh ephemeral upload keypair instead of the account's long-term Nostr signing key, matching encrypted chat attachments (`#4436`).
