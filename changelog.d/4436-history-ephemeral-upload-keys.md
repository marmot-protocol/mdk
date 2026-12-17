### Security

- Linked-device history bundle (`kind:473`) Blossom uploads now authorize each ciphertext bundle with a fresh ephemeral upload keypair instead of the account's long-term Nostr signing key, preventing Blossom servers from correlating history transfers to an account identity and avoiding external-signer prompts during background history uploads (`#4436`).
