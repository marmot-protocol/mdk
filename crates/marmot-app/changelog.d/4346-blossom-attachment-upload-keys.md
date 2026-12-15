### Security

- Encrypted chat attachments use a fresh Blossom upload key per encrypted blob instead of revealing the sender's Nostr account key. A server that rejects the upload key cannot cause the client to send an account-signed request (`#4346`).
