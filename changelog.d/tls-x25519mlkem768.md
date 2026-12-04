### Security

- Offer TLS 1.3 post-quantum hybrid key exchange (`X25519MLKEM768`, `0x11EC`, RFC 10024) first across all outbound relay WebSocket and HTTPS clients using `rustls`, `ring`, and pure-Rust `libcrux-ml-kem`, with 1-RTT fallback to classical `X25519` for peers without post-quantum support (#3971).
