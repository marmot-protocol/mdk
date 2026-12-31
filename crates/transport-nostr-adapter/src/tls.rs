//! Explicit `rustls` configuration with `X25519MLKEM768` (`0x11EC`, RFC 10024).
//!
//! Combines `rustls`'s `ring` provider with pure-Rust `ml-kem` (ML-KEM-768)
//! and never mutates the process-global default `CryptoProvider`.

use std::sync::{Arc, LazyLock};

use ml_kem::kem::{Decapsulate as _, KeyExport as _};
use ml_kem::ml_kem_768::{Ciphertext, DecapsulationKey, EncapsulationKey};
use rustls::crypto::{
    ActiveKeyExchange, CompletedKeyExchange, CryptoProvider, SharedSecret, SupportedKxGroup, ring,
};
use rustls::ffdhe_groups::FfdheGroup;
use rustls::{ClientConfig, Error, NamedGroup, PeerMisbehaved, ProtocolVersion, RootCertStore};
use zeroize::Zeroizing;

const INVALID_KEY_SHARE: Error = Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare);
const MLKEM768_ENCAP_KEY_LEN: usize = 1184;
const MLKEM768_CIPHERTEXT_LEN: usize = 1088;
const MLKEM768_KEYGEN_SEED_LEN: usize = 64;
const MLKEM768_ENCAPS_SEED_LEN: usize = 32;
const MLKEM768_SHARED_SECRET_LEN: usize = 32;
const X25519_PUB_KEY_LEN: usize = 32;

/// RFC 10024 `X25519MLKEM768` (`0x11EC`) hybrid key exchange backed by
/// `ring`'s `X25519` and RustCrypto `ml-kem`'s ML-KEM-768.
pub static X25519MLKEM768: &dyn SupportedKxGroup = &X25519MlKem768;

static PROVIDER: LazyLock<Arc<CryptoProvider>> = LazyLock::new(|| {
    let mut provider = ring::default_provider();
    provider.kx_groups.insert(0, X25519MLKEM768);
    Arc::new(provider)
});

static WEBPKI_ROOTS: LazyLock<Arc<RootCertStore>> = LazyLock::new(|| {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    Arc::new(roots)
});

/// Returns the shared `ring` + `X25519MLKEM768` `CryptoProvider`.
///
/// `X25519MLKEM768` (`0x11EC`) is prepended ahead of `X25519`, `secp256r1`,
/// and `secp384r1` without mutating the process-global default provider.
pub fn crypto_provider() -> Arc<CryptoProvider> {
    Arc::clone(&PROVIDER)
}

/// Builds a fresh `ClientConfig` trusting the bundled `webpki-roots` Mozilla CAs
/// with empty ALPN, suitable for WebSocket (`wss://`) connections.
///
/// Each call returns a distinct `ClientConfig` with its own session cache so
/// callers never share TLS session tickets across accounts or connections.
pub fn websocket_client_config() -> ClientConfig {
    client_config_with_roots(Arc::clone(&WEBPKI_ROOTS))
}

/// Builds a fresh HTTP/1.1 `ClientConfig` trusting `webpki-roots`, with an
/// isolated per-client session cache.
pub fn http1_client_config() -> ClientConfig {
    let mut config = websocket_client_config();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config
}

/// Builds a fresh HTTP/1.1 `ClientConfig` trusting `webpki-roots` with TLS
/// session resumption disabled so unpooled fetches cannot link callers via
/// session tickets or IDs.
pub fn http1_unresumed_client_config() -> ClientConfig {
    let mut config = http1_client_config();
    config.resumption = rustls::client::Resumption::disabled();
    config
}

fn client_config_with_roots(roots: Arc<RootCertStore>) -> ClientConfig {
    ClientConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()
        .expect("ring provider supports safe default TLS protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth()
}

fn fill_random(buf: &mut [u8]) -> Result<(), Error> {
    PROVIDER.secure_random.fill(buf).map_err(Error::from)
}

#[derive(Debug)]
struct X25519MlKem768;

struct ActiveX25519MlKem768 {
    classical: Box<dyn ActiveKeyExchange>,
    /// `ml-kem`'s `zeroize` feature zeroes `dk_pke`, `d`, and `z` on drop.
    mlkem_dk: Box<DecapsulationKey>,
    /// RFC 10024 client share: `ek_768 (1184 B) || x25519_pk (32 B)`.
    combined_pub_key: Vec<u8>,
}

impl SupportedKxGroup for X25519MlKem768 {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let classical = ring::kx_group::X25519.start()?;
        let mut seed = Zeroizing::new([0u8; MLKEM768_KEYGEN_SEED_LEN]);
        fill_random(seed.as_mut())?;
        let mlkem_dk = DecapsulationKey::from_seed((*seed).into());
        let ek_bytes = mlkem_dk.encapsulation_key().to_bytes();

        let mut combined_pub_key = Vec::with_capacity(MLKEM768_ENCAP_KEY_LEN + X25519_PUB_KEY_LEN);
        combined_pub_key.extend_from_slice(ek_bytes.as_slice());
        combined_pub_key.extend_from_slice(classical.pub_key());

        Ok(Box::new(ActiveX25519MlKem768 {
            classical,
            mlkem_dk: Box::new(mlkem_dk),
            combined_pub_key,
        }))
    }

    fn start_and_complete(&self, client_share: &[u8]) -> Result<CompletedKeyExchange, Error> {
        if client_share.len() != MLKEM768_ENCAP_KEY_LEN + X25519_PUB_KEY_LEN {
            return Err(INVALID_KEY_SHARE);
        }
        let (mlkem_ek_bytes, x25519_pk_bytes) = client_share.split_at(MLKEM768_ENCAP_KEY_LEN);
        // FIPS 203 Section 7.2 modulus check: `EncapsulationKey::new` validates
        // every 12-bit coefficient (< q = 3329) via `EncryptionKey::from_bytes`.
        let mlkem_ek_arr = mlkem_ek_bytes.try_into().map_err(|_| INVALID_KEY_SHARE)?;
        let mlkem_ek = EncapsulationKey::new(mlkem_ek_arr).map_err(|_| INVALID_KEY_SHARE)?;

        let x25519_kx = ring::kx_group::X25519.start_and_complete(x25519_pk_bytes)?;
        let mut randomness = Zeroizing::new([0u8; MLKEM768_ENCAPS_SEED_LEN]);
        fill_random(randomness.as_mut())?;
        let (ct, mlkem_ss) = mlkem_ek.encapsulate_deterministic(&(*randomness).into());
        let mlkem_ss = Zeroizing::new(mlkem_ss);

        let mut combined_pub_key = Vec::with_capacity(MLKEM768_CIPHERTEXT_LEN + X25519_PUB_KEY_LEN);
        combined_pub_key.extend_from_slice(ct.as_slice());
        combined_pub_key.extend_from_slice(&x25519_kx.pub_key);

        let mut combined_secret =
            Vec::with_capacity(MLKEM768_SHARED_SECRET_LEN + x25519_kx.secret.secret_bytes().len());
        combined_secret.extend_from_slice(mlkem_ss.as_ref());
        combined_secret.extend_from_slice(x25519_kx.secret.secret_bytes());

        Ok(CompletedKeyExchange {
            group: self.name(),
            pub_key: combined_pub_key,
            secret: SharedSecret::from(combined_secret),
        })
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn fips(&self) -> bool {
        false
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

impl ActiveKeyExchange for ActiveX25519MlKem768 {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        if peer_pub_key.len() != MLKEM768_CIPHERTEXT_LEN + X25519_PUB_KEY_LEN {
            return Err(INVALID_KEY_SHARE);
        }
        let (mlkem_ct_bytes, x25519_pk_bytes) = peer_pub_key.split_at(MLKEM768_CIPHERTEXT_LEN);
        let mlkem_ct: &Ciphertext = mlkem_ct_bytes.try_into().map_err(|_| INVALID_KEY_SHARE)?;

        let x25519_ss = self.classical.complete(x25519_pk_bytes)?;
        let mlkem_ss = Zeroizing::new(self.mlkem_dk.decapsulate(mlkem_ct));

        let mut combined_secret =
            Vec::with_capacity(MLKEM768_SHARED_SECRET_LEN + x25519_ss.secret_bytes().len());
        combined_secret.extend_from_slice(mlkem_ss.as_ref());
        combined_secret.extend_from_slice(x25519_ss.secret_bytes());
        Ok(SharedSecret::from(combined_secret))
    }

    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        Some((self.classical.group(), self.classical.pub_key()))
    }

    fn complete_hybrid_component(
        self: Box<Self>,
        peer_pub_key: &[u8],
    ) -> Result<SharedSecret, Error> {
        self.classical.complete(peer_pub_key)
    }

    fn pub_key(&self) -> &[u8] {
        &self.combined_pub_key
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod test_support {
    use tokio::io::{AsyncRead, AsyncReadExt};

    const EXT_SUPPORTED_GROUPS: u16 = 0x000a;
    const EXT_ALPN: u16 = 0x0010;
    const EXT_KEY_SHARE: u16 = 0x0033;

    pub struct ParsedClientHello {
        pub key_shares: Vec<(u16, Vec<u8>)>,
        pub supported_groups: Vec<u16>,
        pub alpn_protocols: Vec<Vec<u8>>,
    }

    fn take<'a>(input: &mut &'a [u8], len: usize) -> &'a [u8] {
        let (head, tail) = input.split_at(len);
        *input = tail;
        head
    }

    fn take_u8(input: &mut &[u8]) -> u8 {
        take(input, 1)[0]
    }

    fn take_u16(input: &mut &[u8]) -> u16 {
        let bytes = take(input, 2);
        u16::from_be_bytes([bytes[0], bytes[1]])
    }

    /// Reads TLS handshake record(s) from `stream` until a complete `ClientHello`
    /// handshake message is assembled.
    pub async fn read_client_hello_handshake(stream: &mut (impl AsyncRead + Unpin)) -> Vec<u8> {
        let mut handshake = Vec::new();
        loop {
            let mut record = [0; 5];
            stream.read_exact(&mut record).await.unwrap();
            assert_eq!(record[0], 22, "expected a TLS handshake record");
            let length = usize::from(u16::from_be_bytes([record[3], record[4]]));
            assert!((1..=18_432).contains(&length));
            let start = handshake.len();
            handshake.resize(start + length, 0);
            stream.read_exact(&mut handshake[start..]).await.unwrap();
            if handshake.len() >= 4 {
                assert_eq!(handshake[0], 1, "expected ClientHello");
                let hello_length = usize::from(handshake[1]) * 65_536
                    + usize::from(handshake[2]) * 256
                    + usize::from(handshake[3]);
                assert!((1..=65_536).contains(&hello_length));
                if handshake.len() >= 4 + hello_length {
                    return handshake;
                }
            }
        }
    }

    /// Parses key shares, supported groups, and ALPN from raw TLS record(s)
    /// carrying a single TLS 1.3 `ClientHello`.
    pub fn parse_client_hello_records(records: &[u8]) -> ParsedClientHello {
        let mut rest = records;
        let mut handshake = Vec::new();
        while !rest.is_empty() {
            assert_eq!(take_u8(&mut rest), 22, "expected TLS handshake record");
            let _record_version = take_u16(&mut rest);
            let record_len = usize::from(take_u16(&mut rest));
            handshake.extend_from_slice(take(&mut rest, record_len));
            if handshake.len() >= 4 {
                let hello_len = ((usize::from(handshake[1]) << 16)
                    | (usize::from(handshake[2]) << 8)
                    | usize::from(handshake[3]))
                    + 4;
                if handshake.len() >= hello_len {
                    break;
                }
            }
        }
        parse_client_hello_handshake(&handshake)
    }

    /// Parses key shares, supported groups, and ALPN from a reassembled
    /// `ClientHello` handshake message.
    pub fn parse_client_hello_handshake(handshake: &[u8]) -> ParsedClientHello {
        assert!(handshake.len() >= 4);
        assert_eq!(handshake[0], 1, "expected ClientHello");
        let hello_len = (usize::from(handshake[1]) << 16)
            | (usize::from(handshake[2]) << 8)
            | usize::from(handshake[3]);
        let mut hello = &handshake[4..4 + hello_len];

        let _legacy_version = take_u16(&mut hello);
        let _random = take(&mut hello, 32);
        let sid_len = usize::from(take_u8(&mut hello));
        let _session_id = take(&mut hello, sid_len);
        let cs_len = usize::from(take_u16(&mut hello));
        let _cipher_suites = take(&mut hello, cs_len);
        let comp_len = usize::from(take_u8(&mut hello));
        let _compression = take(&mut hello, comp_len);
        let exts_len = usize::from(take_u16(&mut hello));
        let mut exts = take(&mut hello, exts_len);
        assert!(hello.is_empty(), "trailing ClientHello bytes");

        let mut key_shares = Vec::new();
        let mut supported_groups = Vec::new();
        let mut alpn_protocols = Vec::new();
        while !exts.is_empty() {
            let ext_type = take_u16(&mut exts);
            let ext_len = usize::from(take_u16(&mut exts));
            let mut ext_data = take(&mut exts, ext_len);
            match ext_type {
                EXT_SUPPORTED_GROUPS => {
                    let list_len = usize::from(take_u16(&mut ext_data));
                    let mut list = take(&mut ext_data, list_len);
                    while !list.is_empty() {
                        supported_groups.push(take_u16(&mut list));
                    }
                    assert!(ext_data.is_empty());
                }
                EXT_KEY_SHARE => {
                    let shares_len = usize::from(take_u16(&mut ext_data));
                    let mut shares = take(&mut ext_data, shares_len);
                    while !shares.is_empty() {
                        let group = take_u16(&mut shares);
                        let key_len = usize::from(take_u16(&mut shares));
                        let key = take(&mut shares, key_len).to_vec();
                        key_shares.push((group, key));
                    }
                    assert!(ext_data.is_empty());
                }
                EXT_ALPN => {
                    let list_len = usize::from(take_u16(&mut ext_data));
                    let mut list = take(&mut ext_data, list_len);
                    while !list.is_empty() {
                        let proto_len = usize::from(take_u8(&mut list));
                        alpn_protocols.push(take(&mut list, proto_len).to_vec());
                    }
                    assert!(ext_data.is_empty());
                }
                _ => {}
            }
        }
        ParsedClientHello {
            key_shares,
            supported_groups,
            alpn_protocols,
        }
    }

    /// Returns `(key_share_groups, supported_groups)` from a reassembled
    /// `ClientHello` handshake message.
    pub fn parse_client_hello_groups(handshake: &[u8]) -> (Vec<u16>, Vec<u16>) {
        let parsed = parse_client_hello_handshake(handshake);
        let key_share_groups = parsed
            .key_shares
            .into_iter()
            .map(|(group, _)| group)
            .collect();
        (key_share_groups, parsed.supported_groups)
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};

    use openssl::asn1::Asn1Time;
    use openssl::bn::BigNum;
    use openssl::hash::MessageDigest;
    use openssl::pkey::PKey;
    use openssl::ssl::{SslAcceptor, SslConnector, SslMethod, SslVersion};
    use openssl::x509::extension::{
        BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAlternativeName,
    };
    use openssl::x509::{X509, X509NameBuilder};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
    use rustls::version::TLS12;
    use rustls::{ClientConnection, HandshakeKind, ServerConfig, ServerConnection};

    use super::test_support::{ParsedClientHello, parse_client_hello_records};
    use super::*;

    struct EphemeralLocalhostCert {
        openssl_cert: X509,
        openssl_key: PKey<openssl::pkey::Private>,
        cert_der: CertificateDer<'static>,
        key_der: PrivateKeyDer<'static>,
        roots: Arc<RootCertStore>,
    }

    fn ephemeral_localhost_cert() -> EphemeralLocalhostCert {
        let pkey = PKey::ec_gen("prime256v1").unwrap();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "localhost").unwrap();
        let name = name.build();

        let mut builder = X509::builder().unwrap();
        builder.set_version(2).unwrap();
        let serial = BigNum::from_u32(1).unwrap().to_asn1_integer().unwrap();
        builder.set_serial_number(&serial).unwrap();
        builder.set_subject_name(&name).unwrap();
        builder.set_issuer_name(&name).unwrap();
        builder.set_pubkey(&pkey).unwrap();
        builder
            .set_not_before(&Asn1Time::from_unix(1_577_836_800).unwrap())
            .unwrap();
        builder
            .set_not_after(&Asn1Time::days_from_now(30).unwrap())
            .unwrap();

        let ctx = builder.x509v3_context(None, None);
        let bc = BasicConstraints::new().build().unwrap();
        let ku = KeyUsage::new().digital_signature().build().unwrap();
        let eku = ExtendedKeyUsage::new().server_auth().build().unwrap();
        let san = SubjectAlternativeName::new()
            .dns("localhost")
            .ip("127.0.0.1")
            .build(&ctx)
            .unwrap();
        builder.append_extension(bc).unwrap();
        builder.append_extension(ku).unwrap();
        builder.append_extension(eku).unwrap();
        builder.append_extension(san).unwrap();
        builder.sign(&pkey, MessageDigest::sha256()).unwrap();

        let openssl_cert = builder.build();
        let cert_der = CertificateDer::from(openssl_cert.to_der().unwrap());
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            pkey.private_key_to_pkcs8().unwrap(),
        ));

        let mut roots = RootCertStore::empty();
        roots.add(cert_der.clone()).unwrap();

        EphemeralLocalhostCert {
            openssl_cert,
            openssl_key: pkey,
            cert_der,
            key_der,
            roots: Arc::new(roots),
        }
    }

    fn test_server(
        provider: Arc<CryptoProvider>,
        cert: CertificateDer<'static>,
        key: PrivateKeyDer<'static>,
    ) -> Arc<ServerConfig> {
        Arc::new(
            ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![cert], key)
                .unwrap(),
        )
    }

    fn handshake(
        client_config: Arc<ClientConfig>,
        server_config: Arc<ServerConfig>,
    ) -> ClientConnection {
        let mut client =
            ClientConnection::new(client_config, ServerName::try_from("localhost").unwrap())
                .unwrap();
        let mut server = ServerConnection::new(server_config).unwrap();
        let mut buf = Vec::new();
        while client.is_handshaking() || server.is_handshaking() {
            let mut progressed = false;
            while client.wants_write() {
                buf.clear();
                client.write_tls(&mut buf).unwrap();
                if !buf.is_empty() {
                    let mut slice = buf.as_slice();
                    while !slice.is_empty() {
                        server.read_tls(&mut slice).unwrap();
                    }
                    server.process_new_packets().unwrap();
                    progressed = true;
                }
            }
            while server.wants_write() {
                buf.clear();
                server.write_tls(&mut buf).unwrap();
                if !buf.is_empty() {
                    let mut slice = buf.as_slice();
                    while !slice.is_empty() {
                        client.read_tls(&mut slice).unwrap();
                    }
                    client.process_new_packets().unwrap();
                    progressed = true;
                }
            }
            assert!(progressed, "in-memory TLS handshake stalled");
        }

        // Verify bidirectional application data exchange.
        client.writer().write_all(b"ping").unwrap();
        buf.clear();
        while client.wants_write() {
            client.write_tls(&mut buf).unwrap();
        }
        let mut slice = buf.as_slice();
        while !slice.is_empty() {
            server.read_tls(&mut slice).unwrap();
        }
        server.process_new_packets().unwrap();
        let mut recv = [0u8; 4];
        server.reader().read_exact(&mut recv).unwrap();
        assert_eq!(&recv, b"ping");

        server.writer().write_all(b"pong").unwrap();
        buf.clear();
        while server.wants_write() {
            server.write_tls(&mut buf).unwrap();
        }
        let mut slice = buf.as_slice();
        while !slice.is_empty() {
            client.read_tls(&mut slice).unwrap();
        }
        client.process_new_packets().unwrap();
        client.reader().read_exact(&mut recv).unwrap();
        assert_eq!(&recv, b"pong");
        client
    }

    fn flush_rustls_client_hello(config: ClientConfig) -> ParsedClientHello {
        let mut conn =
            ClientConnection::new(Arc::new(config), ServerName::try_from("localhost").unwrap())
                .unwrap();
        let mut hello = Vec::new();
        conn.write_tls(&mut hello).unwrap();
        parse_client_hello_records(&hello)
    }

    #[test]
    fn client_hello_offers_x25519mlkem768_first_and_shares_classical_x25519_key() {
        for (config, expected_alpn) in [
            (websocket_client_config(), vec![]),
            (http1_client_config(), vec![b"http/1.1".to_vec()]),
            (http1_unresumed_client_config(), vec![b"http/1.1".to_vec()]),
        ] {
            let parsed = flush_rustls_client_hello(config);
            assert_eq!(parsed.alpn_protocols, expected_alpn);
            assert_eq!(
                parsed.supported_groups.first().copied(),
                Some(u16::from(NamedGroup::X25519MLKEM768))
            );
            assert_eq!(parsed.supported_groups[1], u16::from(NamedGroup::X25519));
            assert_eq!(parsed.key_shares.len(), 2);
            assert_eq!(
                parsed.key_shares[0].0,
                u16::from(NamedGroup::X25519MLKEM768)
            );
            assert_eq!(
                parsed.key_shares[0].1.len(),
                MLKEM768_ENCAP_KEY_LEN + X25519_PUB_KEY_LEN
            );
            assert_eq!(parsed.key_shares[1].0, u16::from(NamedGroup::X25519));
            assert_eq!(parsed.key_shares[1].1.len(), X25519_PUB_KEY_LEN);
            assert_eq!(
                &parsed.key_shares[0].1[MLKEM768_ENCAP_KEY_LEN..],
                parsed.key_shares[1].1.as_slice(),
                "hybrid_component must share the classical X25519 public key"
            );
        }
    }

    #[test]
    fn tls13_handshake_negotiates_x25519mlkem768_and_falls_back_in_one_rtt_to_x25519() {
        let cert = ephemeral_localhost_cert();
        let client_config = Arc::new(client_config_with_roots(Arc::clone(&cert.roots)));

        // 1. PQ-capable server negotiates X25519MLKEM768 in 1 RTT.
        let pq_server_config = test_server(
            crypto_provider(),
            cert.cert_der.clone(),
            cert.key_der.clone_key(),
        );
        let client = handshake(Arc::clone(&client_config), pq_server_config);
        assert_eq!(client.handshake_kind(), Some(HandshakeKind::Full));
        assert_eq!(
            client.negotiated_key_exchange_group().unwrap().name(),
            NamedGroup::X25519MLKEM768
        );

        // 2. Classical-only ring server falls back to X25519 without HRR (1 RTT).
        let classical_server_config = test_server(
            Arc::new(ring::default_provider()),
            cert.cert_der.clone(),
            cert.key_der.clone_key(),
        );
        let client = handshake(Arc::clone(&client_config), classical_server_config);
        assert_eq!(
            client.handshake_kind(),
            Some(HandshakeKind::Full),
            "fallback to X25519 must complete in 1 RTT without HelloRetryRequest"
        );
        assert_eq!(
            client.negotiated_key_exchange_group().unwrap().name(),
            NamedGroup::X25519
        );

        // 3. TLS 1.2-only server negotiates TLS 1.2 cleanly (`usable_for_version` skips PQ).
        let tls12_server_config = Arc::new(
            ServerConfig::builder_with_provider(Arc::new(ring::default_provider()))
                .with_protocol_versions(&[&TLS12])
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![cert.cert_der], cert.key_der)
                .unwrap(),
        );
        let client = handshake(client_config, tls12_server_config);
        assert_eq!(client.protocol_version(), Some(ProtocolVersion::TLSv1_2));
    }

    #[test]
    fn session_resumption_is_scoped_per_client_and_disabled_when_unresumed() {
        let cert = ephemeral_localhost_cert();
        let pq_server_config = test_server(crypto_provider(), cert.cert_der, cert.key_der);

        let shared_config = Arc::new(client_config_with_roots(Arc::clone(&cert.roots)));
        let c1 = handshake(Arc::clone(&shared_config), Arc::clone(&pq_server_config));
        assert_eq!(c1.handshake_kind(), Some(HandshakeKind::Full));

        let c2 = handshake(shared_config, Arc::clone(&pq_server_config));
        assert_eq!(c2.handshake_kind(), Some(HandshakeKind::Resumed));

        // A second ClientConfig must NOT reuse the first ClientConfig's session store.
        let second_config = Arc::new(client_config_with_roots(Arc::clone(&cert.roots)));
        let c3 = handshake(second_config, Arc::clone(&pq_server_config));
        assert_eq!(c3.handshake_kind(), Some(HandshakeKind::Full));

        let mut unresumed_config = client_config_with_roots(cert.roots);
        unresumed_config.resumption = http1_unresumed_client_config().resumption;
        let unresumed_config = Arc::new(unresumed_config);

        let u1 = handshake(Arc::clone(&unresumed_config), Arc::clone(&pq_server_config));
        assert_eq!(u1.handshake_kind(), Some(HandshakeKind::Full));

        let u2 = handshake(unresumed_config, pq_server_config);
        assert_eq!(u2.handshake_kind(), Some(HandshakeKind::Full));
    }

    #[test]
    fn cross_implementation_rfc10024_interop_with_openssl_x25519mlkem768() {
        let cert = ephemeral_localhost_cert();

        // Direction 1: Our rustls client <-> OpenSSL 3.6 server restricted to X25519MLKEM768.
        let mut acceptor = SslAcceptor::mozilla_modern_v5(SslMethod::tls_server()).unwrap();
        acceptor
            .set_min_proto_version(Some(SslVersion::TLS1_3))
            .unwrap();
        acceptor
            .set_max_proto_version(Some(SslVersion::TLS1_3))
            .unwrap();
        acceptor.set_groups_list("X25519MLKEM768").unwrap();
        acceptor.set_certificate(&cert.openssl_cert).unwrap();
        acceptor.set_private_key(&cert.openssl_key).unwrap();
        let acceptor = acceptor.build();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client_config = Arc::new(client_config_with_roots(Arc::clone(&cert.roots)));

        std::thread::scope(|scope| {
            let server_handle = scope.spawn(move || {
                let (tcp, _) = listener.accept().unwrap();
                let mut ssl = acceptor.accept(tcp).unwrap();
                let mut buf = [0u8; 10];
                ssl.read_exact(&mut buf).unwrap();
                assert_eq!(&buf, b"rustls->os");
                ssl.write_all(b"os->rustls").unwrap();
                ssl.flush().unwrap();
            });

            let tcp = TcpStream::connect(addr).unwrap();
            let conn =
                ClientConnection::new(client_config, ServerName::try_from("localhost").unwrap())
                    .unwrap();
            let mut stream = rustls::StreamOwned::new(conn, tcp);
            stream.write_all(b"rustls->os").unwrap();
            stream.flush().unwrap();
            let mut buf = [0u8; 10];
            stream.read_exact(&mut buf).unwrap();
            assert_eq!(&buf, b"os->rustls");
            assert_eq!(
                stream.conn.negotiated_key_exchange_group().unwrap().name(),
                NamedGroup::X25519MLKEM768
            );
            server_handle.join().unwrap();
        });

        // Direction 2: OpenSSL 3.6 client restricted to X25519MLKEM768 <-> our rustls server.
        let server_config = test_server(crypto_provider(), cert.cert_der, cert.key_der);
        let mut connector = SslConnector::builder(SslMethod::tls_client()).unwrap();
        connector
            .set_min_proto_version(Some(SslVersion::TLS1_3))
            .unwrap();
        connector
            .set_max_proto_version(Some(SslVersion::TLS1_3))
            .unwrap();
        connector.set_groups_list("X25519MLKEM768").unwrap();
        connector
            .cert_store_mut()
            .add_cert(cert.openssl_cert)
            .unwrap();
        let connector = connector.build();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        std::thread::scope(|scope| {
            let server_handle = scope.spawn(move || {
                let (tcp, _) = listener.accept().unwrap();
                let conn = ServerConnection::new(server_config).unwrap();
                let mut stream = rustls::StreamOwned::new(conn, tcp);
                let mut buf = [0u8; 10];
                stream.read_exact(&mut buf).unwrap();
                assert_eq!(&buf, b"os->rustls");
                stream.write_all(b"rustls->os").unwrap();
                stream.flush().unwrap();
                assert_eq!(
                    stream.conn.negotiated_key_exchange_group().unwrap().name(),
                    NamedGroup::X25519MLKEM768
                );
            });

            let tcp = TcpStream::connect(addr).unwrap();
            let mut ssl = connector.connect("localhost", tcp).unwrap();
            ssl.write_all(b"os->rustls").unwrap();
            ssl.flush().unwrap();
            let mut buf = [0u8; 10];
            ssl.read_exact(&mut buf).unwrap();
            assert_eq!(&buf, b"rustls->os");
            server_handle.join().unwrap();
        });
    }

    #[test]
    fn x25519mlkem768_rejects_malformed_key_shares_with_invalid_key_share() {
        let valid_client = X25519MLKEM768.start().unwrap();
        let valid_client_share = valid_client.pub_key().to_vec();
        let valid_server = X25519MLKEM768
            .start_and_complete(&valid_client_share)
            .unwrap();

        // Malformed client shares (`start_and_complete`).
        let mut invalid_modulus_client = valid_client_share.clone();
        invalid_modulus_client[0] = 0xFF;
        invalid_modulus_client[1] = 0xFF;

        let mut zero_x25519_client = valid_client_share.clone();
        zero_x25519_client[MLKEM768_ENCAP_KEY_LEN..].fill(0);

        for bad_client_share in [
            vec![],
            vec![0u8; X25519_PUB_KEY_LEN],
            vec![0u8; MLKEM768_ENCAP_KEY_LEN + X25519_PUB_KEY_LEN - 1],
            vec![0u8; MLKEM768_ENCAP_KEY_LEN + X25519_PUB_KEY_LEN + 1],
            invalid_modulus_client,
            zero_x25519_client,
        ] {
            let Err(err) = X25519MLKEM768.start_and_complete(&bad_client_share) else {
                panic!("malformed client share must fail");
            };
            assert_eq!(err, INVALID_KEY_SHARE);
        }

        // Malformed server shares (`complete`).
        let mut zero_x25519_server = valid_server.pub_key.clone();
        zero_x25519_server[MLKEM768_CIPHERTEXT_LEN..].fill(0);

        for bad_server_share in [
            vec![],
            vec![0u8; X25519_PUB_KEY_LEN],
            vec![0u8; MLKEM768_CIPHERTEXT_LEN + X25519_PUB_KEY_LEN - 1],
            vec![0u8; MLKEM768_CIPHERTEXT_LEN + X25519_PUB_KEY_LEN + 1],
            zero_x25519_server,
        ] {
            let active = X25519MLKEM768.start().unwrap();
            let Err(err) = active.complete(&bad_server_share) else {
                panic!("malformed server share must fail");
            };
            assert_eq!(err, INVALID_KEY_SHARE);
        }
    }

    #[test]
    fn mlkem768_matches_fips203_kat_and_implicit_rejection() {
        use sha2::{Digest as _, Sha256};

        // Independent FIPS 203 ML-KEM-768 KAT (64-byte d||z seed from
        // draft-ietf-hpke-pq / OpenMLS cross-provider KATs; ek digest, ct
        // digest, shared secret, and implicit-rejection secret independently
        // verified against OpenSSL 4.1.1 ML-KEM-768 and SHAKE256(z || ct')).
        let seed: [u8; MLKEM768_KEYGEN_SEED_LEN] = hex::decode(
            "80008d036609972cf761d7e2d3b831e48d3e941cda94fbf9bae09bca87373f9b\
             b7411f58fd3324ba1d0daa5a7b42768c5b53e1df29c28d4f5428a8233a905089",
        )
        .unwrap()
        .try_into()
        .unwrap();
        let dk = DecapsulationKey::from_seed(seed.into());
        let ek_bytes = dk.encapsulation_key().to_bytes();
        assert_eq!(ek_bytes.len(), MLKEM768_ENCAP_KEY_LEN);
        assert_eq!(
            hex::encode(Sha256::digest(ek_bytes.as_slice())),
            "80aabb142999e683475598517f3bca6b9b8c8f01109ec8f861b450d2a8b9148d"
        );

        // Deterministic encapsulate + decapsulate KAT and FIPS 203 implicit rejection.
        let ek = EncapsulationKey::new(&ek_bytes).unwrap();
        let m = [0x42u8; MLKEM768_ENCAPS_SEED_LEN];
        let (ct, ss_enc) = ek.encapsulate_deterministic(&m.into());
        assert_eq!(ct.len(), MLKEM768_CIPHERTEXT_LEN);
        assert_eq!(
            hex::encode(Sha256::digest(ct.as_slice())),
            "12bae651e41e6ff3010dcbb63f09c389a8e7b5b995c04a2184c77a5087f7659a"
        );
        assert_eq!(
            hex::encode(ss_enc.as_slice()),
            "6494c7608e8fd159acbd3abd92fba818543fbf9ea2c6a3ad935d351da5ef739e"
        );
        let ss_dec = dk.decapsulate(&ct);
        assert_eq!(ss_enc, ss_dec);

        let mut tampered_ct = ct;
        tampered_ct[0] ^= 0x01;
        let ss_rejected = dk.decapsulate(&tampered_ct);
        assert_eq!(
            hex::encode(ss_rejected.as_slice()),
            "0ab1ca01239fdf9ea779cb7bd32da2063f9136a640af423ecba2c5dd48915e98"
        );
    }
}
