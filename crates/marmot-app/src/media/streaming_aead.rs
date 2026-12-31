//! Streaming RFC 8439 ChaCha20-Poly1305 AEAD over RustCrypto `chacha20` +
//! `poly1305`.
//!
//! Produces and verifies the exact single-message RFC 8439 wire format used
//! for Blossom media uploads and downloads without buffering the whole payload
//! in memory and without linking OpenSSL.

use chacha20::ChaCha20;
use chacha20::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
use poly1305::Poly1305;
use poly1305::universal_hash::{KeyInit, UniversalHash};
use zeroize::Zeroizing;

/// ChaCha20 block size in bytes (RFC 8439 Section 2.3).
const CHACHA20_BLOCK_BYTES: u64 = 64;

/// Poly1305 block and tag size in bytes (RFC 8439 Section 2.5).
const POLY1305_BLOCK_BYTES: usize = 16;

/// Maximum plaintext/ciphertext bytes encodable by a single RFC 8439
/// ChaCha20-Poly1305 message (block counter starts at 1, max `u32::MAX` blocks
/// total, so at most `u32::MAX - 1` message blocks = 274,877,906,816 bytes).
const MAX_MESSAGE_BYTES: u64 = ((u32::MAX as u64) - 1) * CHACHA20_BLOCK_BYTES;

/// Failure returned by [`StreamingChaCha20Poly1305`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StreamAeadError {
    /// Total message length exceeded the RFC 8439 32-bit block counter bound.
    CounterOverflow,
    /// Trailing 16-byte Poly1305 authentication tag did not match.
    AuthenticationFailed,
}

/// Incremental RFC 8439 ChaCha20-Poly1305 encryptor or decryptor.
///
/// Both `ChaCha20` and `Poly1305` are compiled with their `zeroize` features
/// enabled, and the one-time Poly1305 key and partial-block accumulator are
/// wrapped in [`Zeroizing`].
pub(crate) struct StreamingChaCha20Poly1305 {
    cipher: ChaCha20,
    mac: Poly1305,
    aad_len: u64,
    ciphertext_len: u64,
    mac_tail: Zeroizing<[u8; POLY1305_BLOCK_BYTES]>,
    mac_tail_len: usize,
}

impl StreamingChaCha20Poly1305 {
    /// Initializes an RFC 8439 ChaCha20-Poly1305 stream for `(key, nonce, aad)`.
    pub(crate) fn new(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8]) -> Self {
        let mut cipher = ChaCha20::new(key.into(), nonce.into());

        // RFC 8439 Section 2.6: derive one-time Poly1305 key from block 0.
        let mut otk = Zeroizing::new([0u8; 32]);
        cipher.apply_keystream(otk.as_mut());
        let mut mac = Poly1305::new((&*otk).into());
        drop(otk);

        // RFC 8439 Section 2.8: encryption/decryption starts at counter = 1.
        cipher.seek(CHACHA20_BLOCK_BYTES);

        // Authenticate AAD padded with zero bytes to a 16-byte boundary.
        mac.update_padded(aad);

        Self {
            cipher,
            mac,
            aad_len: aad.len() as u64,
            ciphertext_len: 0,
            mac_tail: Zeroizing::new([0u8; POLY1305_BLOCK_BYTES]),
            mac_tail_len: 0,
        }
    }

    /// Encrypts `buf` in place and feeds the resulting ciphertext into Poly1305.
    pub(crate) fn encrypt_in_place(&mut self, buf: &mut [u8]) -> Result<(), StreamAeadError> {
        self.advance_ciphertext_len(buf.len())?;
        self.cipher.apply_keystream(buf);
        self.update_mac_stream(buf);
        Ok(())
    }

    /// Feeds ciphertext `buf` into Poly1305 and decrypts `buf` in place.
    ///
    /// Callers MUST verify the tag via [`Self::finalize_decrypt`] before
    /// trusting or publishing any decrypted bytes.
    pub(crate) fn decrypt_in_place(&mut self, buf: &mut [u8]) -> Result<(), StreamAeadError> {
        self.advance_ciphertext_len(buf.len())?;
        self.update_mac_stream(buf);
        self.cipher.apply_keystream(buf);
        Ok(())
    }

    /// Finishes encryption and returns the 16-byte Poly1305 authentication tag.
    pub(crate) fn finalize_encrypt(mut self) -> [u8; POLY1305_BLOCK_BYTES] {
        self.finish_mac_padding_and_lengths();
        self.mac.finalize().into()
    }

    /// Finishes decryption and verifies `expected_tag` in constant time.
    pub(crate) fn finalize_decrypt(
        mut self,
        expected_tag: &[u8; POLY1305_BLOCK_BYTES],
    ) -> Result<(), StreamAeadError> {
        self.finish_mac_padding_and_lengths();
        self.mac
            .verify(expected_tag.into())
            .map_err(|_| StreamAeadError::AuthenticationFailed)
    }

    fn advance_ciphertext_len(&mut self, chunk_len: usize) -> Result<(), StreamAeadError> {
        let next = self
            .ciphertext_len
            .checked_add(chunk_len as u64)
            .ok_or(StreamAeadError::CounterOverflow)?;
        if next > MAX_MESSAGE_BYTES {
            return Err(StreamAeadError::CounterOverflow);
        }
        self.ciphertext_len = next;
        Ok(())
    }

    fn update_mac_stream(&mut self, mut data: &[u8]) {
        if data.is_empty() {
            return;
        }
        if self.mac_tail_len > 0 {
            let need = POLY1305_BLOCK_BYTES - self.mac_tail_len;
            let take = need.min(data.len());
            self.mac_tail[self.mac_tail_len..self.mac_tail_len + take]
                .copy_from_slice(&data[..take]);
            self.mac_tail_len += take;
            data = &data[take..];
            if self.mac_tail_len == POLY1305_BLOCK_BYTES {
                let block = (*self.mac_tail).into();
                self.mac.update(&[block]);
                self.mac_tail_len = 0;
            }
        }
        let (chunks, rem) = data.as_chunks::<POLY1305_BLOCK_BYTES>();
        for &chunk in chunks {
            self.mac.update(&[chunk.into()]);
        }
        if !rem.is_empty() {
            self.mac_tail[..rem.len()].copy_from_slice(rem);
            self.mac_tail_len = rem.len();
        }
    }

    fn finish_mac_padding_and_lengths(&mut self) {
        if self.mac_tail_len > 0 {
            self.mac_tail[self.mac_tail_len..].fill(0);
            let block = (*self.mac_tail).into();
            self.mac.update(&[block]);
            self.mac_tail_len = 0;
        }
        let mut lengths = [0u8; POLY1305_BLOCK_BYTES];
        lengths[..8].copy_from_slice(&self.aad_len.to_le_bytes());
        lengths[8..].copy_from_slice(&self.ciphertext_len.to_le_bytes());
        self.mac.update(&[lengths.into()]);
    }
}

#[cfg(test)]
mod tests {
    use chacha20poly1305::aead::AeadInOut;
    use chacha20poly1305::{ChaCha20Poly1305, KeyInit};
    use sha2::{Digest, Sha256};

    use super::*;

    fn pattern_bytes(len: usize) -> Vec<u8> {
        (0..len)
            .map(|i| ((i.wrapping_mul(131).wrapping_add(17)) & 0xff) as u8)
            .collect()
    }

    fn seal_chunked(
        key: &[u8; 32],
        nonce: &[u8; 12],
        aad: &[u8],
        plaintext: &[u8],
        chunk_size: usize,
    ) -> (Vec<u8>, [u8; 16]) {
        let mut stream = StreamingChaCha20Poly1305::new(key, nonce, aad);
        let mut out = plaintext.to_vec();
        for chunk in out.chunks_mut(chunk_size.max(1)) {
            stream.encrypt_in_place(chunk).unwrap();
        }
        let tag = stream.finalize_encrypt();
        (out, tag)
    }

    fn open_chunked(
        key: &[u8; 32],
        nonce: &[u8; 12],
        aad: &[u8],
        ciphertext: &[u8],
        tag: &[u8; 16],
        chunk_size: usize,
    ) -> Result<Vec<u8>, StreamAeadError> {
        let mut stream = StreamingChaCha20Poly1305::new(key, nonce, aad);
        let mut out = ciphertext.to_vec();
        for chunk in out.chunks_mut(chunk_size.max(1)) {
            stream.decrypt_in_place(chunk)?;
        }
        stream.finalize_decrypt(tag)?;
        Ok(out)
    }

    /// RFC 8439 Section 2.8.2 canonical ChaCha20-Poly1305 AEAD test vector.
    #[test]
    fn matches_rfc8439_section_2_8_2_kat() {
        let key: [u8; 32] =
            hex::decode("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
                .unwrap()
                .try_into()
                .unwrap();
        let nonce: [u8; 12] = hex::decode("070000004041424344454647")
            .unwrap()
            .try_into()
            .unwrap();
        let aad = hex::decode("50515253c0c1c2c3c4c5c6c7").unwrap();
        let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let expected_ct = hex::decode(
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6\
             3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36\
             92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc\
             3ff4def08e4b7a9de576d26586cec64b6116",
        )
        .unwrap();
        let expected_tag: [u8; 16] = hex::decode("1ae10b594f09e26a7e902ecbd0600691")
            .unwrap()
            .try_into()
            .unwrap();

        for chunk_size in [1, 3, 7, 15, 16, 17, 63, 64, 65, 1024] {
            let (ct, tag) = seal_chunked(&key, &nonce, &aad, plaintext, chunk_size);
            assert_eq!(ct, expected_ct, "chunk_size={chunk_size}");
            assert_eq!(tag, expected_tag, "chunk_size={chunk_size}");

            let pt = open_chunked(&key, &nonce, &aad, &ct, &tag, chunk_size).unwrap();
            assert_eq!(pt, plaintext, "decrypt chunk_size={chunk_size}");
        }
    }

    /// RFC 8439 Appendix A.5 AEAD test vector.
    #[test]
    fn matches_rfc8439_appendix_a_5_kat() {
        let key: [u8; 32] =
            hex::decode("1c9240a5eb55d38af333888604f6b5f0473917c1402b80099dca5cbc207075c0")
                .unwrap()
                .try_into()
                .unwrap();
        let nonce: [u8; 12] = hex::decode("000000000102030405060708")
            .unwrap()
            .try_into()
            .unwrap();
        let aad = hex::decode("f33388860000000000004e91").unwrap();
        let plaintext = hex::decode(
            "496e7465726e65742d4472616674732061726520647261667420646f63756d65\
             6e74732076616c696420666f722061206d6178696d756d206f6620736978206d\
             6f6e74687320616e64206d617920626520757064617465642c207265706c6163\
             65642c206f72206f62736f6c65746564206279206f7468657220646f63756d65\
             6e747320617420616e792074696d652e20497420697320696e617070726f7072\
             6961746520746f2075736520496e7465726e65742d4472616674732061732072\
             65666572656e6365206d6174657269616c206f7220746f206369746520746865\
             6d206f74686572207468616e206173202fe2809c776f726b20696e2070726f67\
             726573732e2fe2809d",
        )
        .unwrap();
        let expected_ct = hex::decode(
            "64a0861575861af460f062c79be643bd5e805cfd345cf389f108670ac76c8cb2\
             4c6cfc18755d43eea09ee94e382d26b0bdb7b73c321b0100d4f03b7f355894cf\
             332f830e710b97ce98c8a84abd0b948114ad176e008d33bd60f982b1ff37c855\
             9797a06ef4f0ef61c186324e2b3506383606907b6a7c02b0f9f6157b53c867e4\
             b9166c767b804d46a59b5216cde7a4e99040c5a40433225ee282a1b0a06c523e\
             af4534d7f83fa1155b0047718cbc546a0d072b04b3564eea1b422273f548271a\
             0bb2316053fa76991955ebd63159434ecebb4e466dae5a1073a6727627097a10\
             49e617d91d361094fa68f0ff77987130305beaba2eda04df997b714d6c6f2c29\
             a6ad5cb4022b02709b",
        )
        .unwrap();
        let expected_tag: [u8; 16] = hex::decode("eead9d67890cbb22392336fea1851f38")
            .unwrap()
            .try_into()
            .unwrap();

        let (ct, tag) = seal_chunked(&key, &nonce, &aad, &plaintext, 19);
        assert_eq!(ct, expected_ct);
        assert_eq!(tag, expected_tag);
        let pt = open_chunked(&key, &nonce, &aad, &ct, &tag, 23).unwrap();
        assert_eq!(pt, plaintext);
    }

    /// Cross-implementation golden vectors captured from the prior OpenSSL
    /// `Crypter::new(Cipher::chacha20_poly1305(), ...)` path across 12
    /// lengths (0..200_000) and 5 AADs (empty, unaligned, 16B-aligned, MIP-04).
    #[test]
    fn matches_golden_openssl_crypter_vectors_and_one_shot_aead() {
        let key = [0x53u8; 32];
        let nonce = [0x71u8; 12];
        let vectors: &[(usize, &str, &str, &str)] = &[
            // Empty AAD
            (
                0,
                "",
                "6ecc5a9156cba8158b13615790a69cea60e047389462e4ac84ce067427828e28",
                "59fcf45f339bf84e97846a61b8259ded",
            ),
            (
                1,
                "",
                "cef562c96696a56b35d0bd5c9c373854cec541df6d13b86a97b215bf90db2a73",
                "7fb963859471aead1dfc62300454d6a6",
            ),
            (
                15,
                "",
                "3d045ea7b625bb4c605b046147c5f6c4dd2596e569140e28e7b750a9e62f5841",
                "d83c2397b05ecb22db53ffebcd3a04fe",
            ),
            (
                16,
                "",
                "c20bca18f35d19950496d6e44d20026f8e7734099350cd17d5a8f27dba1248ca",
                "d6fe0ea5f3ec7335dca31afa81b1bf00",
            ),
            (
                17,
                "",
                "ca36313fa12b0e09d3e6b43fb6b52f02680ad7f214780591053da5af8b37ae65",
                "c2107e077165a721fffe7fb9c3a23ff4",
            ),
            (
                63,
                "",
                "cc260f3de80c101781014f87a5197afc0fe527137c2555049cd6f5c0a1b1d499",
                "35bad598ec7137704ef5e461239e2750",
            ),
            (
                64,
                "",
                "5caf30382a7979e9ffb9c2cf1fe8c33a78b7457d44b06895c9e7116c14447b4d",
                "ca764e8caceb99a7275df5f0c0d2456d",
            ),
            (
                65,
                "",
                "1a250cbcfee60c503b691eafd7f2d43d3398f638d8726a8634c9b2ca339b7985",
                "73efda0464acbef9c7fec91a4b2911dc",
            ),
            (
                65_535,
                "",
                "0063ad4e5d4f8b393134b11c67a7fb3149130f278739c5922e67ff08dfec5cff",
                "def3cee56ed34459aef276e0f9784d0c",
            ),
            (
                65_536,
                "",
                "8d99d402c6fa87d1763d496be61703b9bc6cdf02f65de25d61d7b7de0b641d05",
                "fe93b2807ed7fb515ec4273bc913d24c",
            ),
            (
                65_537,
                "",
                "3ab1ea279af0840debf7b31069766cd88f26d781a735cde7846444ecb43dd81a",
                "95af24d0d0c3f6d677ba8404fe7e40fd",
            ),
            (
                200_000,
                "",
                "89afac860fc96730991f620ed3b383244ec55d423bce7ffe2322a651e638b179",
                "176283e5853ad32d44fa2867cf9ea40a",
            ),
            // Unaligned short AAD ("short")
            (
                0,
                "73686f7274",
                "b72192143c53d58af69b9839ba1d1bda777984d9bf5b39bc0d7007dd02f63c2e",
                "4170c8e06f7a307dfacfb1eea4f06579",
            ),
            (
                17,
                "73686f7274",
                "07fa8474d20c7f611a6904ce86ee0baee3529490a1134228d8eceffc85127fbd",
                "28f15ade74a148e8b9f71f2e3818cc1b",
            ),
            (
                65_536,
                "73686f7274",
                "6fcf908df66ba6e186f32c496402d7ce91d7ab113d2040bd9f84e0508c0a9d12",
                "7019d7b964151ab6881b93b91345896d",
            ),
            (
                200_000,
                "73686f7274",
                "c8709e6299f6f8c6e8746e32c7d40570070daf5c852617b85797c5144ced4890",
                "cb8d619d787bf6a6764f52fbd6fb58e3",
            ),
            // 17-byte AAD ("0123456789abcdef!")
            (
                63,
                "3031323334353637383961626364656621",
                "a0f83d31026ad099509c7a490951a892c3d426bfe97ed6ad5e1bb3c3e0f6b23c",
                "890a371d451b7c5473be51a77d37249d",
            ),
            (
                64,
                "3031323334353637383961626364656621",
                "ea5b1c8f5ac9e4f5feb3a2379de5005a5ea6acfcddd37ddccbabf56ab8f71391",
                "1ec7af100595de8b4c2662361b6c42ba",
            ),
            (
                65,
                "3031323334353637383961626364656621",
                "d317236f06b37c35d907b6204ca18b432017e58a145a4bc5de0773195f675e71",
                "72c64563b08dcde6421f05c108ef6e1b",
            ),
            (
                65_535,
                "3031323334353637383961626364656621",
                "6e6bfca14b2f750e17adeee4b2d691219e478bee3a2d023ca291ae5e74e04d18",
                "0f47d5b63d115321f50cafe69a69214a",
            ),
            (
                65_536,
                "3031323334353637383961626364656621",
                "adffcbfdfadc50ba9c7133caeb971996abe1358291e909ae2a70103656d2fe7a",
                "34e7b8514d150a1aa5de5f416a04a68a",
            ),
            (
                65_537,
                "3031323334353637383961626364656621",
                "77257a22f9163d163cc2ddf4e07e37ae062e7a1d9a3eb7c9a1b640dc7e3f1a98",
                "80b27c534dab876f21342aa38ef8c23d",
            ),
            (
                200_000,
                "3031323334353637383961626364656621",
                "fcd2273c63755d1dbf4905fbdfae8137c8cd594a43a1b51d9c6f61dfba4fd7f1",
                "5ec2c921dc9aefa79f6650bc47af0f49",
            ),
            // Realistic MIP-04 AAD ("mip04-v2|sha256|image/jpeg|photo.jpg")
            (
                0,
                "6d697030342d76327c7368613235367c696d6167652f6a7065677c70686f746f2e6a7067",
                "d834ba2230688c4d0de9896eb000d17b53a7ab3305ef2c6de43a2077e10f9d5c",
                "288ea5607f999973e838f515914d615f",
            ),
            (
                1,
                "6d697030342d76327c7368613235367c696d6167652f6a7065677c70686f746f2e6a7067",
                "23141e6b467ccac30d7903daeee6a08eae6b3548c49508fe1849ef66244f0192",
                "db89aa6c8805c240d51343bba7c60dac",
            ),
            (
                15,
                "6d697030342d76327c7368613235367c696d6167652f6a7065677c70686f746f2e6a7067",
                "6f11ff3c31fa9e1783a2444c5ae367145bb7dfaa79fe1477d91191699531141a",
                "340d6a7ea4f2deb5926bdf7671ad3b03",
            ),
            (
                16,
                "6d697030342d76327c7368613235367c696d6167652f6a7065677c70686f746f2e6a7067",
                "b3932f8136b0b3d66901099a2e589979298a28ca86071e57364364eb458d2819",
                "32cf558ce78087c893bbfa842524f705",
            ),
            (
                17,
                "6d697030342d76327c7368613235367c696d6167652f6a7065677c70686f746f2e6a7067",
                "deb9edfd0de019a8c0ad192d52c852902f9dfd7c43c89cb0389d0b7249a7eb1d",
                "9741fc352c0c722d8e781f0f4839125e",
            ),
            (
                63,
                "6d697030342d76327c7368613235367c696d6167652f6a7065677c70686f746f2e6a7067",
                "ac2e50d753636129b2d228185867565e137f563958f8f29ee0a3503c2baf60cf",
                "2742be190d27b171f8d26e3cfc4b2c37",
            ),
            (
                64,
                "6d697030342d76327c7368613235367c696d6167652f6a7065677c70686f746f2e6a7067",
                "1b0fc3f15aa55f7f816c27ef5c53ccc1ebb1282ac410b590b5523d09354e61f3",
                "b7fe360dcda013a9d13a7fcb99804a54",
            ),
            (
                65,
                "6d697030342d76327c7368613235367c696d6167652f6a7065677c70686f746f2e6a7067",
                "44dbf65cb029915d72ef996004c34aab7aba2274980818f6702ed61e6ef525c0",
                "77bb271896792ade334c8fe0177d962e",
            ),
            (
                65_535,
                "6d697030342d76327c7368613235367c696d6167652f6a7065677c70686f746f2e6a7067",
                "9f0b159047e7e4cc26494060a57f2fda4763d8edcd0f54e07f359b11ea707e40",
                "518405c6923eca55a9beb56b304ea2b6",
            ),
            (
                65_536,
                "6d697030342d76327c7368613235367c696d6167652f6a7065677c70686f746f2e6a7067",
                "4684bee781f6741e0f4b62c5fd14a4cd87f6851753d9ba15818898a555bdbd13",
                "7624e960a242814e599066c6ffe826f7",
            ),
            (
                65_537,
                "6d697030342d76327c7368613235367c696d6167652f6a7065677c70686f746f2e6a7067",
                "0656380d8b5f9c888d07ad7e053f8accac49cc42a553b829e2a175faaf1a1478",
                "4850ba0dab1845cf65de2f48d6f19411",
            ),
            (
                200_000,
                "6d697030342d76327c7368613235367c696d6167652f6a7065677c70686f746f2e6a7067",
                "339cd4e743cfe060aef05c908950ebec4214e4fd8d38fbe84c50b1fc6797c0c5",
                "e0cb1ff4f9a356b1d937742f3871d071",
            ),
        ];

        let one_shot = ChaCha20Poly1305::new((&key).into());
        for &(len, aad_hex, expected_sha256, expected_tag_hex) in vectors {
            let aad = hex::decode(aad_hex).unwrap();
            let pt = pattern_bytes(len);

            // Odd chunk size exercises partial 16-byte MAC block accumulation across boundaries.
            let (ct, tag) = seal_chunked(&key, &nonce, &aad, &pt, 10_007);
            let mut combined = ct.clone();
            combined.extend_from_slice(&tag);
            assert_eq!(
                hex::encode(tag),
                expected_tag_hex,
                "len={len} aad={aad_hex}"
            );
            assert_eq!(
                hex::encode(Sha256::digest(&combined)),
                expected_sha256,
                "len={len} aad={aad_hex}"
            );

            // Also cross-check against one-shot chacha20poly1305::ChaCha20Poly1305.
            let mut one_shot_buf = pt.clone();
            let one_shot_tag = one_shot
                .encrypt_inout_detached((&nonce).into(), &aad, one_shot_buf.as_mut_slice().into())
                .unwrap();
            assert_eq!(ct, one_shot_buf, "one-shot ct mismatch len={len}");
            assert_eq!(
                tag.as_slice(),
                one_shot_tag.as_slice(),
                "one-shot tag mismatch len={len}"
            );

            // Decrypt with another odd chunk size.
            let decrypted = open_chunked(&key, &nonce, &aad, &ct, &tag, 7_919).unwrap();
            assert_eq!(decrypted, pt, "decrypt mismatch len={len}");
        }
    }

    #[test]
    fn rejects_tampered_ciphertext_tag_aad_key_nonce_and_counter_overflow() {
        let key = [0x11u8; 32];
        let nonce = [0x22u8; 12];
        let aad = b"mip04-v2|test";
        let pt = pattern_bytes(4_097);
        let (ct, tag) = seal_chunked(&key, &nonce, aad, &pt, 137);

        // Tampered tag
        let mut bad_tag = tag;
        bad_tag[0] ^= 0x01;
        assert_eq!(
            open_chunked(&key, &nonce, aad, &ct, &bad_tag, 137),
            Err(StreamAeadError::AuthenticationFailed)
        );

        // Tampered ciphertext (first, middle, last byte)
        for pos in [0, ct.len() / 2, ct.len() - 1] {
            let mut bad_ct = ct.clone();
            bad_ct[pos] ^= 0x80;
            assert_eq!(
                open_chunked(&key, &nonce, aad, &bad_ct, &tag, 137),
                Err(StreamAeadError::AuthenticationFailed)
            );
        }

        // Wrong AAD, wrong key, wrong nonce, truncated ciphertext
        assert_eq!(
            open_chunked(&key, &nonce, b"mip04-v2|other", &ct, &tag, 137),
            Err(StreamAeadError::AuthenticationFailed)
        );
        let mut wrong_key = key;
        wrong_key[31] ^= 0x01;
        assert_eq!(
            open_chunked(&wrong_key, &nonce, aad, &ct, &tag, 137),
            Err(StreamAeadError::AuthenticationFailed)
        );
        let mut wrong_nonce = nonce;
        wrong_nonce[11] ^= 0x01;
        assert_eq!(
            open_chunked(&key, &wrong_nonce, aad, &ct, &tag, 137),
            Err(StreamAeadError::AuthenticationFailed)
        );
        assert_eq!(
            open_chunked(&key, &nonce, aad, &ct[..ct.len() - 1], &tag, 137),
            Err(StreamAeadError::AuthenticationFailed)
        );

        // Counter overflow guard
        let mut stream = StreamingChaCha20Poly1305::new(&key, &nonce, aad);
        stream.ciphertext_len = MAX_MESSAGE_BYTES;
        let mut one = [0u8; 1];
        assert_eq!(
            stream.encrypt_in_place(&mut one),
            Err(StreamAeadError::CounterOverflow)
        );
        assert_eq!(
            stream.decrypt_in_place(&mut one),
            Err(StreamAeadError::CounterOverflow)
        );
    }
}
