use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hkdf::Hkdf;
use rand::rngs::OsRng;
use rand::RngCore;
use relay0_protocol::{
    ChannelPlaintext, DmPlaintext, FileTarget, PeerId, RoomTag, WirePacket,
    CAPABILITY_CHANNELS_V1, CAPABILITY_E2EE_V1, CAPABILITY_FILES_V1, CAPABILITY_TYPING,
    PROTOCOL_VERSION,
};
use sha2::{Digest, Sha256};
use thiserror::Error;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};

const DOMAIN_HELLO: &[u8] = b"relay0-hello-v1";
const DOMAIN_NEARBY: &[u8] = b"relay0-nearby-v2";
const DOMAIN_ACK: &[u8] = b"relay0-ack-v1";
const DOMAIN_DM_KEY: &[u8] = b"relay0-dm-key-v1";
const DOMAIN_DM_AAD: &[u8] = b"relay0-dm-aad-v1";
const DOMAIN_SAFETY: &[u8] = b"relay0-safety-v1";

const DOMAIN_ROOM_SALT: &[u8] = b"relay0-room-salt-v1";
const DOMAIN_ROOM_TAG: &[u8] = b"relay0-room-tag-v1";
const DOMAIN_ROOM_KEY: &[u8] = b"relay0-room-key-v1";
const DOMAIN_CHAN_AAD: &[u8] = b"relay0-chan-aad-v1";
const DOMAIN_CHAN_SIG: &[u8] = b"relay0-chan-sig-v1";

const DOMAIN_FILE_KEY: &[u8] = b"relay0-file-key-v1";
const DOMAIN_FILE_NAME_AAD: &[u8] = b"relay0-fname-aad-v1";
const DOMAIN_FILE_OFFER_SIG: &[u8] = b"relay0-foffer-sig-v1";
const DOMAIN_FILE_DECISION_SIG: &[u8] = b"relay0-fdecision-sig-v1";
const DOMAIN_FILE_CHUNK_AAD: &[u8] = b"relay0-fchunk-aad-v1";

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("invalid public key bytes")]
    InvalidPublicKey,
    #[error("invalid signature bytes")]
    InvalidSignature,
    #[error("signature verification failed")]
    VerificationFailed,
    #[error("sender peer id does not match public key")]
    PeerIdMismatch,
    #[error("packet was not addressed to this peer")]
    WrongRecipient,
    #[error("unexpected packet variant")]
    UnexpectedPacket,
    #[error("AEAD encryption/decryption failed")]
    AeadError,
    #[error("key derivation failed")]
    KdfError,
    #[error("missing required key for decryption")]
    MissingKey,
    #[error("invalid UTF-8 filename")]
    InvalidUtf8,
    #[error("serialization error: {0}")]
    Serialization(#[from] postcard::Error),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedHello {
    pub peer_id: PeerId,
    pub ed25519_pubkey: [u8; 32],
    pub x25519_pubkey: [u8; 32],
    pub nickname: String,
    pub protocol_version: u8,
    pub capabilities: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelSecrets {
    pub normalized_name: String,
    pub room_tag: RoomTag,
    pub room_key: [u8; 32],
}

pub enum FileOfferSpec<'a> {
    Nearby,
    Direct {
        recipient_id: PeerId,
        recipient_x25519_pubkey: &'a [u8; 32],
    },
    Channel {
        room_tag: RoomTag,
        room_key: &'a [u8; 32],
    },
}

/// Normalize a channel name (trim whitespace, strip leading `#`, lowercase).
pub fn normalize_channel_name(raw: &str) -> String {
    raw.trim().trim_start_matches('#').trim().to_ascii_lowercase()
}

/// Derive an opaque 16-byte `RoomTag` and 32-byte `room_key` from `(room_name, passphrase)`
/// using Argon2id + HKDF-SHA256. Outsiders sniffing BLE see only `RoomTag`, never the name or passphrase.
pub fn derive_channel_secrets(room_name: &str, passphrase: &str) -> Result<ChannelSecrets, CryptoError> {
    let normalized = normalize_channel_name(room_name);
    let mut salt_hasher = Sha256::new();
    salt_hasher.update(DOMAIN_ROOM_SALT);
    salt_hasher.update(normalized.as_bytes());
    let salt = salt_hasher.finalize();

    // 16 MiB, 2 iterations, 1 lane — ~15-30ms on desktop, strong against offline brute-force.
    let params = Params::new(16 * 1024, 2, 1, Some(32)).map_err(|_| CryptoError::KdfError)?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut master = [0u8; 32];
    argon
        .hash_password_into(passphrase.as_bytes(), &salt, &mut master)
        .map_err(|_| CryptoError::KdfError)?;

    let hk = Hkdf::<Sha256>::new(Some(&salt), &master);
    let mut tag_bytes = [0u8; 16];
    let mut key_bytes = [0u8; 32];
    hk.expand(DOMAIN_ROOM_TAG, &mut tag_bytes)
        .map_err(|_| CryptoError::KdfError)?;
    hk.expand(DOMAIN_ROOM_KEY, &mut key_bytes)
        .map_err(|_| CryptoError::KdfError)?;

    Ok(ChannelSecrets {
        normalized_name: normalized,
        room_tag: RoomTag(tag_bytes),
        room_key: key_bytes,
    })
}

pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Persistent local cryptographic identity for a Relay0 user.
#[derive(Clone)]
pub struct LocalIdentity {
    ed25519_seed: [u8; 32],
    x25519_bytes: [u8; 32],
}

impl LocalIdentity {
    pub fn generate() -> Self {
        let mut ed_seed = [0u8; 32];
        let mut x_bytes = [0u8; 32];
        OsRng.fill_bytes(&mut ed_seed);
        OsRng.fill_bytes(&mut x_bytes);
        Self {
            ed25519_seed: ed_seed,
            x25519_bytes: x_bytes,
        }
    }

    pub fn from_secret_bytes(ed25519_seed: [u8; 32], x25519_bytes: [u8; 32]) -> Self {
        Self {
            ed25519_seed,
            x25519_bytes,
        }
    }

    pub fn ed25519_secret_bytes(&self) -> [u8; 32] {
        self.ed25519_seed
    }

    pub fn x25519_secret_bytes(&self) -> [u8; 32] {
        self.x25519_bytes
    }

    fn signing_key(&self) -> SigningKey {
        SigningKey::from_bytes(&self.ed25519_seed)
    }

    fn x25519_secret(&self) -> StaticSecret {
        StaticSecret::from(self.x25519_bytes)
    }

    pub fn ed25519_public_bytes(&self) -> [u8; 32] {
        self.signing_key().verifying_key().to_bytes()
    }

    pub fn x25519_public_bytes(&self) -> [u8; 32] {
        let secret = self.x25519_secret();
        X25519PublicKey::from(&secret).to_bytes()
    }

    pub fn peer_id(&self) -> PeerId {
        PeerId::from_ed25519_pubkey(&self.ed25519_public_bytes())
    }

    /// Build a signed Hello packet announcing our identity, static X25519 key, and nickname.
    pub fn create_hello(&self, nickname: &str) -> WirePacket {
        let ed_pub = self.ed25519_public_bytes();
        let x_pub = self.x25519_public_bytes();
        let capabilities =
            CAPABILITY_E2EE_V1 | CAPABILITY_TYPING | CAPABILITY_CHANNELS_V1 | CAPABILITY_FILES_V1;
        let msg = hello_signing_bytes(PROTOCOL_VERSION, capabilities, &x_pub, nickname);
        let sig = self.signing_key().sign(&msg);
        WirePacket::Hello {
            protocol_version: PROTOCOL_VERSION,
            capabilities,
            identity_pubkey: ed_pub,
            x25519_pubkey: x_pub,
            nickname: nickname.to_string(),
            signature: sig.to_bytes().to_vec(),
        }
    }

    /// Build a signed public Nearby broadcast message.
    pub fn create_nearby_message(
        &self,
        msg_id: [u8; 16],
        sender_name: &str,
        timestamp_ms: i64,
        body: &str,
        reply_to: Option<[u8; 16]>,
    ) -> WirePacket {
        let ed_pub = self.ed25519_public_bytes();
        let sender_id = self.peer_id();
        let to_sign = nearby_signing_bytes(&msg_id, timestamp_ms, sender_name, body, reply_to);
        let sig = self.signing_key().sign(&to_sign);
        WirePacket::NearbyMessage {
            msg_id,
            sender_id,
            sender_pubkey: ed_pub,
            sender_name: sender_name.to_string(),
            timestamp_ms,
            body: body.to_string(),
            reply_to,
            signature: sig.to_bytes().to_vec(),
        }
    }

    /// Encrypt a 1-on-1 Direct Message using 0-RTT double-DH (ephemeral + static X25519) + ChaCha20-Poly1305.
    pub fn encrypt_dm(
        &self,
        recipient_id: PeerId,
        recipient_x25519_pubkey: &[u8; 32],
        msg_id: [u8; 16],
        plaintext: &DmPlaintext,
    ) -> Result<WirePacket, CryptoError> {
        let sender_id = self.peer_id();
        let recipient_pub = X25519PublicKey::from(*recipient_x25519_pubkey);

        let ephemeral_secret = StaticSecret::random_from_rng(OsRng);
        let ephemeral_pub = X25519PublicKey::from(&ephemeral_secret);

        let dh1 = ephemeral_secret.diffie_hellman(&recipient_pub);
        let dh2 = self.x25519_secret().diffie_hellman(&recipient_pub);

        let sym_key = derive_double_dh_key(
            dh1.as_bytes(),
            dh2.as_bytes(),
            &sender_id,
            &recipient_id,
            DOMAIN_DM_KEY,
        );
        let cipher = ChaCha20Poly1305::new((&sym_key).into());

        let mut nonce_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);

        let aad = dm_aad(&msg_id, &sender_id, &recipient_id, ephemeral_pub.as_bytes());
        let encoded_plaintext = postcard::to_allocvec(plaintext)?;

        let ciphertext = cipher
            .encrypt(
                nonce,
                Payload {
                    msg: &encoded_plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::AeadError)?;

        Ok(WirePacket::DirectMessage {
            msg_id,
            sender_id,
            recipient_id,
            sender_x25519_ephemeral: *ephemeral_pub.as_bytes(),
            nonce: nonce_bytes,
            ciphertext,
        })
    }

    /// Decrypt and authenticate an incoming Direct Message from a peer whose static X25519 key we know.
    pub fn decrypt_dm(
        &self,
        sender_x25519_pubkey: &[u8; 32],
        packet: &WirePacket,
    ) -> Result<DmPlaintext, CryptoError> {
        let WirePacket::DirectMessage {
            msg_id,
            sender_id,
            recipient_id,
            sender_x25519_ephemeral,
            nonce,
            ciphertext,
        } = packet
        else {
            return Err(CryptoError::UnexpectedPacket);
        };

        if *recipient_id != self.peer_id() {
            return Err(CryptoError::WrongRecipient);
        }

        let my_secret = self.x25519_secret();
        let ephemeral_pub = X25519PublicKey::from(*sender_x25519_ephemeral);
        let sender_static_pub = X25519PublicKey::from(*sender_x25519_pubkey);

        let dh1 = my_secret.diffie_hellman(&ephemeral_pub);
        let dh2 = my_secret.diffie_hellman(&sender_static_pub);

        let sym_key = derive_double_dh_key(
            dh1.as_bytes(),
            dh2.as_bytes(),
            sender_id,
            recipient_id,
            DOMAIN_DM_KEY,
        );
        let cipher = ChaCha20Poly1305::new((&sym_key).into());

        let aad = dm_aad(msg_id, sender_id, recipient_id, sender_x25519_ephemeral);
        let plaintext_bytes = cipher
            .decrypt(
                Nonce::from_slice(nonce),
                Payload {
                    msg: ciphertext.as_slice(),
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::AeadError)?;

        Ok(postcard::from_bytes(&plaintext_bytes)?)
    }

    /// Encrypt and sign a message for a stealth passphrase-protected `#channel`.
    #[allow(clippy::too_many_arguments)]
    pub fn encrypt_channel_message(
        &self,
        room_tag: RoomTag,
        room_key: &[u8; 32],
        msg_id: [u8; 16],
        sender_name: &str,
        timestamp_ms: i64,
        body: &str,
        reply_to: Option<[u8; 16]>,
    ) -> Result<WirePacket, CryptoError> {
        let sender_id = self.peer_id();
        let ed_pub = self.ed25519_public_bytes();
        let to_sign =
            channel_signing_bytes(&room_tag, &msg_id, timestamp_ms, sender_name, body, reply_to);
        let sig = self.signing_key().sign(&to_sign);

        let inner = ChannelPlaintext {
            sender_pubkey: ed_pub,
            sender_name: sender_name.to_string(),
            timestamp_ms,
            body: body.to_string(),
            reply_to,
            signature: sig.to_bytes().to_vec(),
        };
        let encoded = postcard::to_allocvec(&inner)?;

        let cipher = ChaCha20Poly1305::new(room_key.into());
        let mut nonce_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut nonce_bytes);
        let aad = channel_aad(&room_tag, &msg_id, &sender_id);

        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &encoded,
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::AeadError)?;

        Ok(WirePacket::ChannelMessage {
            msg_id,
            room_tag,
            sender_id,
            nonce: nonce_bytes,
            ciphertext,
        })
    }

    /// Create a signed delivery acknowledgement for a received DM.
    pub fn create_delivery_ack(&self, msg_id: [u8; 16], original_sender: PeerId) -> WirePacket {
        let me = self.peer_id();
        let to_sign = ack_signing_bytes(&msg_id, &original_sender, &me);
        let sig = self.signing_key().sign(&to_sign);
        WirePacket::DeliveryAck {
            msg_id,
            sender_id: original_sender,
            recipient_id: me,
            signature: sig.to_bytes().to_vec(),
        }
    }

    /// Create a signed `FileOffer` and return `(packet, optional_transfer_encryption_key)`.
    /// Filenames and file chunks are AEAD-encrypted for `Direct` and `Channel` targets.
    #[allow(clippy::too_many_arguments)]
    pub fn create_file_offer(
        &self,
        transfer_id: [u8; 16],
        sender_name: &str,
        spec: FileOfferSpec<'_>,
        filename: &str,
        total_bytes: u64,
        total_chunks: u32,
        sha256: [u8; 32],
        timestamp_ms: i64,
    ) -> Result<(WirePacket, Option<[u8; 32]>), CryptoError> {
        let sender_id = self.peer_id();
        let ed_pub = self.ed25519_public_bytes();

        let mut filename_nonce = [0u8; 12];
        OsRng.fill_bytes(&mut filename_nonce);

        let (target, key_opt, filename_bytes) = match spec {
            FileOfferSpec::Nearby => (
                FileTarget::Nearby,
                None,
                filename.as_bytes().to_vec(),
            ),
            FileOfferSpec::Direct {
                recipient_id,
                recipient_x25519_pubkey,
            } => {
                let recipient_pub = X25519PublicKey::from(*recipient_x25519_pubkey);
                let ephemeral_secret = StaticSecret::random_from_rng(OsRng);
                let ephemeral_pub = X25519PublicKey::from(&ephemeral_secret);

                let dh1 = ephemeral_secret.diffie_hellman(&recipient_pub);
                let dh2 = self.x25519_secret().diffie_hellman(&recipient_pub);
                let key = derive_double_dh_key(
                    dh1.as_bytes(),
                    dh2.as_bytes(),
                    &sender_id,
                    &recipient_id,
                    DOMAIN_FILE_KEY,
                );
                let cipher = ChaCha20Poly1305::new((&key).into());
                let aad = filename_aad(&transfer_id, &sender_id);
                let enc_name = cipher
                    .encrypt(
                        Nonce::from_slice(&filename_nonce),
                        Payload {
                            msg: filename.as_bytes(),
                            aad: &aad,
                        },
                    )
                    .map_err(|_| CryptoError::AeadError)?;

                (
                    FileTarget::Direct {
                        recipient_id,
                        sender_x25519_ephemeral: *ephemeral_pub.as_bytes(),
                    },
                    Some(key),
                    enc_name,
                )
            }
            FileOfferSpec::Channel { room_tag, room_key } => {
                let cipher = ChaCha20Poly1305::new(room_key.into());
                let aad = filename_aad(&transfer_id, &sender_id);
                let enc_name = cipher
                    .encrypt(
                        Nonce::from_slice(&filename_nonce),
                        Payload {
                            msg: filename.as_bytes(),
                            aad: &aad,
                        },
                    )
                    .map_err(|_| CryptoError::AeadError)?;
                (
                    FileTarget::Channel { room_tag },
                    Some(*room_key),
                    enc_name,
                )
            }
        };

        let to_sign = file_offer_signing_bytes(
            &transfer_id,
            &sender_id,
            sender_name,
            &target,
            &filename_nonce,
            &filename_bytes,
            total_bytes,
            total_chunks,
            &sha256,
            timestamp_ms,
        );
        let sig = self.signing_key().sign(&to_sign);

        let pkt = WirePacket::FileOffer {
            transfer_id,
            sender_id,
            sender_pubkey: ed_pub,
            sender_name: sender_name.to_string(),
            target,
            filename_nonce,
            filename_bytes,
            total_bytes,
            total_chunks,
            sha256,
            timestamp_ms,
            signature: sig.to_bytes().to_vec(),
        };
        Ok((pkt, key_opt))
    }

    /// Verify a `FileOffer`, derive the chunk decryption key (if encrypted), and recover the filename.
    pub fn open_file_offer(
        &self,
        packet: &WirePacket,
        sender_x25519_pubkey: Option<&[u8; 32]>,
        room_key: Option<&[u8; 32]>,
    ) -> Result<(String, Option<[u8; 32]>), CryptoError> {
        verify_file_offer(packet)?;
        let WirePacket::FileOffer {
            transfer_id,
            sender_id,
            target,
            filename_nonce,
            filename_bytes,
            ..
        } = packet
        else {
            return Err(CryptoError::UnexpectedPacket);
        };

        match target {
            FileTarget::Nearby => {
                let name = String::from_utf8(filename_bytes.clone())
                    .map_err(|_| CryptoError::InvalidUtf8)?;
                Ok((name, None))
            }
            FileTarget::Direct {
                recipient_id,
                sender_x25519_ephemeral,
            } => {
                if *recipient_id != self.peer_id() {
                    return Err(CryptoError::WrongRecipient);
                }
                let sender_static = sender_x25519_pubkey.ok_or(CryptoError::MissingKey)?;
                let my_secret = self.x25519_secret();
                let dh1 = my_secret.diffie_hellman(&X25519PublicKey::from(*sender_x25519_ephemeral));
                let dh2 = my_secret.diffie_hellman(&X25519PublicKey::from(*sender_static));
                let key = derive_double_dh_key(
                    dh1.as_bytes(),
                    dh2.as_bytes(),
                    sender_id,
                    recipient_id,
                    DOMAIN_FILE_KEY,
                );
                let cipher = ChaCha20Poly1305::new((&key).into());
                let aad = filename_aad(transfer_id, sender_id);
                let plain = cipher
                    .decrypt(
                        Nonce::from_slice(filename_nonce),
                        Payload {
                            msg: filename_bytes.as_slice(),
                            aad: &aad,
                        },
                    )
                    .map_err(|_| CryptoError::AeadError)?;
                let name = String::from_utf8(plain).map_err(|_| CryptoError::InvalidUtf8)?;
                Ok((name, Some(key)))
            }
            FileTarget::Channel { .. } => {
                let key = room_key.ok_or(CryptoError::MissingKey)?;
                let cipher = ChaCha20Poly1305::new(key.into());
                let aad = filename_aad(transfer_id, sender_id);
                let plain = cipher
                    .decrypt(
                        Nonce::from_slice(filename_nonce),
                        Payload {
                            msg: filename_bytes.as_slice(),
                            aad: &aad,
                        },
                    )
                    .map_err(|_| CryptoError::AeadError)?;
                let name = String::from_utf8(plain).map_err(|_| CryptoError::InvalidUtf8)?;
                Ok((name, Some(*key)))
            }
        }
    }

    /// Create a signed accept/decline decision for an incoming `FileOffer`.
    pub fn create_file_decision(
        &self,
        transfer_id: [u8; 16],
        original_sender: PeerId,
        accepted: bool,
    ) -> WirePacket {
        let me = self.peer_id();
        let to_sign = file_decision_signing_bytes(&transfer_id, &original_sender, &me, accepted);
        let sig = self.signing_key().sign(&to_sign);
        WirePacket::FileDecision {
            transfer_id,
            sender_id: original_sender,
            responder_id: me,
            accepted,
            signature: sig.to_bytes().to_vec(),
        }
    }
}

pub fn verify_hello(packet: &WirePacket) -> Result<VerifiedHello, CryptoError> {
    let WirePacket::Hello {
        protocol_version,
        capabilities,
        identity_pubkey,
        x25519_pubkey,
        nickname,
        signature,
    } = packet
    else {
        return Err(CryptoError::UnexpectedPacket);
    };

    let vk = VerifyingKey::from_bytes(identity_pubkey).map_err(|_| CryptoError::InvalidPublicKey)?;
    let sig = Signature::from_slice(signature).map_err(|_| CryptoError::InvalidSignature)?;
    let msg = hello_signing_bytes(*protocol_version, *capabilities, x25519_pubkey, nickname);
    vk.verify(&msg, &sig)
        .map_err(|_| CryptoError::VerificationFailed)?;

    Ok(VerifiedHello {
        peer_id: PeerId::from_ed25519_pubkey(identity_pubkey),
        ed25519_pubkey: *identity_pubkey,
        x25519_pubkey: *x25519_pubkey,
        nickname: nickname.clone(),
        protocol_version: *protocol_version,
        capabilities: *capabilities,
    })
}

pub fn verify_nearby_message(packet: &WirePacket) -> Result<(), CryptoError> {
    let WirePacket::NearbyMessage {
        msg_id,
        sender_id,
        sender_pubkey,
        sender_name,
        timestamp_ms,
        body,
        reply_to,
        signature,
    } = packet
    else {
        return Err(CryptoError::UnexpectedPacket);
    };

    if PeerId::from_ed25519_pubkey(sender_pubkey) != *sender_id {
        return Err(CryptoError::PeerIdMismatch);
    }

    let vk = VerifyingKey::from_bytes(sender_pubkey).map_err(|_| CryptoError::InvalidPublicKey)?;
    let sig = Signature::from_slice(signature).map_err(|_| CryptoError::InvalidSignature)?;
    let msg = nearby_signing_bytes(msg_id, *timestamp_ms, sender_name, body, *reply_to);
    vk.verify(&msg, &sig)
        .map_err(|_| CryptoError::VerificationFailed)?;
    Ok(())
}

/// Decrypt a stealth `#channel` message and verify the sender's inner Ed25519 signature.
pub fn decrypt_channel_message(
    room_key: &[u8; 32],
    packet: &WirePacket,
) -> Result<ChannelPlaintext, CryptoError> {
    let WirePacket::ChannelMessage {
        msg_id,
        room_tag,
        sender_id,
        nonce,
        ciphertext,
    } = packet
    else {
        return Err(CryptoError::UnexpectedPacket);
    };

    let cipher = ChaCha20Poly1305::new(room_key.into());
    let aad = channel_aad(room_tag, msg_id, sender_id);
    let plain_bytes = cipher
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ciphertext.as_slice(),
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::AeadError)?;

    let inner: ChannelPlaintext = postcard::from_bytes(&plain_bytes)?;
    if PeerId::from_ed25519_pubkey(&inner.sender_pubkey) != *sender_id {
        return Err(CryptoError::PeerIdMismatch);
    }
    let vk =
        VerifyingKey::from_bytes(&inner.sender_pubkey).map_err(|_| CryptoError::InvalidPublicKey)?;
    let sig = Signature::from_slice(&inner.signature).map_err(|_| CryptoError::InvalidSignature)?;
    let to_verify = channel_signing_bytes(
        room_tag,
        msg_id,
        inner.timestamp_ms,
        &inner.sender_name,
        &inner.body,
        inner.reply_to,
    );
    vk.verify(&to_verify, &sig)
        .map_err(|_| CryptoError::VerificationFailed)?;
    Ok(inner)
}

pub fn verify_delivery_ack(
    recipient_ed25519_pubkey: &[u8; 32],
    packet: &WirePacket,
) -> Result<(), CryptoError> {
    let WirePacket::DeliveryAck {
        msg_id,
        sender_id,
        recipient_id,
        signature,
    } = packet
    else {
        return Err(CryptoError::UnexpectedPacket);
    };

    if PeerId::from_ed25519_pubkey(recipient_ed25519_pubkey) != *recipient_id {
        return Err(CryptoError::PeerIdMismatch);
    }

    let vk = VerifyingKey::from_bytes(recipient_ed25519_pubkey)
        .map_err(|_| CryptoError::InvalidPublicKey)?;
    let sig = Signature::from_slice(signature).map_err(|_| CryptoError::InvalidSignature)?;
    let msg = ack_signing_bytes(msg_id, sender_id, recipient_id);
    vk.verify(&msg, &sig)
        .map_err(|_| CryptoError::VerificationFailed)?;
    Ok(())
}

pub fn verify_file_offer(packet: &WirePacket) -> Result<(), CryptoError> {
    let WirePacket::FileOffer {
        transfer_id,
        sender_id,
        sender_pubkey,
        sender_name,
        target,
        filename_nonce,
        filename_bytes,
        total_bytes,
        total_chunks,
        sha256,
        timestamp_ms,
        signature,
    } = packet
    else {
        return Err(CryptoError::UnexpectedPacket);
    };

    if PeerId::from_ed25519_pubkey(sender_pubkey) != *sender_id {
        return Err(CryptoError::PeerIdMismatch);
    }
    let vk = VerifyingKey::from_bytes(sender_pubkey).map_err(|_| CryptoError::InvalidPublicKey)?;
    let sig = Signature::from_slice(signature).map_err(|_| CryptoError::InvalidSignature)?;
    let msg = file_offer_signing_bytes(
        transfer_id,
        sender_id,
        sender_name,
        target,
        filename_nonce,
        filename_bytes,
        *total_bytes,
        *total_chunks,
        sha256,
        *timestamp_ms,
    );
    vk.verify(&msg, &sig)
        .map_err(|_| CryptoError::VerificationFailed)?;
    Ok(())
}

pub fn verify_file_decision(
    responder_ed25519_pubkey: &[u8; 32],
    packet: &WirePacket,
) -> Result<(), CryptoError> {
    let WirePacket::FileDecision {
        transfer_id,
        sender_id,
        responder_id,
        accepted,
        signature,
    } = packet
    else {
        return Err(CryptoError::UnexpectedPacket);
    };
    if PeerId::from_ed25519_pubkey(responder_ed25519_pubkey) != *responder_id {
        return Err(CryptoError::PeerIdMismatch);
    }
    let vk = VerifyingKey::from_bytes(responder_ed25519_pubkey)
        .map_err(|_| CryptoError::InvalidPublicKey)?;
    let sig = Signature::from_slice(signature).map_err(|_| CryptoError::InvalidSignature)?;
    let msg = file_decision_signing_bytes(transfer_id, sender_id, responder_id, *accepted);
    vk.verify(&msg, &sig)
        .map_err(|_| CryptoError::VerificationFailed)?;
    Ok(())
}

pub fn encrypt_file_chunk(
    key: &[u8; 32],
    transfer_id: &[u8; 16],
    seq: u32,
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let cipher = ChaCha20Poly1305::new(key.into());
    let nonce_bytes = file_chunk_nonce(transfer_id, seq);
    let aad = file_chunk_aad(transfer_id, seq);
    cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::AeadError)
}

pub fn decrypt_file_chunk(
    key: &[u8; 32],
    transfer_id: &[u8; 16],
    seq: u32,
    ciphertext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let cipher = ChaCha20Poly1305::new(key.into());
    let nonce_bytes = file_chunk_nonce(transfer_id, seq);
    let aad = file_chunk_aad(transfer_id, seq);
    cipher
        .decrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::AeadError)
}

/// Deterministic, order-independent 12-digit safety code (e.g. `4821-0934-7712`)
/// so two peers can compare codes out-of-band to verify E2EE identity keys.
pub fn safety_code(pub_a: &[u8; 32], pub_b: &[u8; 32]) -> String {
    let (first, second) = if pub_a <= pub_b {
        (pub_a, pub_b)
    } else {
        (pub_b, pub_a)
    };
    let mut hasher = Sha256::new();
    hasher.update(DOMAIN_SAFETY);
    hasher.update(first);
    hasher.update(second);
    let hash = hasher.finalize();

    let n1 = u32::from_be_bytes([hash[0], hash[1], hash[2], hash[3]]) % 10_000;
    let n2 = u32::from_be_bytes([hash[4], hash[5], hash[6], hash[7]]) % 10_000;
    let n3 = u32::from_be_bytes([hash[8], hash[9], hash[10], hash[11]]) % 10_000;
    format!("{n1:04}-{n2:04}-{n3:04}")
}

fn hello_signing_bytes(
    protocol_version: u8,
    capabilities: u32,
    x25519_pubkey: &[u8; 32],
    nickname: &str,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(DOMAIN_HELLO.len() + 1 + 4 + 32 + nickname.len());
    buf.extend_from_slice(DOMAIN_HELLO);
    buf.push(protocol_version);
    buf.extend_from_slice(&capabilities.to_be_bytes());
    buf.extend_from_slice(x25519_pubkey);
    buf.extend_from_slice(nickname.as_bytes());
    buf
}

fn nearby_signing_bytes(
    msg_id: &[u8; 16],
    timestamp_ms: i64,
    sender_name: &str,
    body: &str,
    reply_to: Option<[u8; 16]>,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(
        DOMAIN_NEARBY.len() + 16 + 8 + 1 + 16 + 4 + sender_name.len() + 4 + body.len(),
    );
    buf.extend_from_slice(DOMAIN_NEARBY);
    buf.extend_from_slice(msg_id);
    buf.extend_from_slice(&timestamp_ms.to_be_bytes());
    match reply_to {
        Some(r) => {
            buf.push(1);
            buf.extend_from_slice(&r);
        }
        None => buf.push(0),
    }
    buf.extend_from_slice(&(sender_name.len() as u32).to_be_bytes());
    buf.extend_from_slice(sender_name.as_bytes());
    buf.extend_from_slice(&(body.len() as u32).to_be_bytes());
    buf.extend_from_slice(body.as_bytes());
    buf
}

fn channel_signing_bytes(
    room_tag: &RoomTag,
    msg_id: &[u8; 16],
    timestamp_ms: i64,
    sender_name: &str,
    body: &str,
    reply_to: Option<[u8; 16]>,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(
        DOMAIN_CHAN_SIG.len() + 16 + 16 + 8 + 1 + 16 + 4 + sender_name.len() + 4 + body.len(),
    );
    buf.extend_from_slice(DOMAIN_CHAN_SIG);
    buf.extend_from_slice(&room_tag.0);
    buf.extend_from_slice(msg_id);
    buf.extend_from_slice(&timestamp_ms.to_be_bytes());
    match reply_to {
        Some(r) => {
            buf.push(1);
            buf.extend_from_slice(&r);
        }
        None => buf.push(0),
    }
    buf.extend_from_slice(&(sender_name.len() as u32).to_be_bytes());
    buf.extend_from_slice(sender_name.as_bytes());
    buf.extend_from_slice(&(body.len() as u32).to_be_bytes());
    buf.extend_from_slice(body.as_bytes());
    buf
}

fn channel_aad(room_tag: &RoomTag, msg_id: &[u8; 16], sender_id: &PeerId) -> Vec<u8> {
    let mut aad = Vec::with_capacity(DOMAIN_CHAN_AAD.len() + 16 + 16 + 16);
    aad.extend_from_slice(DOMAIN_CHAN_AAD);
    aad.extend_from_slice(&room_tag.0);
    aad.extend_from_slice(msg_id);
    aad.extend_from_slice(&sender_id.0);
    aad
}

fn ack_signing_bytes(msg_id: &[u8; 16], sender_id: &PeerId, recipient_id: &PeerId) -> Vec<u8> {
    let mut buf = Vec::with_capacity(DOMAIN_ACK.len() + 16 + 16 + 16);
    buf.extend_from_slice(DOMAIN_ACK);
    buf.extend_from_slice(msg_id);
    buf.extend_from_slice(&sender_id.0);
    buf.extend_from_slice(&recipient_id.0);
    buf
}

#[allow(clippy::too_many_arguments)]
fn file_offer_signing_bytes(
    transfer_id: &[u8; 16],
    sender_id: &PeerId,
    sender_name: &str,
    target: &FileTarget,
    filename_nonce: &[u8; 12],
    filename_bytes: &[u8],
    total_bytes: u64,
    total_chunks: u32,
    sha256: &[u8; 32],
    timestamp_ms: i64,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(DOMAIN_FILE_OFFER_SIG.len() + 160 + filename_bytes.len());
    buf.extend_from_slice(DOMAIN_FILE_OFFER_SIG);
    buf.extend_from_slice(transfer_id);
    buf.extend_from_slice(&sender_id.0);
    buf.extend_from_slice(&(sender_name.len() as u32).to_be_bytes());
    buf.extend_from_slice(sender_name.as_bytes());
    match target {
        FileTarget::Nearby => buf.push(0),
        FileTarget::Direct {
            recipient_id,
            sender_x25519_ephemeral,
        } => {
            buf.push(1);
            buf.extend_from_slice(&recipient_id.0);
            buf.extend_from_slice(sender_x25519_ephemeral);
        }
        FileTarget::Channel { room_tag } => {
            buf.push(2);
            buf.extend_from_slice(&room_tag.0);
        }
    }
    buf.extend_from_slice(filename_nonce);
    buf.extend_from_slice(&(filename_bytes.len() as u32).to_be_bytes());
    buf.extend_from_slice(filename_bytes);
    buf.extend_from_slice(&total_bytes.to_be_bytes());
    buf.extend_from_slice(&total_chunks.to_be_bytes());
    buf.extend_from_slice(sha256);
    buf.extend_from_slice(&timestamp_ms.to_be_bytes());
    buf
}

fn file_decision_signing_bytes(
    transfer_id: &[u8; 16],
    sender_id: &PeerId,
    responder_id: &PeerId,
    accepted: bool,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(DOMAIN_FILE_DECISION_SIG.len() + 49);
    buf.extend_from_slice(DOMAIN_FILE_DECISION_SIG);
    buf.extend_from_slice(transfer_id);
    buf.extend_from_slice(&sender_id.0);
    buf.extend_from_slice(&responder_id.0);
    buf.push(if accepted { 1 } else { 0 });
    buf
}

fn filename_aad(transfer_id: &[u8; 16], sender_id: &PeerId) -> Vec<u8> {
    let mut aad = Vec::with_capacity(DOMAIN_FILE_NAME_AAD.len() + 32);
    aad.extend_from_slice(DOMAIN_FILE_NAME_AAD);
    aad.extend_from_slice(transfer_id);
    aad.extend_from_slice(&sender_id.0);
    aad
}

fn file_chunk_nonce(transfer_id: &[u8; 16], seq: u32) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[..8].copy_from_slice(&transfer_id[..8]);
    nonce[8..12].copy_from_slice(&seq.to_be_bytes());
    nonce
}

fn file_chunk_aad(transfer_id: &[u8; 16], seq: u32) -> Vec<u8> {
    let mut aad = Vec::with_capacity(DOMAIN_FILE_CHUNK_AAD.len() + 20);
    aad.extend_from_slice(DOMAIN_FILE_CHUNK_AAD);
    aad.extend_from_slice(transfer_id);
    aad.extend_from_slice(&seq.to_be_bytes());
    aad
}

fn derive_double_dh_key(
    dh1: &[u8; 32],
    dh2: &[u8; 32],
    sender_id: &PeerId,
    recipient_id: &PeerId,
    info: &[u8],
) -> [u8; 32] {
    let mut ikm = [0u8; 64];
    ikm[..32].copy_from_slice(dh1);
    ikm[32..].copy_from_slice(dh2);

    let mut salt = [0u8; 32];
    salt[..16].copy_from_slice(&sender_id.0);
    salt[16..].copy_from_slice(&recipient_id.0);

    let hk = Hkdf::<Sha256>::new(Some(&salt), &ikm);
    let mut out = [0u8; 32];
    hk.expand(info, &mut out)
        .expect("32-byte HKDF output is always valid");
    out
}

fn dm_aad(
    msg_id: &[u8; 16],
    sender_id: &PeerId,
    recipient_id: &PeerId,
    ephemeral_pub: &[u8; 32],
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(DOMAIN_DM_AAD.len() + 16 + 16 + 16 + 32);
    aad.extend_from_slice(DOMAIN_DM_AAD);
    aad.extend_from_slice(msg_id);
    aad.extend_from_slice(&sender_id.0);
    aad.extend_from_slice(&recipient_id.0);
    aad.extend_from_slice(ephemeral_pub);
    aad
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hello_sign_and_verify() {
        let alice = LocalIdentity::generate();
        let hello = alice.create_hello("Alice");
        let verified = verify_hello(&hello).unwrap();
        assert_eq!(verified.peer_id, alice.peer_id());
        assert_eq!(verified.nickname, "Alice");
    }

    #[test]
    fn nearby_sign_reply_and_tamper_detection() {
        let alice = LocalIdentity::generate();
        let mut msg = alice.create_nearby_message(
            [1u8; 16],
            "Alice",
            1_700_000_000,
            "hello mesh",
            Some([9u8; 16]),
        );
        assert!(verify_nearby_message(&msg).is_ok());

        if let WirePacket::NearbyMessage { ref mut reply_to, .. } = msg {
            *reply_to = None;
        }
        assert!(verify_nearby_message(&msg).is_err());
    }

    #[test]
    fn dm_e2ee_roundtrip_and_ack() {
        let alice = LocalIdentity::generate();
        let bob = LocalIdentity::generate();

        let msg_id = [42u8; 16];
        let pt = DmPlaintext {
            timestamp_ms: 1_700_000_123,
            body: "secret over bluetooth".to_string(),
            reply_to: Some([7u8; 16]),
        };

        let encrypted = alice
            .encrypt_dm(bob.peer_id(), &bob.x25519_public_bytes(), msg_id, &pt)
            .unwrap();

        let decrypted = bob
            .decrypt_dm(&alice.x25519_public_bytes(), &encrypted)
            .unwrap();
        assert_eq!(decrypted, pt);

        let eve = LocalIdentity::generate();
        assert!(eve
            .decrypt_dm(&alice.x25519_public_bytes(), &encrypted)
            .is_err());

        let ack = bob.create_delivery_ack(msg_id, alice.peer_id());
        assert!(verify_delivery_ack(&bob.ed25519_public_bytes(), &ack).is_ok());
        assert!(verify_delivery_ack(&eve.ed25519_public_bytes(), &ack).is_err());

        assert_eq!(
            safety_code(&alice.ed25519_public_bytes(), &bob.ed25519_public_bytes()),
            safety_code(&bob.ed25519_public_bytes(), &alice.ed25519_public_bytes())
        );
    }

    #[test]
    fn stealth_channel_argon2_encrypt_decrypt_and_wrong_passphrase() {
        let alice = LocalIdentity::generate();
        let s1 = derive_channel_secrets("#Dev-Team", "correct-horse-battery").unwrap();
        let s2 = derive_channel_secrets("dev-team", "correct-horse-battery").unwrap();
        let wrong = derive_channel_secrets("dev-team", "wrong-passphrase").unwrap();

        assert_eq!(s1.room_tag, s2.room_tag);
        assert_eq!(s1.room_key, s2.room_key);
        assert_ne!(s1.room_tag, wrong.room_tag);
        assert_ne!(s1.room_key, wrong.room_key);

        let pkt = alice
            .encrypt_channel_message(
                s1.room_tag,
                &s1.room_key,
                [11u8; 16],
                "Alice",
                1_700_000_555,
                "stealth channel message",
                Some([2u8; 16]),
            )
            .unwrap();

        let plain = decrypt_channel_message(&s2.room_key, &pkt).unwrap();
        assert_eq!(plain.body, "stealth channel message");
        assert_eq!(plain.reply_to, Some([2u8; 16]));
        assert!(decrypt_channel_message(&wrong.room_key, &pkt).is_err());
    }

    #[test]
    fn direct_file_offer_and_chunk_e2ee_roundtrip() {
        let alice = LocalIdentity::generate();
        let bob = LocalIdentity::generate();
        let transfer_id = [88u8; 16];
        let payload = b"binary-file-contents-over-ble".to_vec();
        let digest = sha256_bytes(&payload);

        let (offer, tx_key) = alice
            .create_file_offer(
                transfer_id,
                "Alice",
                FileOfferSpec::Direct {
                    recipient_id: bob.peer_id(),
                    recipient_x25519_pubkey: &bob.x25519_public_bytes(),
                },
                "secret-plan.pdf",
                payload.len() as u64,
                1,
                digest,
                1_700_000_999,
            )
            .unwrap();
        let tx_key = tx_key.unwrap();

        let (filename, rx_key) = bob
            .open_file_offer(&offer, Some(&alice.x25519_public_bytes()), None)
            .unwrap();
        assert_eq!(filename, "secret-plan.pdf");
        let rx_key = rx_key.unwrap();
        assert_eq!(tx_key, rx_key);

        let enc_chunk = encrypt_file_chunk(&tx_key, &transfer_id, 0, &payload).unwrap();
        let dec_chunk = decrypt_file_chunk(&rx_key, &transfer_id, 0, &enc_chunk).unwrap();
        assert_eq!(dec_chunk, payload);

        let decision = bob.create_file_decision(transfer_id, alice.peer_id(), true);
        assert!(verify_file_decision(&bob.ed25519_public_bytes(), &decision).is_ok());
    }
}
