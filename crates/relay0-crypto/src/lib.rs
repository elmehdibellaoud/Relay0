use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hkdf::Hkdf;
use rand::rngs::OsRng;
use rand::RngCore;
use relay0_protocol::{
    DmPlaintext, PeerId, WirePacket, CAPABILITY_E2EE_V1, CAPABILITY_TYPING, PROTOCOL_VERSION,
};
use sha2::{Digest, Sha256};
use thiserror::Error;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};

const DOMAIN_HELLO: &[u8] = b"relay0-hello-v1";
const DOMAIN_NEARBY: &[u8] = b"relay0-nearby-v1";
const DOMAIN_ACK: &[u8] = b"relay0-ack-v1";
const DOMAIN_DM_KEY: &[u8] = b"relay0-dm-key-v1";
const DOMAIN_DM_AAD: &[u8] = b"relay0-dm-aad-v1";
const DOMAIN_SAFETY: &[u8] = b"relay0-safety-v1";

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
        let capabilities = CAPABILITY_E2EE_V1 | CAPABILITY_TYPING;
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
    ) -> WirePacket {
        let ed_pub = self.ed25519_public_bytes();
        let sender_id = self.peer_id();
        let to_sign = nearby_signing_bytes(&msg_id, timestamp_ms, sender_name, body);
        let sig = self.signing_key().sign(&to_sign);
        WirePacket::NearbyMessage {
            msg_id,
            sender_id,
            sender_pubkey: ed_pub,
            sender_name: sender_name.to_string(),
            timestamp_ms,
            body: body.to_string(),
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

        // Fresh ephemeral key per message provides forward secrecy.
        let ephemeral_secret = StaticSecret::random_from_rng(OsRng);
        let ephemeral_pub = X25519PublicKey::from(&ephemeral_secret);

        let dh1 = ephemeral_secret.diffie_hellman(&recipient_pub);
        let dh2 = self.x25519_secret().diffie_hellman(&recipient_pub);

        let sym_key = derive_dm_key(dh1.as_bytes(), dh2.as_bytes(), &sender_id, &recipient_id);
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

        let sym_key = derive_dm_key(dh1.as_bytes(), dh2.as_bytes(), sender_id, recipient_id);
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
    let msg = nearby_signing_bytes(msg_id, *timestamp_ms, sender_name, body);
    vk.verify(&msg, &sig)
        .map_err(|_| CryptoError::VerificationFailed)?;
    Ok(())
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
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(
        DOMAIN_NEARBY.len() + 16 + 8 + 4 + sender_name.len() + 4 + body.len(),
    );
    buf.extend_from_slice(DOMAIN_NEARBY);
    buf.extend_from_slice(msg_id);
    buf.extend_from_slice(&timestamp_ms.to_be_bytes());
    buf.extend_from_slice(&(sender_name.len() as u32).to_be_bytes());
    buf.extend_from_slice(sender_name.as_bytes());
    buf.extend_from_slice(&(body.len() as u32).to_be_bytes());
    buf.extend_from_slice(body.as_bytes());
    buf
}

fn ack_signing_bytes(msg_id: &[u8; 16], sender_id: &PeerId, recipient_id: &PeerId) -> Vec<u8> {
    let mut buf = Vec::with_capacity(DOMAIN_ACK.len() + 16 + 16 + 16);
    buf.extend_from_slice(DOMAIN_ACK);
    buf.extend_from_slice(msg_id);
    buf.extend_from_slice(&sender_id.0);
    buf.extend_from_slice(&recipient_id.0);
    buf
}

fn derive_dm_key(
    dh1: &[u8; 32],
    dh2: &[u8; 32],
    sender_id: &PeerId,
    recipient_id: &PeerId,
) -> [u8; 32] {
    let mut ikm = [0u8; 64];
    ikm[..32].copy_from_slice(dh1);
    ikm[32..].copy_from_slice(dh2);

    let mut salt = [0u8; 32];
    salt[..16].copy_from_slice(&sender_id.0);
    salt[16..].copy_from_slice(&recipient_id.0);

    let hk = Hkdf::<Sha256>::new(Some(&salt), &ikm);
    let mut out = [0u8; 32];
    hk.expand(DOMAIN_DM_KEY, &mut out)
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
    fn nearby_sign_and_tamper_detection() {
        let alice = LocalIdentity::generate();
        let mut msg = alice.create_nearby_message([1u8; 16], "Alice", 1_700_000_000, "hello mesh");
        assert!(verify_nearby_message(&msg).is_ok());

        if let WirePacket::NearbyMessage { ref mut body, .. } = msg {
            *body = "tampered".to_string();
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
            reply_to: None,
        };

        let encrypted = alice
            .encrypt_dm(bob.peer_id(), &bob.x25519_public_bytes(), msg_id, &pt)
            .unwrap();

        let decrypted = bob
            .decrypt_dm(&alice.x25519_public_bytes(), &encrypted)
            .unwrap();
        assert_eq!(decrypted, pt);

        // Eve cannot decrypt
        let eve = LocalIdentity::generate();
        assert!(eve
            .decrypt_dm(&alice.x25519_public_bytes(), &encrypted)
            .is_err());

        // Ack verification
        let ack = bob.create_delivery_ack(msg_id, alice.peer_id());
        assert!(verify_delivery_ack(&bob.ed25519_public_bytes(), &ack).is_ok());
        assert!(verify_delivery_ack(&eve.ed25519_public_bytes(), &ack).is_err());

        // Safety code symmetry
        assert_eq!(
            safety_code(&alice.ed25519_public_bytes(), &bob.ed25519_public_bytes()),
            safety_code(&bob.ed25519_public_bytes(), &alice.ed25519_public_bytes())
        );
    }
}
