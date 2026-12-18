use chrono::Utc;
use directories::{ProjectDirs, UserDirs};
use relay0_crypto::LocalIdentity;
use relay0_protocol::{DeliveryStatus, PeerId, RoomTag};
use rusqlite::{params, Connection, OptionalExtension};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use thiserror::Error;

pub const NEARBY_CONVERSATION: &str = "nearby";

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("corrupted key length in database")]
    CorruptedKey,
    #[error("invalid hex id in database")]
    CorruptedId,
}

#[derive(Clone)]
pub struct LocalProfile {
    pub nickname: String,
    pub identity: LocalIdentity,
    pub created_at_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredPeer {
    pub peer_id: PeerId,
    pub nickname: String,
    pub ed25519_pubkey: [u8; 32],
    pub x25519_pubkey: [u8; 32],
    pub verified: bool,
    pub last_seen_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredChannel {
    pub room_tag: RoomTag,
    pub name: String,
    pub room_key: [u8; 32],
    pub created_at_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredMessage {
    pub msg_id: [u8; 16],
    pub conversation: String,
    pub sender_id: PeerId,
    pub sender_name: String,
    pub is_outgoing: bool,
    pub body: String,
    pub timestamp_ms: i64,
    pub status: DeliveryStatus,
    pub reply_to: Option<[u8; 16]>,
}

#[derive(Debug, Clone)]
pub struct OutboxItem {
    pub msg_id: [u8; 16],
    pub recipient_id: PeerId,
    pub wire_bytes: Vec<u8>,
    pub created_at_ms: i64,
    pub attempts: u32,
}

pub fn dm_conversation_key(peer_id: PeerId) -> String {
    format!("dm:{}", peer_id.to_hex())
}

pub fn channel_conversation_key(room_tag: RoomTag) -> String {
    format!("chan:{}", room_tag.to_hex())
}

/// Default folder for saving accepted BLE file transfers (`~/Downloads/Relay0`).
pub fn default_downloads_dir() -> PathBuf {
    let base = UserDirs::new()
        .and_then(|u| u.download_dir().map(|p| p.to_path_buf()))
        .or_else(|| UserDirs::new().map(|u| u.home_dir().join("Downloads")))
        .unwrap_or_else(|| PathBuf::from("Downloads"));
    base.join("Relay0")
}

pub struct Storage {
    conn: Mutex<Connection>,
}

impl std::fmt::Debug for Storage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Storage").finish_non_exhaustive()
    }
}

impl Storage {
    pub fn default_db_path(profile: Option<&str>) -> Result<PathBuf, StorageError> {
        let base = ProjectDirs::from("app", "relay0", "Relay0")
            .map(|p| p.data_local_dir().to_path_buf())
            .unwrap_or_else(|| PathBuf::from(".relay0"));
        std::fs::create_dir_all(&base)?;
        let filename = match profile {
            Some(p) if !p.trim().is_empty() => {
                let safe: String = p
                    .chars()
                    .map(|c| {
                        if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                            c
                        } else {
                            '_'
                        }
                    })
                    .collect();
                format!("relay0-{safe}.db")
            }
            _ => "relay0.db".to_string(),
        };
        Ok(base.join(filename))
    }

    pub fn open_for_profile(profile: Option<&str>) -> Result<(Self, PathBuf), StorageError> {
        let path = Self::default_db_path(profile)?;
        let storage = Self::open(&path)?;
        Ok((storage, path))
    }

    pub fn open(path: &Path) -> Result<Self, StorageError> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        let storage = Self {
            conn: Mutex::new(conn),
        };
        storage.init_schema()?;
        Ok(storage)
    }

    pub fn open_in_memory() -> Result<Self, StorageError> {
        let conn = Connection::open_in_memory()?;
        let storage = Self {
            conn: Mutex::new(conn),
        };
        storage.init_schema()?;
        Ok(storage)
    }

    fn conn(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().expect("storage mutex poisoned")
    }

    fn init_schema(&self) -> Result<(), StorageError> {
        let conn = self.conn();
        conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS local_profile (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                nickname TEXT NOT NULL,
                ed25519_secret BLOB NOT NULL,
                x25519_secret BLOB NOT NULL,
                created_at_ms INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS peers (
                peer_id TEXT PRIMARY KEY,
                nickname TEXT NOT NULL,
                ed25519_pubkey BLOB NOT NULL,
                x25519_pubkey BLOB NOT NULL,
                verified INTEGER NOT NULL DEFAULT 0,
                last_seen_ms INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS channels (
                room_tag TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                room_key BLOB NOT NULL,
                created_at_ms INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS messages (
                msg_id TEXT PRIMARY KEY,
                conversation TEXT NOT NULL,
                sender_id TEXT NOT NULL,
                sender_name TEXT NOT NULL,
                is_outgoing INTEGER NOT NULL,
                body TEXT NOT NULL,
                timestamp_ms INTEGER NOT NULL,
                status TEXT NOT NULL,
                reply_to TEXT
            );

            CREATE INDEX IF NOT EXISTS idx_messages_conv_ts
                ON messages (conversation, timestamp_ms ASC);

            CREATE TABLE IF NOT EXISTS outbox (
                msg_id TEXT PRIMARY KEY,
                recipient_id TEXT NOT NULL,
                wire_bytes BLOB NOT NULL,
                created_at_ms INTEGER NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0,
                last_attempt_ms INTEGER
            );

            CREATE INDEX IF NOT EXISTS idx_outbox_recipient
                ON outbox (recipient_id, created_at_ms ASC);
            "#,
        )?;
        // Non-destructive v0.1 -> v0.2 migration for existing databases.
        let _ = conn.execute("ALTER TABLE messages ADD COLUMN reply_to TEXT", []);
        Ok(())
    }

    pub fn load_profile(&self) -> Result<Option<LocalProfile>, StorageError> {
        let conn = self.conn();
        let row = conn
            .query_row(
                "SELECT nickname, ed25519_secret, x25519_secret, created_at_ms FROM local_profile WHERE id = 1",
                [],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, Vec<u8>>(1)?,
                        r.get::<_, Vec<u8>>(2)?,
                        r.get::<_, i64>(3)?,
                    ))
                },
            )
            .optional()?;

        match row {
            None => Ok(None),
            Some((nickname, ed, x, created_at_ms)) => {
                let ed_arr: [u8; 32] = ed.try_into().map_err(|_| StorageError::CorruptedKey)?;
                let x_arr: [u8; 32] = x.try_into().map_err(|_| StorageError::CorruptedKey)?;
                Ok(Some(LocalProfile {
                    nickname,
                    identity: LocalIdentity::from_secret_bytes(ed_arr, x_arr),
                    created_at_ms,
                }))
            }
        }
    }

    pub fn create_profile(&self, nickname: &str) -> Result<LocalProfile, StorageError> {
        let identity = LocalIdentity::generate();
        let now = Utc::now().timestamp_millis();
        self.conn().execute(
            "INSERT OR REPLACE INTO local_profile (id, nickname, ed25519_secret, x25519_secret, created_at_ms)
             VALUES (1, ?1, ?2, ?3, ?4)",
            params![
                nickname,
                identity.ed25519_secret_bytes().as_slice(),
                identity.x25519_secret_bytes().as_slice(),
                now
            ],
        )?;
        Ok(LocalProfile {
            nickname: nickname.to_string(),
            identity,
            created_at_ms: now,
        })
    }

    pub fn update_nickname(&self, nickname: &str) -> Result<(), StorageError> {
        self.conn().execute(
            "UPDATE local_profile SET nickname = ?1 WHERE id = 1",
            params![nickname],
        )?;
        Ok(())
    }

    pub fn upsert_peer(&self, peer: &StoredPeer) -> Result<(), StorageError> {
        self.conn().execute(
            "INSERT INTO peers (peer_id, nickname, ed25519_pubkey, x25519_pubkey, verified, last_seen_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(peer_id) DO UPDATE SET
                nickname = excluded.nickname,
                ed25519_pubkey = excluded.ed25519_pubkey,
                x25519_pubkey = excluded.x25519_pubkey,
                last_seen_ms = excluded.last_seen_ms",
            params![
                peer.peer_id.to_hex(),
                peer.nickname,
                peer.ed25519_pubkey.as_slice(),
                peer.x25519_pubkey.as_slice(),
                if peer.verified { 1i32 } else { 0i32 },
                peer.last_seen_ms,
            ],
        )?;
        Ok(())
    }

    pub fn set_peer_verified(&self, peer_id: PeerId, verified: bool) -> Result<(), StorageError> {
        self.conn().execute(
            "UPDATE peers SET verified = ?1 WHERE peer_id = ?2",
            params![if verified { 1i32 } else { 0i32 }, peer_id.to_hex()],
        )?;
        Ok(())
    }

    pub fn get_peer(&self, peer_id: PeerId) -> Result<Option<StoredPeer>, StorageError> {
        let conn = self.conn();
        let row = conn
            .query_row(
                "SELECT peer_id, nickname, ed25519_pubkey, x25519_pubkey, verified, last_seen_ms
                 FROM peers WHERE peer_id = ?1",
                params![peer_id.to_hex()],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, Vec<u8>>(2)?,
                        r.get::<_, Vec<u8>>(3)?,
                        r.get::<_, i32>(4)?,
                        r.get::<_, i64>(5)?,
                    ))
                },
            )
            .optional()?;
        match row {
            None => Ok(None),
            Some(tuple) => Ok(Some(parse_peer_row(tuple)?)),
        }
    }

    pub fn list_peers(&self) -> Result<Vec<StoredPeer>, StorageError> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT peer_id, nickname, ed25519_pubkey, x25519_pubkey, verified, last_seen_ms
             FROM peers ORDER BY last_seen_ms DESC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Vec<u8>>(2)?,
                r.get::<_, Vec<u8>>(3)?,
                r.get::<_, i32>(4)?,
                r.get::<_, i64>(5)?,
            ))
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(parse_peer_row(r?)?);
        }
        Ok(out)
    }

    pub fn upsert_channel(&self, channel: &StoredChannel) -> Result<(), StorageError> {
        self.conn().execute(
            "INSERT INTO channels (room_tag, name, room_key, created_at_ms)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(room_tag) DO UPDATE SET name = excluded.name",
            params![
                channel.room_tag.to_hex(),
                channel.name,
                channel.room_key.as_slice(),
                channel.created_at_ms,
            ],
        )?;
        Ok(())
    }

    pub fn delete_channel(&self, room_tag: RoomTag) -> Result<(), StorageError> {
        self.conn().execute(
            "DELETE FROM channels WHERE room_tag = ?1",
            params![room_tag.to_hex()],
        )?;
        Ok(())
    }

    pub fn list_channels(&self) -> Result<Vec<StoredChannel>, StorageError> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT room_tag, name, room_key, created_at_ms FROM channels ORDER BY created_at_ms ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Vec<u8>>(2)?,
                r.get::<_, i64>(3)?,
            ))
        })?;
        let mut out = Vec::new();
        for r in rows {
            let (tag_hex, name, key_vec, created_at_ms) = r?;
            let room_tag = RoomTag::from_hex(&tag_hex).map_err(|_| StorageError::CorruptedId)?;
            let room_key: [u8; 32] = key_vec.try_into().map_err(|_| StorageError::CorruptedKey)?;
            out.push(StoredChannel {
                room_tag,
                name,
                room_key,
                created_at_ms,
            });
        }
        Ok(out)
    }

    /// Inserts a message if its `msg_id` has not already been seen. Returns `true` if inserted.
    pub fn insert_message(&self, msg: &StoredMessage) -> Result<bool, StorageError> {
        let reply_hex = msg.reply_to.map(hex::encode);
        let affected = self.conn().execute(
            "INSERT OR IGNORE INTO messages
             (msg_id, conversation, sender_id, sender_name, is_outgoing, body, timestamp_ms, status, reply_to)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                hex::encode(msg.msg_id),
                msg.conversation,
                msg.sender_id.to_hex(),
                msg.sender_name,
                if msg.is_outgoing { 1i32 } else { 0i32 },
                msg.body,
                msg.timestamp_ms,
                msg.status.as_str(),
                reply_hex,
            ],
        )?;
        Ok(affected > 0)
    }

    pub fn update_message_status(
        &self,
        msg_id: [u8; 16],
        status: DeliveryStatus,
    ) -> Result<(), StorageError> {
        self.conn().execute(
            "UPDATE messages SET status = ?1 WHERE msg_id = ?2",
            params![status.as_str(), hex::encode(msg_id)],
        )?;
        Ok(())
    }

    pub fn load_messages(
        &self,
        conversation: &str,
        limit: usize,
    ) -> Result<Vec<StoredMessage>, StorageError> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT msg_id, conversation, sender_id, sender_name, is_outgoing, body, timestamp_ms, status, reply_to
             FROM (
                 SELECT msg_id, conversation, sender_id, sender_name, is_outgoing, body, timestamp_ms, status, reply_to
                 FROM messages
                 WHERE conversation = ?1
                 ORDER BY timestamp_ms DESC
                 LIMIT ?2
             ) ORDER BY timestamp_ms ASC",
        )?;
        let rows = stmt.query_map(params![conversation, limit as i64], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, i32>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, i64>(6)?,
                r.get::<_, String>(7)?,
                r.get::<_, Option<String>>(8)?,
            ))
        })?;
        let mut out = Vec::new();
        for r in rows {
            let (id_hex, conv, sender_hex, sender_name, is_out, body, ts, status, reply_opt) = r?;
            let id_bytes = hex::decode(id_hex).map_err(|_| StorageError::CorruptedId)?;
            let msg_id: [u8; 16] = id_bytes.try_into().map_err(|_| StorageError::CorruptedId)?;
            let sender_id = PeerId::from_hex(&sender_hex).map_err(|_| StorageError::CorruptedId)?;
            let reply_to = match reply_opt {
                Some(rh) if !rh.is_empty() => {
                    let rb = hex::decode(rh).map_err(|_| StorageError::CorruptedId)?;
                    Some(rb.try_into().map_err(|_| StorageError::CorruptedId)?)
                }
                _ => None,
            };
            out.push(StoredMessage {
                msg_id,
                conversation: conv,
                sender_id,
                sender_name,
                is_outgoing: is_out != 0,
                body,
                timestamp_ms: ts,
                status: DeliveryStatus::from_str(&status),
                reply_to,
            });
        }
        Ok(out)
    }

    pub fn enqueue_outbox(
        &self,
        msg_id: [u8; 16],
        recipient_id: PeerId,
        wire_bytes: &[u8],
    ) -> Result<(), StorageError> {
        let now = Utc::now().timestamp_millis();
        self.conn().execute(
            "INSERT OR REPLACE INTO outbox (msg_id, recipient_id, wire_bytes, created_at_ms, attempts)
             VALUES (?1, ?2, ?3, ?4, 0)",
            params![hex::encode(msg_id), recipient_id.to_hex(), wire_bytes, now],
        )?;
        Ok(())
    }

    pub fn pending_outbox_for(&self, recipient_id: PeerId) -> Result<Vec<OutboxItem>, StorageError> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT msg_id, recipient_id, wire_bytes, created_at_ms, attempts
             FROM outbox WHERE recipient_id = ?1 ORDER BY created_at_ms ASC",
        )?;
        let rows = stmt.query_map(params![recipient_id.to_hex()], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Vec<u8>>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, u32>(4)?,
            ))
        })?;
        let mut out = Vec::new();
        for r in rows {
            let (id_hex, recip_hex, wire_bytes, created_at_ms, attempts) = r?;
            let id_bytes = hex::decode(id_hex).map_err(|_| StorageError::CorruptedId)?;
            let msg_id: [u8; 16] = id_bytes.try_into().map_err(|_| StorageError::CorruptedId)?;
            let recipient_id =
                PeerId::from_hex(&recip_hex).map_err(|_| StorageError::CorruptedId)?;
            out.push(OutboxItem {
                msg_id,
                recipient_id,
                wire_bytes,
                created_at_ms,
                attempts,
            });
        }
        Ok(out)
    }

    pub fn mark_outbox_attempted(&self, msg_id: [u8; 16]) -> Result<(), StorageError> {
        let now = Utc::now().timestamp_millis();
        self.conn().execute(
            "UPDATE outbox SET attempts = attempts + 1, last_attempt_ms = ?1 WHERE msg_id = ?2",
            params![now, hex::encode(msg_id)],
        )?;
        Ok(())
    }

    pub fn remove_outbox(&self, msg_id: [u8; 16]) -> Result<(), StorageError> {
        self.conn().execute(
            "DELETE FROM outbox WHERE msg_id = ?1",
            params![hex::encode(msg_id)],
        )?;
        Ok(())
    }

    pub fn count_outbox_for(&self, recipient_id: PeerId) -> Result<usize, StorageError> {
        let count: i64 = self.conn().query_row(
            "SELECT COUNT(*) FROM outbox WHERE recipient_id = ?1",
            params![recipient_id.to_hex()],
            |r| r.get(0),
        )?;
        Ok(count as usize)
    }
}

fn parse_peer_row(
    row: (String, String, Vec<u8>, Vec<u8>, i32, i64),
) -> Result<StoredPeer, StorageError> {
    let (id_hex, nickname, ed, x, verified, last_seen_ms) = row;
    let peer_id = PeerId::from_hex(&id_hex).map_err(|_| StorageError::CorruptedId)?;
    let ed25519_pubkey: [u8; 32] = ed.try_into().map_err(|_| StorageError::CorruptedKey)?;
    let x25519_pubkey: [u8; 32] = x.try_into().map_err(|_| StorageError::CorruptedKey)?;
    Ok(StoredPeer {
        peer_id,
        nickname,
        ed25519_pubkey,
        x25519_pubkey,
        verified: verified != 0,
        last_seen_ms,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_peers_channels_messages_and_outbox_roundtrip() {
        let db = Storage::open_in_memory().unwrap();
        assert!(db.load_profile().unwrap().is_none());

        let profile = db.create_profile("Alice").unwrap();
        let loaded = db.load_profile().unwrap().unwrap();
        assert_eq!(loaded.nickname, "Alice");
        assert_eq!(loaded.identity.peer_id(), profile.identity.peer_id());

        let chan = StoredChannel {
            room_tag: RoomTag([3u8; 16]),
            name: "dev-team".into(),
            room_key: [4u8; 32],
            created_at_ms: 1000,
        };
        db.upsert_channel(&chan).unwrap();
        let chans = db.list_channels().unwrap();
        assert_eq!(chans, vec![chan]);

        let bob_id = PeerId::from_ed25519_pubkey(&[9u8; 32]);
        db.upsert_peer(&StoredPeer {
            peer_id: bob_id,
            nickname: "Bob".into(),
            ed25519_pubkey: [9u8; 32],
            x25519_pubkey: [8u8; 32],
            verified: false,
            last_seen_ms: 1000,
        })
        .unwrap();

        let msg_id = [5u8; 16];
        let parent_id = [4u8; 16];
        let inserted = db
            .insert_message(&StoredMessage {
                msg_id,
                conversation: dm_conversation_key(bob_id),
                sender_id: profile.identity.peer_id(),
                sender_name: "Alice".into(),
                is_outgoing: true,
                body: "Queued reply".into(),
                timestamp_ms: 1005,
                status: DeliveryStatus::Queued,
                reply_to: Some(parent_id),
            })
            .unwrap();
        assert!(inserted);

        db.enqueue_outbox(msg_id, bob_id, b"encrypted-bytes").unwrap();
        assert_eq!(db.count_outbox_for(bob_id).unwrap(), 1);

        db.remove_outbox(msg_id).unwrap();
        db.update_message_status(msg_id, DeliveryStatus::Delivered)
            .unwrap();

        let msgs = db.load_messages(&dm_conversation_key(bob_id), 50).unwrap();
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0].status, DeliveryStatus::Delivered);
        assert_eq!(msgs[0].reply_to, Some(parent_id));
    }
}
