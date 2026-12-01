use libsql::{params, Builder};
use libsql_sys::{Cipher, EncryptionConfig};

#[tokio::test]
#[cfg(feature = "encryption")]
async fn test_encryption_chacha20_reopens_only_with_the_selected_cipher() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("messages.db");
    let open = |cipher| {
        Builder::new_local(&path)
            .encryption_config(EncryptionConfig::new(cipher, "test passphrase".into()))
            .build()
    };

    {
        let db = open(Cipher::Chacha20).await.unwrap();
        let conn = db.connect().unwrap();
        conn.execute("CREATE TABLE messages AS SELECT 'hello' AS text", ())
            .await
            .unwrap();
    }

    let read_message = |cipher| async {
        let db = open(cipher).await?;
        let conn = db.connect()?;
        let mut rows = conn.query("SELECT text FROM messages", ()).await?;
        rows.next().await?.unwrap().get::<String>(0)
    };

    let cipher = "chacha20".parse::<Cipher>().unwrap();
    assert_eq!(read_message(cipher).await.unwrap(), "hello");
    assert!(read_message(Cipher::Aes256Cbc).await.is_err());
}

#[cfg(feature = "encryption")]
fn chacha20(key: &[u8]) -> EncryptionConfig {
    EncryptionConfig::new(Cipher::Chacha20, bytes::Bytes::copy_from_slice(key))
}

#[tokio::test]
#[cfg(feature = "encryption")]
async fn test_encryption_chacha20_reopen_requires_the_correct_key() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("notes.db");
    {
        let db = Builder::new_local(&path)
            .encryption_config(chacha20(b"test key"))
            .build()
            .await
            .unwrap();
        let conn = db.connect().unwrap();
        conn.execute("CREATE TABLE notes AS SELECT 'saved' AS note", ())
            .await
            .unwrap();
    }

    async fn read(path: &std::path::Path, key: &[u8]) -> libsql::Result<String> {
        let db = Builder::new_local(path)
            .encryption_config(chacha20(key))
            .build()
            .await?;
        let mut rows = db.connect()?.query("SELECT note FROM notes", ()).await?;
        rows.next().await?.unwrap().get::<String>(0)
    }

    assert_eq!(read(&path, b"test key").await.unwrap(), "saved");
    assert!(read(&path, b"another test key").await.is_err());
}

#[tokio::test]
#[cfg(feature = "encryption")]
async fn test_encryption_chacha20_reads_committed_wal_data() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("notes.db");
    let open = || {
        Builder::new_local(&path)
            .encryption_config(chacha20(b"test key"))
            .build()
    };
    let writer_db = open().await.unwrap();
    let writer = writer_db.connect().unwrap();
    let mut mode = writer.query("PRAGMA journal_mode=WAL", ()).await.unwrap();
    assert_eq!(
        mode.next()
            .await
            .unwrap()
            .unwrap()
            .get::<String>(0)
            .unwrap(),
        "wal"
    );
    drop(mode);
    writer
        .execute_batch("PRAGMA wal_autocheckpoint=0")
        .await
        .unwrap();
    writer
        .execute("CREATE TABLE notes AS SELECT 'saved' AS note", ())
        .await
        .unwrap();

    let reader_db = open().await.unwrap();
    let reader = reader_db.connect().unwrap();
    let mut rows = reader.query("SELECT note FROM notes", ()).await.unwrap();
    assert_eq!(
        rows.next()
            .await
            .unwrap()
            .unwrap()
            .get::<String>(0)
            .unwrap(),
        "saved"
    );
}

#[cfg(feature = "encryption")]
mod page_authentication {
    use super::*;

    const KEY: &[u8] = b"fixture only";

    const NOTE: &str = "SELECT value FROM notes";
    // Read through the pager so a later error in the SQL row decoder cannot satisfy the test.
    const PAGE_SIZE: &str = "SELECT length(data) FROM sqlite_dbpage
        WHERE pgno = (SELECT rootpage FROM sqlite_schema WHERE name = 'notes')";

    async fn snapshot(key: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("notes.db");
        let db = Builder::new_local(&path)
            .encryption_config(chacha20(key))
            .build()
            .await
            .unwrap();
        let conn = db.connect().unwrap();
        conn.execute_batch(
            "PRAGMA page_size=1024;
             PRAGMA journal_mode=WAL;
             PRAGMA wal_autocheckpoint=0;
             CREATE TABLE notes (value INTEGER);
             INSERT INTO notes VALUES (1);
             PRAGMA wal_checkpoint(TRUNCATE);
             UPDATE notes SET value=2;",
        )
        .await
        .unwrap();
        // The open connection keeps the WAL available. The checkpoint has 1 and the WAL has 2.
        let main = std::fs::read(path).unwrap();
        let wal = std::fs::read(dir.path().join("notes.db-wal")).unwrap();
        (main, wal)
    }

    // Each read starts with a fresh pager and no shared memory file.
    async fn read_snapshot(
        main: &[u8],
        wal: Option<&[u8]>,
        key: &[u8],
        query: &str,
    ) -> libsql::Result<i64> {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("notes.db");
        std::fs::write(&path, main).unwrap();
        if let Some(wal) = wal {
            std::fs::write(dir.path().join("notes.db-wal"), wal).unwrap();
        }
        let db = Builder::new_local(&path)
            .encryption_config(chacha20(key))
            .build()
            .await?;
        let conn = db.connect()?;
        let mut rows = conn.query(query, ()).await?;
        rows.next()
            .await?
            .expect("fixture contains one note")
            .get(0)
    }

    fn assert_corrupt(result: libsql::Result<i64>) {
        assert!(
            matches!(&result, Err(libsql::Error::SqliteFailure(code, _))
                if *code == libsql_sys::ffi::SQLITE_CORRUPT),
            "expected SQLITE_CORRUPT, got {result:?}"
        );
    }

    #[tokio::test]
    async fn test_encryption_chacha20_rejects_damaged_main_page() {
        let (mut main, _) = snapshot(KEY).await;
        assert_eq!(read_snapshot(&main, None, KEY, NOTE).await.unwrap(), 1);
        assert_eq!(
            read_snapshot(&main, None, KEY, PAGE_SIZE).await.unwrap(),
            1024
        );
        *main.last_mut().unwrap() ^= 1;
        assert_corrupt(read_snapshot(&main, None, KEY, PAGE_SIZE).await);
        assert_corrupt(read_snapshot(&main, None, KEY, NOTE).await);
    }

    #[tokio::test]
    async fn test_encryption_chacha20_recovers_checkpoint_after_wal_damage() {
        let (main, mut wal) = snapshot(KEY).await;
        assert_eq!(
            read_snapshot(&main, Some(&wal), KEY, NOTE).await.unwrap(),
            2
        );
        *wal.last_mut().unwrap() ^= 1;
        // Recovery discards the damaged commit and uses the checkpoint.
        assert_eq!(
            read_snapshot(&main, Some(&wal), KEY, NOTE).await.unwrap(),
            1
        );
    }

    #[tokio::test]
    async fn test_encryption_chacha20_rejects_substituted_wal_page() {
        let (main, wal) = snapshot(KEY).await;
        // A read from the valid WAL supplies the table page.
        assert_eq!(
            read_snapshot(&main, Some(&wal), KEY, NOTE).await.unwrap(),
            2
        );
        assert_eq!(
            read_snapshot(&main, Some(&wal), KEY, PAGE_SIZE)
                .await
                .unwrap(),
            1024
        );
        // SQLite wrote this valid WAL for the same schema under a different test key.
        let (other_main, other_wal) = snapshot(b"second fixture").await;
        assert_eq!(
            read_snapshot(&other_main, Some(&other_wal), b"second fixture", NOTE)
                .await
                .unwrap(),
            2
        );
        assert_corrupt(read_snapshot(&main, Some(&other_wal), KEY, PAGE_SIZE).await);
        assert_corrupt(read_snapshot(&main, Some(&other_wal), KEY, NOTE).await);
    }
}

#[tokio::test]
#[cfg(feature = "encryption")]
async fn test_encryption_chacha20_raw_key_serves_a_connection_made_before_the_first_write() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("new.db");
    let key = [b"raw:".as_slice(), &[8u8; 32]].concat();
    let db = Builder::new_local(&path)
        .encryption_config(chacha20(&key))
        .build()
        .await
        .unwrap();
    let writer = db.connect().unwrap();
    let reader = db.connect().unwrap();
    writer
        .execute("CREATE TABLE t (id INTEGER PRIMARY KEY)", ())
        .await
        .unwrap();
    writer
        .execute("INSERT INTO t VALUES (1)", ())
        .await
        .unwrap();

    let mut rows = reader.query("SELECT count(*) FROM t", ()).await.unwrap();
    let count = rows.next().await.unwrap().unwrap().get::<i64>(0).unwrap();
    assert_eq!(count, 1);
}

#[tokio::test]
#[cfg(feature = "encryption")]
async fn test_encryption_unknown_cipher_id_is_refused() {
    // Let libSQL configure SQLite before the raw handle can initialize it.
    Builder::new_local(":memory:").build().await.unwrap();
    let mut db = std::ptr::null_mut();
    let opened = unsafe { libsql_sys::ffi::sqlite3_open(c":memory:".as_ptr(), &mut db) };
    assert_eq!(opened, libsql_sys::ffi::SQLITE_OK);
    for cipher_id in [-1, 0, i32::MAX] {
        let set = unsafe { libsql_sys::connection::set_encryption_cipher(db, cipher_id) };
        assert_eq!(set, -1, "cipher id {cipher_id}");
    }
    let chacha20_id = Cipher::Chacha20.cipher_id();
    let set = unsafe { libsql_sys::connection::set_encryption_cipher(db, chacha20_id) };
    assert_eq!(set, chacha20_id);
    unsafe { libsql_sys::ffi::sqlite3_close(db) };
}

#[tokio::test]
#[cfg(all(feature = "encryption", feature = "replication"))]
#[allow(deprecated)]
async fn test_encryption_chacha20_is_refused_by_the_replica_open_functions() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("replica.db");
    let path = path.to_str().unwrap();
    let config = || Some(chacha20(b"test passphrase"));

    let local = libsql::Database::open_with_local_sync(path, config()).await;
    let remote =
        libsql::Database::open_with_remote_sync(path, "http://127.0.0.1:1", "", config()).await;
    for opened in [local, remote] {
        let error = opened
            .err()
            .expect("a ChaCha20 replica must not open")
            .to_string();
        assert!(
            error.contains("replication supports only the aes256cbc cipher"),
            "{error}"
        );
        assert!(dir.path().read_dir().unwrap().next().is_none());
    }
}

#[tokio::test]
#[cfg(all(feature = "encryption", feature = "replication", feature = "sync"))]
async fn test_encryption_chacha20_is_refused_for_an_embedded_replica() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("replica.db");

    // An invalid endpoint ensures the builder can refuse the cipher without a server.
    let builder = || {
        Builder::new_remote_replica(&path, "invalid endpoint".into(), String::new())
            .encryption_config(EncryptionConfig::new(
                Cipher::Chacha20,
                "test passphrase".into(),
            ))
    };
    for replica in [builder(), builder().sync_protocol(libsql::SyncProtocol::V2)] {
        let error = replica
            .build()
            .await
            .err()
            .expect("a ChaCha20 replica must not open")
            .to_string();
        assert!(
            error.contains("replication supports only the aes256cbc cipher"),
            "{error}"
        );
        assert!(dir.path().read_dir().unwrap().next().is_none());
    }
}

#[tokio::test]
#[cfg(feature = "encryption")]
async fn test_encryption() {
    let tempdir = std::env::temp_dir();
    let encrypted_path = tempdir.join("encrypted.db");
    let base_path = tempdir.join("base.db");

    // lets create an encrypted database
    {
        let mut db_builder = Builder::new_local(&encrypted_path);
        db_builder = db_builder.encryption_config(EncryptionConfig {
            cipher: Cipher::Aes256Cbc,
            encryption_key: "s3cR3t".into(),
        });
        let db = db_builder.build().await.unwrap();

        let conn = db.connect().unwrap();
        conn.execute("CREATE TABLE IF NOT EXISTS messages (text TEXT)", ())
            .await
            .unwrap();
        let params = params!["the only winning move is not to play"];
        conn.execute("INSERT INTO messages (text) VALUES (?)", params)
            .await
            .unwrap();
    }

    // lets test encryption with ATTACH
    {
        let db = Builder::new_local(&base_path).build().await.unwrap();
        let conn = db.connect().unwrap();
        let attach_stmt = format!(
            "ATTACH DATABASE '{}' AS encrypted KEY 's3cR3t'",
            tempdir.join("encrypted.db").display()
        );
        conn.execute(&attach_stmt, ()).await.unwrap();
        let mut attached_results = conn
            .query("SELECT * FROM encrypted.messages", ())
            .await
            .unwrap();
        let row = attached_results.next().await.unwrap().unwrap();
        let text: String = row.get(0).unwrap();
        assert_eq!(text, "the only winning move is not to play");
    }

    {
        let _ = std::fs::remove_file(&encrypted_path);
        let _ = std::fs::remove_file(&base_path);
    }
}
