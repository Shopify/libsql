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

#[tokio::test]
#[cfg(all(feature = "encryption", feature = "replication", feature = "sync"))]
async fn test_encryption_chacha20_is_refused_for_an_embedded_replica() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("replica.db");

    // Protocol V1 skips the probe of the primary, so the replica builds without a server.
    let replica = Builder::new_remote_replica(&path, "http://127.0.0.1:1".into(), String::new())
        .sync_protocol(libsql::SyncProtocol::V1)
        .encryption_config(EncryptionConfig::new(
            Cipher::Chacha20,
            "test passphrase".into(),
        ))
        .build()
        .await;

    let error = replica
        .err()
        .expect("a ChaCha20 replica must not open")
        .to_string();
    assert!(
        error.contains("replication supports only the aes256cbc cipher"),
        "{error}"
    );
    assert!(!path.exists());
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
