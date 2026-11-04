//! Crash window: blob is durable, SQL commit has not run, process dies.
//! Build with `--features test-faults`. Without that feature this file does nothing.

#![cfg(feature = "test-faults")]

use std::fs;
use std::io::Write;
use std::process::{Command, Stdio};

use fubaku::{ObjectId, Store, KdfParams};

fn weak() -> KdfParams {
    KdfParams {
        m_kib: 8,
        t: 1,
        p: 1,
    }
}

fn tmp() -> std::path::PathBuf {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let p = std::env::temp_dir().join(format!(
        "fubaku-crash-{}-{}-{}",
        std::process::id(),
        n,
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

#[test]
fn kill_before_sql_commit_keeps_the_previous_object() {
    let dir = tmp();
    let init = Store::init_with_kdf(&dir, b"pw", weak()).unwrap();
    let mut store = init.store;
    let old = store.put(b"old-intact").unwrap();
    drop(store);

    let bin = env!("CARGO_BIN_EXE_fubaku");
    let new_id = ObjectId::new();
    let mut child = Command::new(bin)
        .args([
            "--data",
            dir.to_str().unwrap(),
            "test-crash-put",
            "--id",
            &new_id.to_string(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(b"pw\n").unwrap();
    }
    let status = child.wait().unwrap();
    assert!(
        !status.success(),
        "child should have been killed, status {status}"
    );

    let store = Store::open(&dir, b"pw").unwrap();
    assert_eq!(store.get(&old).unwrap(), b"old-intact");
    assert!(matches!(
        store.get(&new_id).unwrap_err(),
        fubaku::StoreError::NotFound
    ));
    let _ = fs::remove_dir_all(&dir);
}
