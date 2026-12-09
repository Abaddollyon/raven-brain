use raven_brain_core::Brain;
use raven_brain_core::db::Db;
use raven_brain_core::text::now_unix;
use raven_brain_core::types::SourceKind;
use serde_json::Value;
use std::process::Command;
use std::sync::{Arc, Barrier};
use std::thread;
use tempfile::TempDir;

const BIN: &str = env!("CARGO_BIN_EXE_rbrain");

#[test]
fn wal_multiprocess_readers_and_parallel_writers_zero_busy_failures() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().to_path_buf();

    let brain = Brain::init(Some(home.clone())).expect("init brain");
    let db = brain.db().clone();

    let reader_procs = 8usize;
    let writer_threads = 4usize;
    let writes_per_writer = 20usize;

    let barrier = Arc::new(Barrier::new(reader_procs + writer_threads));
    let mut handles = Vec::with_capacity(reader_procs + writer_threads);

    // Spawn 8 concurrent child `rbrain status --json` processes (2 waves each = 16 child runs).
    for proc_idx in 0..reader_procs {
        let barrier = Arc::clone(&barrier);
        let home = home.clone();
        handles.push(thread::spawn(move || -> Result<(), String> {
            barrier.wait();
            for wave in 0..2 {
                let output = Command::new(BIN)
                    .args(["status", "--json", "--home"])
                    .arg(&home)
                    .output()
                    .map_err(|e| format!("proc {proc_idx} wave {wave} spawn failed: {e}"))?;
                if !output.status.success() {
                    return Err(format!(
                        "proc {proc_idx} wave {wave} exited {:?}: {}",
                        output.status,
                        String::from_utf8_lossy(&output.stderr)
                    ));
                }
                let json: Value = serde_json::from_slice(&output.stdout).map_err(|e| {
                    format!(
                        "proc {proc_idx} wave {wave} invalid JSON: {e} (stdout={})",
                        String::from_utf8_lossy(&output.stdout)
                    )
                })?;
                if json["schema_version"] != raven_brain_core::db::schema::SCHEMA_VERSION {
                    return Err(format!(
                        "proc {proc_idx} wave {wave} unexpected schema_version: {json}"
                    ));
                }
            }
            Ok(())
        }));
    }

    // Spawn parallel `Db::with_write_tx` writers hammering the same SQLite WAL database.
    for writer_idx in 0..writer_threads {
        let barrier = Arc::clone(&barrier);
        let db = db.clone();
        let root = home.join(format!("repo-{writer_idx}"));
        handles.push(thread::spawn(move || -> Result<(), String> {
            barrier.wait();
            let source_name = format!("writer-{writer_idx}");
            let root_str = root.to_string_lossy().to_string();
            for step in 0..writes_per_writer {
                let ts = now_unix();
                db.with_write_tx(|tx| {
                    let source_id =
                        Db::ensure_named_source(tx, &source_name, SourceKind::Repo, &root_str)?;
                    let subject = format!("stress/{writer_idx}/{step}");
                    let object = format!("value-{step}");
                    tx.execute(
                        "INSERT INTO facts(
                            source_id, subject, predicate, object, rationale,
                            confidence, status, created_at, updated_at, last_accessed_at, access_count
                         ) VALUES (?1, ?2, 'stress_write', ?3, 'wal concurrency test', 1.0, 'active', ?4, ?4, ?4, 0)",
                        (source_id, &subject, &object, ts),
                    )?;
                    Ok(())
                })
                .map_err(|e| format!("writer {writer_idx} step {step} failed: {e}"))?;
            }
            Ok(())
        }));
    }

    let mut failures = Vec::new();
    for h in handles {
        match h.join() {
            Ok(Ok(())) => {}
            Ok(Err(msg)) => failures.push(msg),
            Err(_) => failures.push("worker thread panicked".into()),
        }
    }
    assert!(
        failures.is_empty(),
        "expected 0 WAL concurrency failures, got {}:\n{}",
        failures.len(),
        failures.join("\n")
    );

    // Verify all writes persisted cleanly and database passes PRAGMA quick_check.
    let status = brain.status().expect("final status");
    assert_eq!(
        status.total_facts_active,
        (writer_threads * writes_per_writer) as i64
    );
    assert_eq!(status.total_sources, 1 + writer_threads);

    let (ok, detail) = db.quick_check().expect("PRAGMA quick_check");
    assert!(ok, "PRAGMA quick_check failed: {detail}");
}
