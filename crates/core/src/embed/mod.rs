pub mod http;
pub mod vector;

use crate::config::EmbeddingConfig;
use crate::db::Db;
use crate::error::{BrainError, Result};
use crate::text::now_unix;
use crate::types::{EmbedParams, EmbedReport};
use rusqlite::{Connection, params};
use std::collections::HashMap;
use std::time::Instant;

pub use http::{HttpEmbedder, NoopEmbedder, build_embedder};
pub use vector::{
    cosine_f32, cosine_f32_with_blob_f32, cosine_f32_with_blob_i8, decode_f32_le,
    decode_i8_quantized, encode_f32_le, encode_i8_quantized, l2_norm,
};

const MAX_EMBED_TEXT_CHARS: usize = 6_000;

pub trait Embedder: Send + Sync {
    fn provider_name(&self) -> &str;
    fn model_name(&self) -> &str;
    fn embed_batch(&self, texts: &[String]) -> Result<Vec<Vec<f32>>>;
}

#[derive(Debug, Clone)]
pub struct VectorHit {
    pub target_kind: String, // "chunk" | "fact" | "symbol"
    pub target_id: i64,
    pub source_id: i64,
    pub score: f64,
}

#[derive(Debug, Clone)]
struct PendingItem {
    target_kind: &'static str,
    target_id: i64,
    source_id: i64,
    text: String,
    content_hash: String,
}

/// Embed all pending chunks, active facts, and symbols using the configured embedder.
/// Skips items whose `content_hash` already matches unless `params.force` is set.
pub fn embed_pending(
    db: &Db,
    config: &EmbeddingConfig,
    params: EmbedParams,
) -> Result<EmbedReport> {
    let Some(embedder) = build_embedder(config)? else {
        return Ok(EmbedReport {
            provider: config.provider.clone(),
            model: config.model.clone(),
            items_embedded: 0,
            items_skipped: 0,
            elapsed_ms: 0,
        });
    };

    embed_pending_with(
        db,
        embedder.as_ref(),
        config.batch_size.max(1),
        config.quantize_i8,
        params,
    )
}

/// Core batching loop parameterized by any `Embedder` implementation.
pub fn embed_pending_with(
    db: &Db,
    embedder: &dyn Embedder,
    batch_size: usize,
    quantize_i8: bool,
    params: EmbedParams,
) -> Result<EmbedReport> {
    let started = Instant::now();
    let model = embedder.model_name().to_string();
    let provider = embedder.provider_name().to_string();

    let (source_filter_id, items, existing_hashes) = {
        let conn = db.connect()?;
        let source_filter_id = match params.source.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(src) => {
                let id = Db::resolve_source_id(&conn, src)?
                    .ok_or_else(|| BrainError::NotFound(format!("source `{src}`")))?;
                Some(id)
            }
            None => None,
        };
        let items = collect_embeddable_items(&conn, source_filter_id)?;
        let existing_hashes = load_existing_hashes(&conn, &model, source_filter_id)?;
        (source_filter_id, items, existing_hashes)
    };
    let _ = source_filter_id;

    let mut to_embed = Vec::new();
    let mut items_skipped = 0usize;

    for item in items {
        let key = (item.target_kind.to_string(), item.target_id);
        if !params.force
            && existing_hashes
                .get(&key)
                .is_some_and(|h| h == &item.content_hash)
        {
            items_skipped += 1;
            continue;
        }
        to_embed.push(item);
    }

    let mut items_embedded = 0usize;
    let batch_sz = batch_size.max(1);

    for batch in to_embed.chunks(batch_sz) {
        let texts: Vec<String> = batch.iter().map(|i| i.text.clone()).collect();
        let vectors = embedder.embed_batch(&texts)?;
        if vectors.len() != batch.len() {
            return Err(BrainError::Embedding(format!(
                "embedder returned {} vectors for {} inputs",
                vectors.len(),
                batch.len()
            )));
        }

        let now = now_unix();
        db.with_write_tx(|tx| {
            let mut stmt = tx.prepare(
                "INSERT INTO embeddings(target_kind, target_id, source_id, model, dims, quant, vector, scale, content_hash, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
                 ON CONFLICT(target_kind, target_id, model) DO UPDATE SET
                     source_id = excluded.source_id,
                     dims = excluded.dims,
                     quant = excluded.quant,
                     vector = excluded.vector,
                     scale = excluded.scale,
                     content_hash = excluded.content_hash,
                     created_at = excluded.created_at",
            )?;

            for (item, vec) in batch.iter().zip(vectors.iter()) {
                let dims = vec.len() as i64;
                let (quant, blob, scale) = if quantize_i8 {
                    let (bytes, sc) = encode_i8_quantized(vec);
                    ("i8", bytes, sc)
                } else {
                    ("f32", encode_f32_le(vec), 1.0_f64)
                };
                stmt.execute(params![
                    item.target_kind,
                    item.target_id,
                    item.source_id,
                    model,
                    dims,
                    quant,
                    blob,
                    scale,
                    item.content_hash,
                    now
                ])?;
            }
            Ok(())
        })?;
        items_embedded += batch.len();
    }

    Ok(EmbedReport {
        provider,
        model,
        items_embedded,
        items_skipped,
        elapsed_ms: started.elapsed().as_millis() as u64,
    })
}

/// Quickly check whether any embeddings exist for `model` (and optional `source_id`).
pub fn has_embeddings(db: &Db, model: &str, source_id: Option<i64>) -> Result<bool> {
    if model.trim().is_empty() {
        return Ok(false);
    }
    let conn = db.connect()?;
    let exists: i64 = match source_id {
        Some(sid) => conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM embeddings WHERE model = ?1 AND source_id = ?2 LIMIT 1)",
            params![model, sid],
            |r| r.get(0),
        )?,
        None => conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM embeddings WHERE model = ?1 LIMIT 1)",
            params![model],
            |r| r.get(0),
        )?,
    };
    Ok(exists != 0)
}

/// In-process SIMD-friendly cosine scan over stored embeddings scoped by `model`,
/// optional `source_id`, and optional `target_kind`.
pub fn vector_search(
    db: &Db,
    model: &str,
    query_vec: &[f32],
    source_id: Option<i64>,
    target_kind: Option<&str>,
    limit: usize,
) -> Result<Vec<VectorHit>> {
    if query_vec.is_empty() || limit == 0 || model.trim().is_empty() {
        return Ok(Vec::new());
    }
    let query_norm = l2_norm(query_vec);
    if query_norm == 0.0 || !query_norm.is_finite() {
        return Ok(Vec::new());
    }

    let conn = db.connect()?;
    let mut sql = String::from(
        "SELECT target_kind, target_id, source_id, quant, vector
         FROM embeddings
         WHERE model = ? AND dims = ?",
    );
    let mut sql_params: Vec<rusqlite::types::Value> = vec![
        rusqlite::types::Value::Text(model.to_string()),
        rusqlite::types::Value::Integer(query_vec.len() as i64),
    ];

    if let Some(sid) = source_id {
        sql.push_str(" AND source_id = ?");
        sql_params.push(rusqlite::types::Value::Integer(sid));
    }
    if let Some(kind) = target_kind {
        sql.push_str(" AND target_kind = ?");
        sql_params.push(rusqlite::types::Value::Text(kind.to_string()));
    }

    let mut stmt = conn.prepare(&sql)?;
    let mut rows = stmt.query(rusqlite::params_from_iter(sql_params))?;
    let mut hits = Vec::new();

    while let Some(row) = rows.next()? {
        let kind: String = row.get(0)?;
        let target_id: i64 = row.get(1)?;
        let sid: i64 = row.get(2)?;
        let quant: String = row.get(3)?;
        let blob: Vec<u8> = row.get(4)?;

        let sim = match quant.as_str() {
            "i8" => cosine_f32_with_blob_i8(query_vec, query_norm, &blob),
            _ => cosine_f32_with_blob_f32(query_vec, query_norm, &blob),
        };

        if sim > 0.0 && sim.is_finite() {
            hits.push(VectorHit {
                target_kind: kind,
                target_id,
                source_id: sid,
                score: sim as f64,
            });
        }
    }

    hits.sort_by(|a, b| {
        b.score
            .total_cmp(&a.score)
            .then_with(|| a.target_kind.cmp(&b.target_kind))
            .then_with(|| a.target_id.cmp(&b.target_id))
    });
    hits.truncate(limit);
    Ok(hits)
}

fn collect_embeddable_items(
    conn: &Connection,
    source_filter_id: Option<i64>,
) -> Result<Vec<PendingItem>> {
    let mut items = Vec::new();

    // 1. Chunks
    {
        let mut sql = String::from(
            "SELECT id, source_id, title, heading_path, content FROM chunks",
        );
        if source_filter_id.is_some() {
            sql.push_str(" WHERE source_id = ?1");
        }
        sql.push_str(" ORDER BY id ASC");
        let mut stmt = conn.prepare(&sql)?;
        let mut push_row = |id: i64, sid: i64, title: String, heading: String, content: String| {
            let mut text = String::new();
            if !title.is_empty() {
                text.push_str(&title);
                text.push('\n');
            }
            if !heading.is_empty() {
                text.push_str(&heading);
                text.push('\n');
            }
            text.push_str(&content);
            let text = truncate_chars(&text, MAX_EMBED_TEXT_CHARS);
            let content_hash = blake3::hash(text.as_bytes()).to_hex().to_string();
            items.push(PendingItem {
                target_kind: "chunk",
                target_id: id,
                source_id: sid,
                text,
                content_hash,
            });
        };
        if let Some(sid) = source_filter_id {
            let mut rows = stmt.query(params![sid])?;
            while let Some(r) = rows.next()? {
                push_row(r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?);
            }
        } else {
            let mut rows = stmt.query([])?;
            while let Some(r) = rows.next()? {
                push_row(r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?);
            }
        }
    }

    // 2. Active facts
    {
        let mut sql = String::from(
            "SELECT id, source_id, subject, predicate, object, rationale
             FROM facts
             WHERE status = 'active'",
        );
        if source_filter_id.is_some() {
            sql.push_str(" AND source_id = ?1");
        }
        sql.push_str(" ORDER BY id ASC");
        let mut stmt = conn.prepare(&sql)?;
        let mut push_row =
            |id: i64, sid: i64, subj: String, pred: String, obj: String, rat: String| {
                let text = if rat.is_empty() {
                    format!("{subj} {pred} {obj}")
                } else {
                    format!("{subj} {pred} {obj}. {rat}")
                };
                let text = truncate_chars(&text, MAX_EMBED_TEXT_CHARS);
                let content_hash = blake3::hash(text.as_bytes()).to_hex().to_string();
                items.push(PendingItem {
                    target_kind: "fact",
                    target_id: id,
                    source_id: sid,
                    text,
                    content_hash,
                });
            };
        if let Some(sid) = source_filter_id {
            let mut rows = stmt.query(params![sid])?;
            while let Some(r) = rows.next()? {
                push_row(
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                );
            }
        } else {
            let mut rows = stmt.query([])?;
            while let Some(r) = rows.next()? {
                push_row(
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                );
            }
        }
    }

    // 3. Symbols
    {
        let mut sql = String::from(
            "SELECT id, source_id, kind, qualified_name, signature, doc_comment FROM symbols",
        );
        if source_filter_id.is_some() {
            sql.push_str(" WHERE source_id = ?1");
        }
        sql.push_str(" ORDER BY id ASC");
        let mut stmt = conn.prepare(&sql)?;
        let mut push_row =
            |id: i64, sid: i64, kind: String, qname: String, sig: String, doc: String| {
                let mut text = format!("{kind} {qname}");
                if !sig.is_empty() {
                    text.push('\n');
                    text.push_str(&sig);
                }
                if !doc.is_empty() {
                    text.push('\n');
                    text.push_str(&doc);
                }
                let text = truncate_chars(&text, MAX_EMBED_TEXT_CHARS);
                let content_hash = blake3::hash(text.as_bytes()).to_hex().to_string();
                items.push(PendingItem {
                    target_kind: "symbol",
                    target_id: id,
                    source_id: sid,
                    text,
                    content_hash,
                });
            };
        if let Some(sid) = source_filter_id {
            let mut rows = stmt.query(params![sid])?;
            while let Some(r) = rows.next()? {
                push_row(
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                );
            }
        } else {
            let mut rows = stmt.query([])?;
            while let Some(r) = rows.next()? {
                push_row(
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                );
            }
        }
    }

    Ok(items)
}

fn load_existing_hashes(
    conn: &Connection,
    model: &str,
    source_filter_id: Option<i64>,
) -> Result<HashMap<(String, i64), String>> {
    let mut map = HashMap::new();
    let mut sql = String::from(
        "SELECT target_kind, target_id, content_hash FROM embeddings WHERE model = ?1",
    );
    if source_filter_id.is_some() {
        sql.push_str(" AND source_id = ?2");
    }
    let mut stmt = conn.prepare(&sql)?;
    if let Some(sid) = source_filter_id {
        let mut rows = stmt.query(params![model, sid])?;
        while let Some(r) = rows.next()? {
            map.insert((r.get(0)?, r.get(1)?), r.get(2)?);
        }
    } else {
        let mut rows = stmt.query(params![model])?;
        while let Some(r) = rows.next()? {
            map.insert((r.get(0)?, r.get(1)?), r.get(2)?);
        }
    }
    Ok(map)
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        s.chars().take(max_chars).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::facts::remember;
    use crate::types::{PageKind, PutPageParams, RememberParams};
    use crate::vault::put_page;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};
    use std::thread;
    use tempfile::TempDir;

    fn deterministic_vec(text: &str) -> Vec<f32> {
        // Simple semantic-like bag-of-keywords 4D vector for deterministic mock testing.
        let lower = text.to_ascii_lowercase();
        let v0 = if lower.contains("sqlite") || lower.contains("wal") {
            1.0
        } else {
            0.05
        };
        let v1 = if lower.contains("auth") || lower.contains("bearer") {
            1.0
        } else {
            0.05
        };
        let v2 = if lower.contains("vector") || lower.contains("cosine") {
            1.0
        } else {
            0.05
        };
        let v3 = 0.1;
        vec![v0, v1, v2, v3]
    }

    fn spawn_mock_embed_server(
        expected_auth: String,
        max_requests: usize,
    ) -> (String, Arc<Mutex<Vec<String>>>, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let captured_auths = Arc::new(Mutex::new(Vec::new()));
        let auth_clone = Arc::clone(&captured_auths);

        let handle = thread::spawn(move || {
            for _ in 0..max_requests {
                let (mut stream, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());

                let mut request_line = String::new();
                reader.read_line(&mut request_line).unwrap();
                assert!(request_line.starts_with("POST /v1/embeddings"));

                let mut content_len = 0usize;
                let mut auth_hdr = String::new();
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    if line == "\r\n" || line == "\n" || line.is_empty() {
                        break;
                    }
                    if let Some((k, v)) = line.split_once(':') {
                        if k.eq_ignore_ascii_case("content-length") {
                            content_len = v.trim().parse().unwrap_or(0);
                        } else if k.eq_ignore_ascii_case("authorization") {
                            auth_hdr = v.trim().to_string();
                        }
                    }
                }
                assert_eq!(auth_hdr, expected_auth);
                auth_clone.lock().unwrap().push(auth_hdr);

                let mut body = vec![0u8; content_len];
                reader.read_exact(&mut body).unwrap();
                let req_json: serde_json::Value = serde_json::from_slice(&body).unwrap();
                let inputs = req_json["input"].as_array().unwrap();

                // Deliberately return items in reverse order to verify index sorting!
                let mut data = Vec::new();
                for (idx, val) in inputs.iter().enumerate().rev() {
                    let s = val.as_str().unwrap();
                    data.push(serde_json::json!({
                        "index": idx,
                        "embedding": deterministic_vec(s),
                    }));
                }
                let resp_body = serde_json::json!({ "data": data }).to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    resp_body.len(),
                    resp_body
                );
                stream.write_all(resp.as_bytes()).unwrap();
                stream.flush().unwrap();
            }
        });

        (format!("http://{addr}"), captured_auths, handle)
    }

    #[test]
    fn http_embedder_batches_skips_unchanged_and_vector_searches() {
        let tmp = TempDir::new().unwrap();
        let vault_dir = tmp.path().join("vault");
        let db = Db::open(tmp.path().join("brain.db"), &vault_dir).unwrap();

        put_page(
            &db,
            &vault_dir,
            PutPageParams {
                slug: "storage/wal".into(),
                title: "SQLite WAL".into(),
                body: "# WAL\n\nSQLite WAL mode handles concurrent readers.\n".into(),
                kind: PageKind::Doc,
                tags: vec![],
                source: None,
                summary: None,
            },
        )
        .unwrap();
        remember(
            &db,
            &vault_dir,
            RememberParams {
                subject: "auth".into(),
                predicate: "uses".into(),
                object: "bearer env token".into(),
                rationale: None,
                source: None,
                page_slug: None,
                confidence: Some(1.0),
            },
        )
        .unwrap();

        let env_var = "RAVEN_BRAIN_TEST_EMBED_TOKEN_HTTP_MOCK";
        // SAFETY: unique test-only environment variable used exclusively by this test.
        unsafe {
            std::env::set_var(env_var, "test-secret-token-42");
        }

        // Expect 2 HTTP requests: first run (batch_size=2 for 2 items => 1 req), then force=true with i8 (1 req).
        let (endpoint, captured_auths, server) =
            spawn_mock_embed_server("Bearer test-secret-token-42".into(), 2);

        let mut cfg = EmbeddingConfig {
            provider: "http".into(),
            endpoint: Some(endpoint),
            model: "mock-embed-v1".into(),
            api_key_env: Some(env_var.into()),
            batch_size: 4,
            timeout_secs: 5,
            quantize_i8: false,
        };

        // 1st pass embeds both items (1 chunk + 1 active fact).
        let rep1 = embed_pending(&db, &cfg, EmbedParams::default()).unwrap();
        assert_eq!(rep1.items_embedded, 2);
        assert_eq!(rep1.items_skipped, 0);
        assert!(has_embeddings(&db, "mock-embed-v1", None).unwrap());

        // 2nd pass skips both via content_hash (makes 0 HTTP calls!).
        let rep2 = embed_pending(&db, &cfg, EmbedParams::default()).unwrap();
        assert_eq!(rep2.items_embedded, 0);
        assert_eq!(rep2.items_skipped, 2);

        // Vector search (f32) ranks the SQLite chunk #1 for a SQLite query vector.
        let hits_f32 = vector_search(
            &db,
            "mock-embed-v1",
            &deterministic_vec("sqlite wal"),
            None,
            None,
            5,
        )
        .unwrap();
        assert_eq!(hits_f32.len(), 2);
        assert_eq!(hits_f32[0].target_kind, "chunk");
        assert!(hits_f32[0].score > 0.99);

        // Force re-embed with i8 quantization -> 1 HTTP call, then vector search works on i8 too.
        cfg.quantize_i8 = true;
        let rep3 = embed_pending(
            &db,
            &cfg,
            EmbedParams {
                source: None,
                force: true,
            },
        )
        .unwrap();
        assert_eq!(rep3.items_embedded, 2);

        let hits_i8 = vector_search(
            &db,
            "mock-embed-v1",
            &deterministic_vec("auth bearer"),
            None,
            None,
            5,
        )
        .unwrap();
        assert_eq!(hits_i8[0].target_kind, "fact");
        assert!(hits_i8[0].score > 0.98);

        server.join().unwrap();
        assert_eq!(captured_auths.lock().unwrap().len(), 2);

        // SAFETY: clean up unique test-only environment variable.
        unsafe {
            std::env::remove_var(env_var);
        }
    }

    #[test]
    fn noop_provider_leaves_embeddings_empty() {
        let tmp = TempDir::new().unwrap();
        let vault_dir = tmp.path().join("vault");
        let db = Db::open(tmp.path().join("brain.db"), &vault_dir).unwrap();
        let cfg = EmbeddingConfig::default();
        let rep = embed_pending(&db, &cfg, EmbedParams::default()).unwrap();
        assert_eq!(rep.provider, "none");
        assert_eq!(rep.items_embedded, 0);
        assert!(!has_embeddings(&db, "", None).unwrap());
    }
}
