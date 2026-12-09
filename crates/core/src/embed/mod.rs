pub mod http;
pub mod vector;

use crate::config::EmbeddingConfig;
use crate::db::Db;
use crate::error::{BrainError, Result};
use crate::text::now_unix;
use crate::types::{EmbedParams, EmbedReport};
use rusqlite::{Connection, params};
use std::cmp::Ordering;
use std::collections::{BinaryHeap, HashMap};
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

/// Min-heap wrapper so `BinaryHeap` retains only the top-K highest-scoring hits in `O(K)` memory.
/// Ordering puts the WORST hit (lowest score, or on tie largest `(target_kind, target_id)`) at top.
#[derive(Debug, Clone)]
struct MinScoredHit(VectorHit);

impl PartialEq for MinScoredHit {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for MinScoredHit {}

impl PartialOrd for MinScoredHit {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for MinScoredHit {
    fn cmp(&self, other: &Self) -> Ordering {
        other
            .0
            .score
            .total_cmp(&self.0.score)
            .then_with(|| self.0.target_kind.cmp(&other.0.target_kind))
            .then_with(|| self.0.target_id.cmp(&other.0.target_id))
    }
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
/// Skips items whose `content_hash` already matches without materializing unchanged texts
/// unless `params.force` is set.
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

    let (to_embed, items_skipped) = {
        let conn = db.connect()?;
        let source_filter_id =
            match params.source.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                Some(src) => {
                    let id = Db::resolve_source_id(&conn, src)?
                        .ok_or_else(|| BrainError::NotFound(format!("source `{src}`")))?;
                    Some(id)
                }
                None => None,
            };
        collect_pending_items(&conn, &model, source_filter_id, params.force)?
    };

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

/// Quickly check whether any embeddings exist for `model` (and optional `source_id`) on an existing connection.
pub fn has_embeddings_on(conn: &Connection, model: &str, source_id: Option<i64>) -> Result<bool> {
    if model.trim().is_empty() {
        return Ok(false);
    }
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

/// Quickly check whether any embeddings exist for `model` (and optional `source_id`).
pub fn has_embeddings(db: &Db, model: &str, source_id: Option<i64>) -> Result<bool> {
    let conn = db.connect()?;
    has_embeddings_on(&conn, model, source_id)
}

/// In-process SIMD-friendly cosine scan over stored embeddings on an existing SQLite connection,
/// maintaining a bounded top-K `BinaryHeap` (`O(limit)` memory).
pub fn vector_search_on(
    conn: &Connection,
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
    let mut heap: BinaryHeap<MinScoredHit> = BinaryHeap::with_capacity(limit.min(1024) + 1);

    while let Some(row) = rows.next()? {
        let kind: &str = row.get_ref(0)?.as_str().unwrap_or("");
        let target_id: i64 = row.get(1)?;
        let sid: i64 = row.get(2)?;
        let quant: &str = row.get_ref(3)?.as_str().unwrap_or("f32");
        let blob: &[u8] = row.get_ref(4)?.as_blob().unwrap_or(&[]);

        let sim = match quant {
            "i8" => cosine_f32_with_blob_i8(query_vec, query_norm, blob),
            _ => cosine_f32_with_blob_f32(query_vec, query_norm, blob),
        };

        if sim > 0.0 && sim.is_finite() {
            let score = sim as f64;
            if heap.len() < limit {
                heap.push(MinScoredHit(VectorHit {
                    target_kind: kind.to_string(),
                    target_id,
                    source_id: sid,
                    score,
                }));
            } else if let Some(worst) = heap.peek() {
                let is_better = score
                    .total_cmp(&worst.0.score)
                    .then_with(|| worst.0.target_kind.as_str().cmp(kind))
                    .then_with(|| worst.0.target_id.cmp(&target_id))
                    == Ordering::Greater;
                if is_better {
                    heap.pop();
                    heap.push(MinScoredHit(VectorHit {
                        target_kind: kind.to_string(),
                        target_id,
                        source_id: sid,
                        score,
                    }));
                }
            }
        }
    }

    // `into_sorted_vec()` sorts ascending by `MinScoredHit::cmp`, which yields highest score first.
    Ok(heap.into_sorted_vec().into_iter().map(|e| e.0).collect())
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
    let conn = db.connect()?;
    vector_search_on(&conn, model, query_vec, source_id, target_kind, limit)
}

fn hash_parts(tag: &str, parts: &[&str]) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(tag.as_bytes());
    for part in parts {
        hasher.update(&[0u8]);
        hasher.update(part.as_bytes());
    }
    hasher.finalize().to_hex().to_string()
}

/// Collect ONLY items whose `content_hash` does not match `embeddings`, avoiding reading
/// `chunks.content` or allocating text strings for unchanged rows.
fn collect_pending_items(
    conn: &Connection,
    model: &str,
    source_filter_id: Option<i64>,
    force: bool,
) -> Result<(Vec<PendingItem>, usize)> {
    let mut items = Vec::new();
    let mut skipped = 0usize;

    // 1. Chunks: check `(title, heading_path, c.blake3)` against `embeddings.content_hash` first
    //    WITHOUT reading `chunks.content` for unchanged chunks!
    let mut dirty_chunks: Vec<(i64, i64, String)> = Vec::new();
    {
        let mut sql = String::from(
            "SELECT c.id, c.source_id, c.title, c.heading_path, c.blake3, e.content_hash
             FROM chunks c
             LEFT JOIN embeddings e
               ON e.target_kind = 'chunk' AND e.target_id = c.id AND e.model = ?1",
        );
        if source_filter_id.is_some() {
            sql.push_str(" WHERE c.source_id = ?2");
        }
        sql.push_str(" ORDER BY c.id ASC");

        let mut stmt = conn.prepare(&sql)?;
        let mut handle_row = |r: &rusqlite::Row<'_>| -> rusqlite::Result<()> {
            let id: i64 = r.get(0)?;
            let sid: i64 = r.get(1)?;
            let title = r.get_ref(2)?.as_str().unwrap_or("");
            let heading = r.get_ref(3)?.as_str().unwrap_or("");
            let chunk_blake3 = r.get_ref(4)?.as_str().unwrap_or("");
            let existing = r.get_ref(5)?.as_str_or_null()?;

            let content_hash = hash_parts("chunk_v1", &[title, heading, chunk_blake3]);
            if !force && existing.is_some_and(|h| h == content_hash) {
                skipped += 1;
            } else {
                dirty_chunks.push((id, sid, content_hash));
            }
            Ok(())
        };

        if let Some(sid) = source_filter_id {
            let mut rows = stmt.query(params![model, sid])?;
            while let Some(r) = rows.next()? {
                handle_row(r)?;
            }
        } else {
            let mut rows = stmt.query(params![model])?;
            while let Some(r) = rows.next()? {
                handle_row(r)?;
            }
        }
    }

    // Materialize `chunks.content` ONLY for dirty chunks.
    if !dirty_chunks.is_empty() {
        let mut hash_by_id: HashMap<i64, (i64, String)> = HashMap::with_capacity(dirty_chunks.len());
        for (id, sid, h) in &dirty_chunks {
            hash_by_id.insert(*id, (*sid, h.clone()));
        }

        for id_batch in dirty_chunks.chunks(200) {
            let placeholders = vec!["?"; id_batch.len()].join(", ");
            let sql = format!(
                "SELECT id, title, heading_path, content
                 FROM chunks
                 WHERE id IN ({placeholders})
                 ORDER BY id ASC"
            );
            let mut stmt = conn.prepare(&sql)?;
            let mut rows =
                stmt.query(rusqlite::params_from_iter(id_batch.iter().map(|(id, _, _)| *id)))?;
            while let Some(r) = rows.next()? {
                let id: i64 = r.get(0)?;
                let title = r.get_ref(1)?.as_str().unwrap_or("");
                let heading = r.get_ref(2)?.as_str().unwrap_or("");
                let content = r.get_ref(3)?.as_str().unwrap_or("");

                let mut text = String::with_capacity(title.len() + heading.len() + content.len() + 2);
                if !title.is_empty() {
                    text.push_str(title);
                    text.push('\n');
                }
                if !heading.is_empty() {
                    text.push_str(heading);
                    text.push('\n');
                }
                text.push_str(content);
                let text = truncate_chars(&text, MAX_EMBED_TEXT_CHARS);

                if let Some((sid, content_hash)) = hash_by_id.remove(&id) {
                    items.push(PendingItem {
                        target_kind: "chunk",
                        target_id: id,
                        source_id: sid,
                        text,
                        content_hash,
                    });
                }
            }
        }
    }

    // 2. Active facts: stream hashes from borrowed SQLite slices, allocate text ONLY when dirty.
    {
        let mut sql = String::from(
            "SELECT f.id, f.source_id, f.subject, f.predicate, f.object, f.rationale, e.content_hash
             FROM facts f
             LEFT JOIN embeddings e
               ON e.target_kind = 'fact' AND e.target_id = f.id AND e.model = ?1
             WHERE f.status = 'active'",
        );
        if source_filter_id.is_some() {
            sql.push_str(" AND f.source_id = ?2");
        }
        sql.push_str(" ORDER BY f.id ASC");

        let mut stmt = conn.prepare(&sql)?;
        let mut handle_row = |r: &rusqlite::Row<'_>| -> rusqlite::Result<()> {
            let id: i64 = r.get(0)?;
            let sid: i64 = r.get(1)?;
            let subj = r.get_ref(2)?.as_str().unwrap_or("");
            let pred = r.get_ref(3)?.as_str().unwrap_or("");
            let obj = r.get_ref(4)?.as_str().unwrap_or("");
            let rat = r.get_ref(5)?.as_str().unwrap_or("");
            let existing = r.get_ref(6)?.as_str_or_null()?;

            let content_hash = hash_parts("fact_v1", &[subj, pred, obj, rat]);
            if !force && existing.is_some_and(|h| h == content_hash) {
                skipped += 1;
                return Ok(());
            }

            let raw_text = if rat.is_empty() {
                format!("{subj} {pred} {obj}")
            } else {
                format!("{subj} {pred} {obj}. {rat}")
            };
            items.push(PendingItem {
                target_kind: "fact",
                target_id: id,
                source_id: sid,
                text: truncate_chars(&raw_text, MAX_EMBED_TEXT_CHARS),
                content_hash,
            });
            Ok(())
        };

        if let Some(sid) = source_filter_id {
            let mut rows = stmt.query(params![model, sid])?;
            while let Some(r) = rows.next()? {
                handle_row(r)?;
            }
        } else {
            let mut rows = stmt.query(params![model])?;
            while let Some(r) = rows.next()? {
                handle_row(r)?;
            }
        }
    }

    // 3. Symbols: stream hashes from borrowed SQLite slices, allocate text ONLY when dirty.
    {
        let mut sql = String::from(
            "SELECT sy.id, sy.source_id, sy.kind, sy.qualified_name, sy.signature, sy.doc_comment, e.content_hash
             FROM symbols sy
             LEFT JOIN embeddings e
               ON e.target_kind = 'symbol' AND e.target_id = sy.id AND e.model = ?1",
        );
        if source_filter_id.is_some() {
            sql.push_str(" WHERE sy.source_id = ?2");
        }
        sql.push_str(" ORDER BY sy.id ASC");

        let mut stmt = conn.prepare(&sql)?;
        let mut handle_row = |r: &rusqlite::Row<'_>| -> rusqlite::Result<()> {
            let id: i64 = r.get(0)?;
            let sid: i64 = r.get(1)?;
            let kind = r.get_ref(2)?.as_str().unwrap_or("");
            let qname = r.get_ref(3)?.as_str().unwrap_or("");
            let sig = r.get_ref(4)?.as_str().unwrap_or("");
            let doc = r.get_ref(5)?.as_str().unwrap_or("");
            let existing = r.get_ref(6)?.as_str_or_null()?;

            let content_hash = hash_parts("symbol_v1", &[kind, qname, sig, doc]);
            if !force && existing.is_some_and(|h| h == content_hash) {
                skipped += 1;
                return Ok(());
            }

            let mut raw_text = format!("{kind} {qname}");
            if !sig.is_empty() {
                raw_text.push('\n');
                raw_text.push_str(sig);
            }
            if !doc.is_empty() {
                raw_text.push('\n');
                raw_text.push_str(doc);
            }
            items.push(PendingItem {
                target_kind: "symbol",
                target_id: id,
                source_id: sid,
                text: truncate_chars(&raw_text, MAX_EMBED_TEXT_CHARS),
                content_hash,
            });
            Ok(())
        };

        if let Some(sid) = source_filter_id {
            let mut rows = stmt.query(params![model, sid])?;
            while let Some(r) = rows.next()? {
                handle_row(r)?;
            }
        } else {
            let mut rows = stmt.query(params![model])?;
            while let Some(r) = rows.next()? {
                handle_row(r)?;
            }
        }
    }

    Ok((items, skipped))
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
                ..Default::default()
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
                ..Default::default()
            },
        )
        .unwrap();

        let env_var = "RAVEN_BRAIN_TEST_EMBED_TOKEN_HTTP_MOCK";
        // SAFETY: unique test-only environment variable used exclusively by this test.
        unsafe {
            std::env::set_var(env_var, "test-secret-token-42");
        }

        // Expect 2 HTTP requests: first run (batch_size=4 for 2 items => 1 req), then force=true with i8 (1 req).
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
    fn bounded_top_k_heap_returns_exact_top_hits_with_deterministic_ties() {
        let tmp = TempDir::new().unwrap();
        let vault_dir = tmp.path().join("vault");
        let db = Db::open(tmp.path().join("brain.db"), &vault_dir).unwrap();

        let vault_src_id = Db::resolve_source_id(&db.connect().unwrap(), "vault")
            .unwrap()
            .unwrap();

        // Insert 30 embeddings with known cosine similarities against query `[1.0, 0.0]`.
        db.with_write_tx(|tx| {
            for i in 1i64..=30 {
                // Angles decrease as i increases, except ids 25 and 26 share identical best vector `[1.0, 0.0]`.
                let vec = if i == 25 || i == 26 {
                    vec![1.0_f32, 0.0_f32]
                } else {
                    let angle = (31 - i) as f32 * 0.04;
                    vec![angle.cos(), angle.sin()]
                };
                tx.execute(
                    "INSERT INTO embeddings(target_kind, target_id, source_id, model, dims, quant, vector, scale, content_hash, created_at)
                     VALUES ('chunk', ?1, ?2, 'heap-m', 2, 'f32', ?3, 1.0, 'h', 1)",
                    params![i, vault_src_id, encode_f32_le(&vec)],
                )?;
            }
            Ok(())
        })
        .unwrap();

        let hits = vector_search(&db, "heap-m", &[1.0, 0.0], None, None, 4).unwrap();
        assert_eq!(hits.len(), 4);
        // Tied perfect hits (25, 26) come first ordered by target_id ASC, then 30, then 29.
        let ids: Vec<i64> = hits.iter().map(|h| h.target_id).collect();
        assert_eq!(ids, vec![25, 26, 30, 29]);
        assert!(hits[0].score >= hits[1].score);
        assert!(hits[1].score > hits[2].score);
        assert!(hits[2].score > hits[3].score);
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
