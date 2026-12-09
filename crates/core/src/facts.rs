use crate::admission::{evaluate_fact, normalized_token_set, token_jaccard};
use crate::config::BrainConfig;
use crate::db::{Db, VAULT_SOURCE_NAME};
use crate::error::{BrainError, Result};
use crate::search;
use crate::search::rank::freshness_boost;
use crate::text::{
    normalize_slug, now_unix, split_identifiers, strip_verbatim_prefix, validate_source_segment,
};
use crate::types::*;
use crate::vault;
use rusqlite::{OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

const FACTS_JSONL_FILE: &str = "facts.jsonl";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum FactJournalEntry {
    Remember {
        #[serde(default)]
        fact_id: Option<i64>,
        source: String,
        #[serde(default)]
        page_slug: Option<String>,
        subject: String,
        predicate: String,
        object: String,
        #[serde(default)]
        rationale: String,
        #[serde(default = "default_confidence")]
        confidence: f64,
        #[serde(default)]
        taint: TaintLevel,
        #[serde(default)]
        pinned: bool,
        ts: i64,
    },
    Forget {
        #[serde(default)]
        fact_id: Option<i64>,
        #[serde(default)]
        source: Option<String>,
        #[serde(default)]
        subject: Option<String>,
        #[serde(default)]
        predicate: Option<String>,
        #[serde(default)]
        object: Option<String>,
        ts: i64,
    },
}

fn default_confidence() -> f64 {
    1.0
}

fn facts_jsonl_path(vault_dir: &Path) -> PathBuf {
    vault_dir.join(FACTS_JSONL_FILE)
}

fn append_journal_entry(vault_dir: &Path, entry: &FactJournalEntry) -> Result<()> {
    fs::create_dir_all(vault_dir)?;
    let path = facts_jsonl_path(vault_dir);
    let mut line = serde_json::to_string(entry)?;
    line.push('\n');

    let mut file = OpenOptions::new().create(true).append(true).open(&path)?;
    file.write_all(line.as_bytes())?;
    file.sync_all()?;
    Ok(())
}

fn normalize_and_validate_source(source: Option<&str>) -> Result<String> {
    match source.map(str::trim).filter(|s| !s.is_empty()) {
        Some(s) if s.eq_ignore_ascii_case("global") || s.eq_ignore_ascii_case(VAULT_SOURCE_NAME) => {
            Ok(VAULT_SOURCE_NAME.to_string())
        }
        Some(s) => validate_source_segment(s),
        None => Ok(VAULT_SOURCE_NAME.to_string()),
    }
}

fn ensure_source_in_tx(tx: &Transaction<'_>, vault_dir: &Path, name: &str) -> Result<i64> {
    let root = if name == VAULT_SOURCE_NAME {
        strip_verbatim_prefix(vault_dir)
    } else {
        strip_verbatim_prefix(&vault_dir.join(name))
    };
    // Delegates to Db::ensure_named_source which preserves existing `repo` sources without downgrading.
    Db::ensure_named_source(tx, name, SourceKind::Vault, &root.to_string_lossy())
}

fn resolve_page_id_in_tx(tx: &Transaction<'_>, slug: Option<&str>) -> Result<Option<i64>> {
    let Some(s) = slug else {
        return Ok(None);
    };
    let id = tx
        .query_row("SELECT id FROM pages WHERE slug = ?1", params![s], |r| {
            r.get(0)
        })
        .optional()?;
    Ok(id)
}

/// Persist a structured fact `(subject, predicate, object)` using default config.
pub fn remember(db: &Db, vault_dir: &Path, params: RememberParams) -> Result<RememberResult> {
    let cfg = BrainConfig::default();
    remember_with_config(db, vault_dir, &cfg, params)
}

/// Persist a structured fact `(subject, predicate, object)` with taint, pinning, and optional admission filtering.
///
/// Marks any conflicting active facts matching `(source_id, subject, predicate)` with a different
/// `object` as `superseded`, and appends an fsynced JSONL record to `vault/facts.jsonl` inside
/// the `BEGIN IMMEDIATE` write transaction so DB commit order and journal order stay serialized.
pub fn remember_with_config(
    db: &Db,
    vault_dir: &Path,
    config: &BrainConfig,
    params: RememberParams,
) -> Result<RememberResult> {
    let subject = params.subject.trim().to_string();
    let predicate = params.predicate.trim().to_string();
    let object = params.object.trim().to_string();

    if subject.is_empty() {
        return Err(BrainError::InvalidArgument(
            "fact `subject` cannot be empty".into(),
        ));
    }
    if predicate.is_empty() {
        return Err(BrainError::InvalidArgument(
            "fact `predicate` cannot be empty".into(),
        ));
    }
    if object.is_empty() {
        return Err(BrainError::InvalidArgument(
            "fact `object` cannot be empty".into(),
        ));
    }

    let raw_conf = params.confidence.unwrap_or(1.0);
    if !raw_conf.is_finite() {
        return Err(BrainError::InvalidArgument(
            "fact `confidence` must be a finite number".into(),
        ));
    }
    let confidence = raw_conf.clamp(0.0, 1.0);
    let rationale = params.rationale.unwrap_or_default().trim().to_string();
    let source_name = normalize_and_validate_source(params.source.as_deref())?;
    let page_slug = match params
        .page_slug
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => Some(normalize_slug(raw)?),
        None => None,
    };
    let taint = TaintLevel::infer(params.taint, Some(&source_name), &[]);
    let pinned = params.pinned;

    // Optional ingest admission gate (runs before taking write lock).
    let effective_mode = params.admission_mode.unwrap_or(config.admission.mode);
    let near_duplicate = if !params.force && effective_mode != AdmissionMode::Off {
        has_near_duplicate_fact(db, &source_name, &subject, &predicate, &object)?
    } else {
        false
    };
    let verdict = evaluate_fact(
        &subject,
        &predicate,
        &object,
        &rationale,
        taint,
        pinned,
        near_duplicate,
        &config.admission,
        params.admission_mode,
        params.force,
    );
    if verdict.mode == AdmissionMode::Enforce && !verdict.admitted {
        let reason = if verdict.reasons.is_empty() {
            "below admission signal threshold".to_string()
        } else {
            verdict.reasons.join(", ")
        };
        return Err(BrainError::AdmissionRejected {
            score: verdict.score,
            reason,
        });
    }

    let now = now_unix();

    let (fact, superseded_ids) = db.with_write_tx(|tx| {
        let source_id = ensure_source_in_tx(tx, vault_dir, &source_name)?;
        let page_id = resolve_page_id_in_tx(tx, page_slug.as_deref())?;

        // Find active facts with the same `(source_id, subject, predicate)`.
        let mut stmt = tx.prepare(
            "SELECT id, object, created_at, access_count
             FROM facts
             WHERE source_id = ?1 AND subject = ?2 AND predicate = ?3 AND status = 'active'
             ORDER BY id ASC",
        )?;
        let existing: Vec<(i64, String, i64, i64)> = stmt
            .query_map(params![source_id, subject, predicate], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        drop(stmt);

        let mut superseded_ids = Vec::new();
        let mut exact_match: Option<(i64, i64, i64)> = None;

        for (id, existing_obj, created_at, access_count) in existing {
            if existing_obj == object && exact_match.is_none() {
                exact_match = Some((id, created_at, access_count));
            } else {
                tx.execute(
                    "UPDATE facts SET status = 'superseded', updated_at = ?2 WHERE id = ?1",
                    params![id, now],
                )?;
                tx.execute(
                    "DELETE FROM embeddings WHERE target_kind = 'fact' AND target_id = ?1",
                    params![id],
                )?;
                superseded_ids.push(id);
            }
        }

        let pinned_int = if pinned { 1i64 } else { 0i64 };
        let (fact_id, created_at, access_count) =
            if let Some((eid, created, accesses)) = exact_match {
                tx.execute(
                    "UPDATE facts
                     SET page_id = COALESCE(?2, page_id),
                         rationale = ?3,
                         confidence = ?4,
                         updated_at = ?5,
                         taint = ?6,
                         pinned = ?7
                     WHERE id = ?1",
                    params![
                        eid,
                        page_id,
                        rationale,
                        confidence,
                        now,
                        taint.as_str(),
                        pinned_int
                    ],
                )?;
                (eid, created, accesses)
            } else {
                tx.execute(
                    "INSERT INTO facts(source_id, page_id, subject, predicate, object, rationale, confidence, status, created_at, updated_at, last_accessed_at, access_count, taint, pinned)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'active', ?8, ?8, ?8, 0, ?9, ?10)",
                    params![
                        source_id,
                        page_id,
                        subject,
                        predicate,
                        object,
                        rationale,
                        confidence,
                        now,
                        taint.as_str(),
                        pinned_int
                    ],
                )?;
                (tx.last_insert_rowid(), now, 0i64)
            };

        let resolved_page_slug: Option<String> = match page_id {
            Some(pid) => tx
                .query_row("SELECT slug FROM pages WHERE id = ?1", params![pid], |r| {
                    r.get(0)
                })
                .optional()?,
            None => tx
                .query_row(
                    "SELECT p.slug FROM facts f JOIN pages p ON p.id = f.page_id WHERE f.id = ?1",
                    params![fact_id],
                    |r| r.get(0),
                )
                .optional()?,
        };

        let fact = FactRecord {
            id: fact_id,
            source: source_name.clone(),
            page_slug: resolved_page_slug,
            subject: subject.clone(),
            predicate: predicate.clone(),
            object: object.clone(),
            rationale: rationale.clone(),
            confidence,
            status: FactStatus::Active,
            created_at,
            updated_at: now,
            access_count,
            taint,
            pinned,
        };

        // Append + fsync journal INSIDE the BEGIN IMMEDIATE tx so DB and journal share lock order.
        append_journal_entry(
            vault_dir,
            &FactJournalEntry::Remember {
                fact_id: Some(fact.id),
                source: fact.source.clone(),
                page_slug: page_slug.clone().or_else(|| fact.page_slug.clone()),
                subject: fact.subject.clone(),
                predicate: fact.predicate.clone(),
                object: fact.object.clone(),
                rationale: fact.rationale.clone(),
                confidence: fact.confidence,
                taint: fact.taint,
                pinned: fact.pinned,
                ts: now,
            },
        )?;

        Ok((fact, superseded_ids))
    })?;

    Ok(RememberResult {
        fact,
        superseded_ids,
        admission: if verdict.mode == AdmissionMode::Off {
            None
        } else {
            Some(verdict)
        },
    })
}

fn has_near_duplicate_fact(
    db: &Db,
    source_name: &str,
    subject: &str,
    predicate: &str,
    object: &str,
) -> Result<bool> {
    let conn = db.connect()?;
    let Some(source_id) = Db::resolve_source_id(&conn, source_name)? else {
        return Ok(false);
    };
    let incoming_tokens = normalized_token_set(&format!("{subject} {predicate} {object}"));
    if incoming_tokens.len() < 3 {
        return Ok(false);
    }
    let mut stmt = conn.prepare(
        "SELECT subject, predicate, object
         FROM facts
         WHERE source_id = ?1 AND status = 'active'
         ORDER BY updated_at DESC
         LIMIT 50",
    )?;
    let rows = stmt.query_map(params![source_id], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
        ))
    })?;
    for row in rows {
        let (s, p, o) = row?;
        // Updating the same (subject, predicate) with a new object is a legitimate supersession,
        // not duplicate spam! Only flag exact triple matches or distinct near-duplicate triples.
        if s.eq_ignore_ascii_case(subject)
            && p.eq_ignore_ascii_case(predicate)
            && !o.eq_ignore_ascii_case(object)
        {
            continue;
        }
        let existing_tokens = normalized_token_set(&format!("{s} {p} {o}"));
        if token_jaccard(&incoming_tokens, &existing_tokens) >= 0.90 {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Recall structured facts scored by term match, confidence, recency, and access count,
/// updating `last_accessed_at` & `access_count`, combined with top chunk hits from `search::search`.
pub fn recall(db: &Db, config: &BrainConfig, params: RecallParams) -> Result<RecallResponse> {
    let limit = params.limit.unwrap_or(config.search.limit).clamp(1, 100);
    let source_filter = params
        .source
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| {
            if s.eq_ignore_ascii_case("global") {
                VAULT_SOURCE_NAME.to_string()
            } else {
                s.to_string()
            }
        });

    let query_trimmed = params.query.trim();
    let query_lower = query_trimmed.to_lowercase();
    let query_terms = extract_recall_terms(query_trimmed);
    let now = now_unix();
    let half_life_days = params
        .half_life_days
        .unwrap_or(config.search.freshness_half_life_days);

    let candidates: Vec<(FactRecord, f64)> = {
        let conn = db.connect()?;
        let mut sql = String::from(
            "SELECT f.id, s.name, p.slug, f.subject, f.predicate, f.object, f.rationale,
                    f.confidence, f.status, f.created_at, f.updated_at, f.access_count,
                    f.taint, f.pinned, f.last_accessed_at
             FROM facts f
             JOIN sources s ON s.id = f.source_id
             LEFT JOIN pages p ON p.id = f.page_id
             WHERE ",
        );
        if params.include_superseded {
            sql.push_str("f.status IN ('active', 'superseded')");
        } else {
            sql.push_str("f.status = 'active'");
        }

        let mut sql_params: Vec<rusqlite::types::Value> = Vec::new();
        if let Some(ref src) = source_filter {
            sql.push_str(" AND s.name = ?");
            sql_params.push(rusqlite::types::Value::Text(src.clone()));
        }
        if let Some(taint_filter) = params.taint {
            sql.push_str(" AND f.taint = ?");
            sql_params.push(rusqlite::types::Value::Text(
                taint_filter.as_str().to_string(),
            ));
        }
        if params.exclude_untrusted {
            sql.push_str(" AND f.taint != 'untrusted'");
        }

        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(sql_params), |r| {
            Ok((vault::map_fact_row(r)?, r.get::<_, i64>(14)?))
        })?;

        let mut scored = Vec::new();
        for r in rows {
            let (fact, last_accessed_at) = r?;
            if let Some(score) = score_fact(
                &fact,
                last_accessed_at,
                &query_lower,
                &query_terms,
                now,
                half_life_days,
            ) {
                scored.push((fact, score));
            }
        }
        scored
    };

    let mut ranked = candidates;
    ranked.sort_by(|a, b| {
        b.1.total_cmp(&a.1)
            .then_with(|| b.0.updated_at.cmp(&a.0.updated_at))
            .then_with(|| b.0.id.cmp(&a.0.id))
    });
    ranked.truncate(limit);

    let mut facts_out: Vec<FactRecord> = ranked.into_iter().map(|(f, _)| f).collect();

    // Update `last_accessed_at` and `access_count` for recalled facts.
    if !facts_out.is_empty() {
        let ids: Vec<i64> = facts_out.iter().map(|f| f.id).collect();
        db.with_write_tx(|tx| {
            let mut stmt = tx.prepare(
                "UPDATE facts
                 SET last_accessed_at = ?2, access_count = access_count + 1
                 WHERE id = ?1",
            )?;
            for id in &ids {
                stmt.execute(params![id, now])?;
            }
            Ok(())
        })?;
        for f in &mut facts_out {
            f.access_count += 1;
        }
    }

    // Combine with top matching vault/doc chunks via `search::search`.
    let chunks = if query_trimmed.is_empty() {
        Vec::new()
    } else {
        search::search(
            db,
            config,
            SearchParams {
                query: params.query.clone(),
                source: source_filter,
                kind: Some("chunk".to_string()),
                lang: None,
                limit: Some(limit),
                snippet_chars: None,
                exclude_untrusted: params.exclude_untrusted,
                taint: params.taint,
                half_life_days: params.half_life_days,
            },
        )?
        .hits
    };

    Ok(RecallResponse {
        query: params.query,
        facts: facts_out,
        chunks,
        untrusted_note: UNTRUSTED_DATA_NOTE,
    })
}

fn extract_recall_terms(query: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for raw in query.split_whitespace() {
        let lower = raw
            .trim_matches(|c: char| !c.is_alphanumeric() && c != '_' && c != '-' && c != '/')
            .to_lowercase();
        if !lower.is_empty() && seen.insert(lower.clone()) {
            out.push(lower);
        }
    }
    for tok in split_identifiers(query).split_whitespace() {
        let lower = tok.to_lowercase();
        if !lower.is_empty() && seen.insert(lower.clone()) {
            out.push(lower);
        }
    }
    out
}

fn score_fact(
    fact: &FactRecord,
    last_accessed_at: i64,
    query_lower: &str,
    terms: &[String],
    now: i64,
    half_life_days: f64,
) -> Option<f64> {
    let term_score = if terms.is_empty() {
        1.0
    } else {
        let subj_l = format!(
            "{} {}",
            fact.subject.to_lowercase(),
            split_identifiers(&fact.subject)
        );
        let pred_l = format!(
            "{} {}",
            fact.predicate.to_lowercase(),
            split_identifiers(&fact.predicate)
        );
        let obj_l = format!(
            "{} {}",
            fact.object.to_lowercase(),
            split_identifiers(&fact.object)
        );
        let rat_l = format!(
            "{} {}",
            fact.rationale.to_lowercase(),
            split_identifiers(&fact.rationale)
        );
        let full_raw = format!(
            "{} {} {} {}",
            fact.subject.to_lowercase(),
            fact.predicate.to_lowercase(),
            fact.object.to_lowercase(),
            fact.rationale.to_lowercase()
        );

        let mut matched_terms = 0usize;
        let mut weighted_hits = 0.0_f64;

        for term in terms {
            let mut hit = false;
            if subj_l.contains(term.as_str()) {
                weighted_hits += 3.0;
                hit = true;
            }
            if obj_l.contains(term.as_str()) {
                weighted_hits += 2.5;
                hit = true;
            }
            if pred_l.contains(term.as_str()) {
                weighted_hits += 2.0;
                hit = true;
            }
            if rat_l.contains(term.as_str()) {
                weighted_hits += 1.0;
                hit = true;
            }
            if hit {
                matched_terms += 1;
            }
        }

        if matched_terms == 0 {
            return None;
        }

        let coverage = (matched_terms as f64) / (terms.len() as f64);
        let phrase_bonus = if !query_lower.is_empty() && full_raw.contains(query_lower) {
            1.5
        } else {
            0.0
        };
        coverage * 2.0 + (weighted_hits / (terms.len() as f64)) + phrase_bonus
    };

    let conf_boost = 0.40 * fact.confidence.clamp(0.0, 1.0);
    let recency_boost = freshness_boost(
        fact.updated_at,
        last_accessed_at,
        now,
        fact.pinned,
        half_life_days,
        0.35,
    );
    let access_boost =
        0.15 * ((1.0 + fact.access_count.max(0) as f64).ln() / (1.0 + 50.0_f64).ln()).min(1.0);

    let mut total = term_score + conf_boost + recency_boost + access_boost;
    if fact.status == FactStatus::Superseded {
        total *= 0.65;
    }
    Some(total)
}

/// Soft-forget a structured fact (appending a tombstone to `vault/facts.jsonl` inside the write tx)
/// and/or delete a vault page by `slug`.
pub fn forget(db: &Db, vault_dir: &Path, params: ForgetParams) -> Result<ForgetResult> {
    if params.fact_id.is_none()
        && params
            .slug
            .as_deref()
            .map(str::trim)
            .is_none_or(str::is_empty)
    {
        return Err(BrainError::InvalidArgument(
            "forget requires either `fact_id` or `slug`".into(),
        ));
    }

    let mut forgotten_fact_id = None;
    let mut deleted_slug = None;
    let mut changed = false;

    if let Some(fid) = params.fact_id {
        let now = now_unix();
        let did_forget: bool = db.with_write_tx(|tx| {
            let existing: Option<(String, String, String, String, String)> = tx
                .query_row(
                    "SELECT s.name, f.subject, f.predicate, f.object, f.status
                     FROM facts f
                     JOIN sources s ON s.id = f.source_id
                     WHERE f.id = ?1",
                    params![fid],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
                )
                .optional()?;

            let Some((source, subject, predicate, object, status)) = existing else {
                return Ok(false);
            };
            if status == "forgotten" {
                return Ok(false);
            }

            tx.execute(
                "UPDATE facts SET status = 'forgotten', updated_at = ?2 WHERE id = ?1",
                params![fid, now],
            )?;
            tx.execute(
                "DELETE FROM embeddings WHERE target_kind = 'fact' AND target_id = ?1",
                params![fid],
            )?;

            // Append + fsync tombstone INSIDE the write tx to match DB commit order.
            append_journal_entry(
                vault_dir,
                &FactJournalEntry::Forget {
                    fact_id: Some(fid),
                    source: Some(source),
                    subject: Some(subject),
                    predicate: Some(predicate),
                    object: Some(object),
                    ts: now,
                },
            )?;
            Ok(true)
        })?;

        if did_forget {
            forgotten_fact_id = Some(fid);
            changed = true;
        }
    }

    if let Some(raw_slug) = params.slug.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let norm_slug = normalize_slug(raw_slug)?;
        if vault::delete_page(db, vault_dir, &norm_slug)? {
            deleted_slug = Some(norm_slug);
            changed = true;
        }
    }

    Ok(ForgetResult {
        forgotten_fact_id,
        deleted_slug,
        changed,
    })
}

/// Replay `vault/facts.jsonl` cleanly into an empty `facts` table (`doctor --rebuild`).
///
/// Refuses to replay into a non-empty `facts` table, tracks `orig_fact_id -> replayed_id`,
/// and scopes fallback `Forget` tombstones to a single matching row (`ORDER BY id ASC LIMIT 1`).
pub fn replay_facts_jsonl(db: &Db, vault_dir: &Path) -> Result<usize> {
    let path = facts_jsonl_path(vault_dir);
    if !path.exists() {
        return Ok(0);
    }

    let file = fs::File::open(&path)?;
    let reader = BufReader::new(file);
    let mut entries = Vec::new();
    for (line_idx, line_res) in reader.lines().enumerate() {
        let line = line_res?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        match serde_json::from_str::<FactJournalEntry>(trimmed) {
            Ok(entry) => entries.push(entry),
            Err(err) => {
                tracing::warn!(
                    "skipping malformed line {} in {}: {err}",
                    line_idx + 1,
                    path.display()
                );
            }
        }
    }

    if entries.is_empty() {
        return Ok(0);
    }

    let replayed = db.with_write_tx(|tx| {
        let existing_count: i64 =
            tx.query_row("SELECT COUNT(*) FROM facts", [], |r| r.get(0))?;
        if existing_count > 0 {
            return Err(BrainError::InvalidArgument(format!(
                "cannot replay `{}` into non-empty `facts` table ({existing_count} rows exist)",
                path.display()
            )));
        }

        let mut id_map: HashMap<i64, i64> = HashMap::new();
        let mut count = 0usize;

        for entry in &entries {
            match entry {
                FactJournalEntry::Remember {
                    fact_id,
                    source,
                    page_slug,
                    subject,
                    predicate,
                    object,
                    rationale,
                    confidence,
                    taint,
                    pinned,
                    ts,
                } => {
                    let source_name = match normalize_and_validate_source(Some(source)) {
                        Ok(valid) => valid,
                        Err(err) => {
                            tracing::warn!("skipping journal entry with invalid source `{source}`: {err}");
                            continue;
                        }
                    };
                    let source_id = ensure_source_in_tx(tx, vault_dir, &source_name)?;
                    let norm_page = page_slug.as_deref().and_then(|s| normalize_slug(s).ok());
                    let page_id = resolve_page_id_in_tx(tx, norm_page.as_deref())?;
                    let conf = if confidence.is_finite() {
                        confidence.clamp(0.0, 1.0)
                    } else {
                        1.0
                    };

                    // Supersede conflicting active facts for `(source_id, subject, predicate)`.
                    let mut stmt = tx.prepare(
                        "SELECT id, object FROM facts
                         WHERE source_id = ?1 AND subject = ?2 AND predicate = ?3 AND status = 'active'
                         ORDER BY id ASC",
                    )?;
                    let active_rows: Vec<(i64, String)> = stmt
                        .query_map(params![source_id, subject, predicate], |r| {
                            Ok((r.get(0)?, r.get(1)?))
                        })?
                        .collect::<std::result::Result<Vec<_>, _>>()?;
                    drop(stmt);

                    let mut exact_id = None;
                    for (id, existing_obj) in active_rows {
                        if existing_obj == *object && exact_id.is_none() {
                            exact_id = Some(id);
                        } else {
                            tx.execute(
                                "UPDATE facts SET status = 'superseded', updated_at = ?2 WHERE id = ?1",
                                params![id, ts],
                            )?;
                        }
                    }

                    let pinned_int = if *pinned { 1i64 } else { 0i64 };
                    let replayed_id = if let Some(eid) = exact_id {
                        tx.execute(
                            "UPDATE facts
                             SET page_id = COALESCE(?2, page_id),
                                 rationale = ?3,
                                 confidence = ?4,
                                 updated_at = ?5,
                                 taint = ?6,
                                 pinned = ?7
                             WHERE id = ?1",
                            params![eid, page_id, rationale, conf, ts, taint.as_str(), pinned_int],
                        )?;
                        eid
                    } else {
                        let id_available = match fact_id {
                            Some(fid) if *fid > 0 => tx
                                .query_row(
                                    "SELECT EXISTS(SELECT 1 FROM facts WHERE id = ?1)",
                                    params![fid],
                                    |r| r.get::<_, i64>(0),
                                )? == 0,
                            _ => false,
                        };
                        if id_available && let Some(fid) = fact_id {
                            tx.execute(
                                "INSERT INTO facts(id, source_id, page_id, subject, predicate, object, rationale, confidence, status, created_at, updated_at, last_accessed_at, access_count, taint, pinned)
                                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'active', ?9, ?9, ?9, 0, ?10, ?11)",
                                params![
                                    fid,
                                    source_id,
                                    page_id,
                                    subject,
                                    predicate,
                                    object,
                                    rationale,
                                    conf,
                                    ts,
                                    taint.as_str(),
                                    pinned_int
                                ],
                            )?;
                            *fid
                        } else {
                            tx.execute(
                                "INSERT INTO facts(source_id, page_id, subject, predicate, object, rationale, confidence, status, created_at, updated_at, last_accessed_at, access_count, taint, pinned)
                                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'active', ?8, ?8, ?8, 0, ?9, ?10)",
                                params![
                                    source_id,
                                    page_id,
                                    subject,
                                    predicate,
                                    object,
                                    rationale,
                                    conf,
                                    ts,
                                    taint.as_str(),
                                    pinned_int
                                ],
                            )?;
                            tx.last_insert_rowid()
                        }
                    };

                    if let Some(orig_fid) = fact_id {
                        id_map.insert(*orig_fid, replayed_id);
                    }
                    count += 1;
                }
                FactJournalEntry::Forget {
                    fact_id,
                    source,
                    subject,
                    predicate,
                    object,
                    ts,
                } => {
                    let mut updated = 0usize;
                    if let Some(orig_fid) = fact_id {
                        let target_id = id_map.get(orig_fid).copied().unwrap_or(*orig_fid);
                        updated = tx.execute(
                            "UPDATE facts SET status = 'forgotten', updated_at = ?2 WHERE id = ?1",
                            params![target_id, ts],
                        )?;
                    }
                    if updated == 0
                        && let (Some(subj), Some(pred), Some(obj)) = (subject, predicate, object)
                        && let Ok(src_name) = normalize_and_validate_source(source.as_deref())
                        && let Some(sid) = Db::resolve_source_id(tx, &src_name)?
                    {
                        // Limit fallback Forget to a single oldest non-forgotten row so forgetting
                        // an older superseded triple never deletes a later re-remembered active fact.
                        tx.execute(
                            "UPDATE facts
                             SET status = 'forgotten', updated_at = ?5
                             WHERE id = (
                                 SELECT id FROM facts
                                 WHERE source_id = ?1
                                   AND subject = ?2
                                   AND predicate = ?3
                                   AND object = ?4
                                   AND status != 'forgotten'
                                 ORDER BY id ASC
                                 LIMIT 1
                             )",
                            params![sid, subj, pred, obj, ts],
                        )?;
                    }
                    count += 1;
                }
            }
        }
        Ok(count)
    })?;

    Ok(replayed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::{index_vault, put_page};
    use tempfile::TempDir;

    fn test_env() -> (TempDir, Db, PathBuf) {
        let tmp = TempDir::new().unwrap();
        let vault_dir = tmp.path().join("vault");
        let db = Db::open(tmp.path().join("brain.db"), &vault_dir).unwrap();
        (tmp, db, vault_dir)
    }

    #[test]
    fn validates_remember_sources_and_forget_arguments() {
        let (_tmp, db, vault_dir) = test_env();
        assert!(matches!(
            remember(
                &db,
                &vault_dir,
                RememberParams {
                    subject: "  ".into(),
                    predicate: "uses".into(),
                    object: "wal".into(),
                    rationale: None,
                    source: None,
                    page_slug: None,
                    confidence: None,
                    ..Default::default()
                }
            ),
            Err(BrainError::InvalidArgument(_))
        ));
        // Reject path-traversal and reserved source segments.
        for bad_src in ["../../etc", "CON", "foo/bar", ".hidden"] {
            assert!(
                matches!(
                    remember(
                        &db,
                        &vault_dir,
                        RememberParams {
                            subject: "s".into(),
                            predicate: "p".into(),
                            object: "o".into(),
                            rationale: None,
                            source: Some(bad_src.into()),
                            page_slug: None,
                            confidence: None,
                            ..Default::default()
                        }
                    ),
                    Err(BrainError::InvalidArgument(_))
                ),
                "expected invalid source `{bad_src}` to be rejected"
            );
        }
        assert!(matches!(
            forget(
                &db,
                &vault_dir,
                ForgetParams {
                    fact_id: None,
                    slug: None,
                }
            ),
            Err(BrainError::InvalidArgument(_))
        ));
    }

    #[test]
    fn remember_preserves_existing_repo_source_kind() {
        let (_tmp, db, vault_dir) = test_env();
        db.with_write_tx(|tx| {
            Db::ensure_named_source(tx, "my-repo", SourceKind::Repo, "/code/my-repo")
        })
        .unwrap();

        remember(
            &db,
            &vault_dir,
            RememberParams {
                subject: "my-repo".into(),
                predicate: "uses".into(),
                object: "rust".into(),
                rationale: None,
                source: Some("my-repo".into()),
                page_slug: None,
                confidence: Some(1.0),
                ..Default::default()
            },
        )
        .unwrap();

        let statuses = db.list_source_statuses().unwrap();
        let repo = statuses.iter().find(|s| s.name == "my-repo").unwrap();
        assert_eq!(repo.kind, SourceKind::Repo);
        assert_eq!(repo.root_path, "/code/my-repo");
    }

    #[test]
    fn replay_guards_non_empty_table_maps_ids_and_limits_fallback_forget() {
        let (tmp, db, vault_dir) = test_env();
        let cfg = BrainConfig::default();

        // Populate 1 fact -> replaying into non-empty DB must error!
        remember(
            &db,
            &vault_dir,
            RememberParams {
                subject: "guard".into(),
                predicate: "state".into(),
                object: "non-empty".into(),
                rationale: None,
                source: None,
                page_slug: None,
                confidence: None,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(matches!(
            replay_facts_jsonl(&db, &vault_dir),
            Err(BrainError::InvalidArgument(_))
        ));

        // Now test a custom journal exercising:
        // 1) Remembering (svc, mode, A) with id=10 -> superseded by (svc, mode, B) -> re-remembered (svc, mode, A) with id=30
        // 2) Fallback Forget (no fact_id) for (svc, mode, A) -> must only forget the oldest superseded row (id=10), leaving active id=30 intact!
        // 3) Remember (x, y, z) with colliding orig_fact_id=10 -> remapped to new id -> Forget(fact_id=10) forgets remapped row via `id_map`!
        let db_path = tmp.path().join("replay_test.db");
        let replay_vault = tmp.path().join("replay_vault");
        let fresh_db = Db::open(db_path, &replay_vault).unwrap();

        let journal_lines = [
            serde_json::json!({"op":"remember","fact_id":10,"source":"vault","subject":"svc","predicate":"mode","object":"A","ts":100}),
            serde_json::json!({"op":"remember","fact_id":20,"source":"vault","subject":"svc","predicate":"mode","object":"B","ts":200}),
            serde_json::json!({"op":"remember","fact_id":30,"source":"vault","subject":"svc","predicate":"mode","object":"A","ts":300}),
            serde_json::json!({"op":"forget","source":"vault","subject":"svc","predicate":"mode","object":"A","ts":400}),
            serde_json::json!({"op":"remember","fact_id":10,"source":"vault","subject":"remapped","predicate":"k","object":"v","ts":500}),
            serde_json::json!({"op":"forget","fact_id":10,"ts":600}),
        ];
        let mut content = String::new();
        for j in &journal_lines {
            content.push_str(&j.to_string());
            content.push('\n');
        }
        fs::write(replay_vault.join("facts.jsonl"), content).unwrap();

        let count = replay_facts_jsonl(&fresh_db, &replay_vault).unwrap();
        assert_eq!(count, 6);

        // Active (svc, mode, A) at id=30 MUST still be active!
        let rec = recall(
            &fresh_db,
            &cfg,
            RecallParams {
                query: "svc".into(),
                source: None,
                include_superseded: false,
                limit: Some(10),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(rec.facts.len(), 1);
        assert_eq!(rec.facts[0].id, 30);
        assert_eq!(rec.facts[0].object, "A");
        assert_eq!(rec.facts[0].status, FactStatus::Active);

        // Remapped fact was forgotten cleanly via `id_map`!
        let rec_remapped = recall(
            &fresh_db,
            &cfg,
            RecallParams {
                query: "remapped".into(),
                source: None,
                include_superseded: true,
                limit: Some(10),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(rec_remapped.facts.is_empty());
    }

    #[test]
    fn remember_supersedes_recall_scores_and_updates_access_and_rebuilds_from_jsonl() {
        let (tmp, db, vault_dir) = test_env();
        let cfg = BrainConfig::default();

        put_page(
            &db,
            &vault_dir,
            PutPageParams {
                slug: "arch/db".into(),
                title: "Database Architecture".into(),
                body: "# Database\n\nSQLite WAL mode is required for concurrent readers.\n".into(),
                kind: PageKind::Decision,
                tags: vec!["sqlite".into()],
                source: None,
                summary: None,
                ..Default::default()
            },
        )
        .unwrap();

        // Remember initial fact, then supersede it with a newer value.
        let r1 = remember(
            &db,
            &vault_dir,
            RememberParams {
                subject: "raven-brain".into(),
                predicate: "storage_engine".into(),
                object: "PostgreSQL".into(),
                rationale: Some("Early draft".into()),
                source: None,
                page_slug: Some("arch/db".into()),
                confidence: Some(0.6),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(r1.superseded_ids.is_empty());

        let r2 = remember(
            &db,
            &vault_dir,
            RememberParams {
                subject: "raven-brain".into(),
                predicate: "storage_engine".into(),
                object: "SQLite WAL".into(),
                rationale: Some("Zero external runtime deps".into()),
                source: None,
                page_slug: Some("arch/db".into()),
                confidence: Some(0.98),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(r2.superseded_ids, vec![r1.fact.id]);
        assert_eq!(r2.fact.page_slug.as_deref(), Some("arch/db"));

        // Remember a third fact that we will explicitly forget.
        let r3 = remember(
            &db,
            &vault_dir,
            RememberParams {
                subject: "raven-brain".into(),
                predicate: "temporary_flag".into(),
                object: "enabled".into(),
                rationale: None,
                source: None,
                page_slug: None,
                confidence: Some(0.9),
                ..Default::default()
            },
        )
        .unwrap();

        let forgot = forget(
            &db,
            &vault_dir,
            ForgetParams {
                fact_id: Some(r3.fact.id),
                slug: None,
            },
        )
        .unwrap();
        assert!(forgot.changed);
        assert_eq!(forgot.forgotten_fact_id, Some(r3.fact.id));

        // Recall excludes superseded & forgotten by default, updates access_count, and includes chunk hits.
        let rec1 = recall(
            &db,
            &cfg,
            RecallParams {
                query: "SQLite WAL".into(),
                source: None,
                include_superseded: false,
                limit: Some(5),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(rec1.facts.len(), 1);
        assert_eq!(rec1.facts[0].id, r2.fact.id);
        assert_eq!(rec1.facts[0].access_count, 1);
        assert!(!rec1.chunks.is_empty());
        assert_eq!(rec1.chunks[0].slug.as_deref(), Some("arch/db"));

        // Second recall increments access_count again; `include_superseded` surfaces r1 too (never r3).
        let rec2 = recall(
            &db,
            &cfg,
            RecallParams {
                query: "raven-brain".into(),
                source: None,
                include_superseded: true,
                limit: Some(10),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(rec2.facts.len(), 2);
        assert_eq!(rec2.facts[0].id, r2.fact.id);
        assert_eq!(rec2.facts[0].access_count, 2);
        assert_eq!(rec2.facts[1].id, r1.fact.id);
        assert_eq!(rec2.facts[1].status, FactStatus::Superseded);

        // Simulate `doctor --rebuild`: wipe brain.db completely and replay vault + facts.jsonl!
        let db_path = tmp.path().join("brain.db");
        drop(db);
        for suffix in ["", "-wal", "-shm"] {
            let p = PathBuf::from(format!("{}{}", db_path.display(), suffix));
            if p.exists() {
                fs::remove_file(p).unwrap();
            }
        }
        let fresh_db = Db::open(db_path, &vault_dir).unwrap();
        let vrep = index_vault(&fresh_db, &vault_dir, true).unwrap();
        assert_eq!(vrep.files_indexed, 1);

        let replayed = replay_facts_jsonl(&fresh_db, &vault_dir).unwrap();
        assert_eq!(replayed, 4); // 3 remembers + 1 forget tombstone

        // Verify exact state after rebuild: r2 active & linked to `arch/db`, r1 superseded, r3 forgotten.
        let rec_after = recall(
            &fresh_db,
            &cfg,
            RecallParams {
                query: "raven-brain".into(),
                source: None,
                include_superseded: true,
                limit: Some(10),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(rec_after.facts.len(), 2);
        assert_eq!(rec_after.facts[0].object, "SQLite WAL");
        assert_eq!(rec_after.facts[0].status, FactStatus::Active);
        assert_eq!(rec_after.facts[0].page_slug.as_deref(), Some("arch/db"));
        assert_eq!(rec_after.facts[1].object, "PostgreSQL");
        assert_eq!(rec_after.facts[1].status, FactStatus::Superseded);

        // Forget by slug delegates to `vault::delete_page`.
        let forgot_page = forget(
            &fresh_db,
            &vault_dir,
            ForgetParams {
                fact_id: None,
                slug: Some("arch/db".into()),
            },
        )
        .unwrap();
        assert!(forgot_page.changed);
        assert_eq!(forgot_page.deleted_slug.as_deref(), Some("arch/db"));
        assert!(!vault_dir.join("global/arch/db.md").exists());
    }

    #[test]
    fn brain_doctor_rebuild_round_trips_pages_links_and_facts() {
        let tmp = TempDir::new().unwrap();
        let brain = crate::Brain::init(Some(tmp.path().to_path_buf())).unwrap();

        brain
            .put_page(PutPageParams {
                slug: "ops/runbook".into(),
                title: "Ops Runbook".into(),
                body: "# Runbook\n\nSee [[ops/alerts]] before restarting.\n".into(),
                kind: PageKind::Doc,
                tags: vec!["ops".into()],
                source: None,
                summary: None,
                ..Default::default()
            })
            .unwrap();
        brain
            .put_page(PutPageParams {
                slug: "ops/alerts".into(),
                title: "Ops Alerts".into(),
                body: "# Alerts\n\nAlert routing details.\n".into(),
                kind: PageKind::Note,
                tags: vec!["ops".into()],
                source: None,
                summary: None,
                ..Default::default()
            })
            .unwrap();
        let f1 = brain
            .remember(RememberParams {
                subject: "alerting".into(),
                predicate: "channel".into(),
                object: "ntfy".into(),
                rationale: Some("Fast push notifications".into()),
                source: None,
                page_slug: Some("ops/alerts".into()),
                confidence: Some(0.95),
                ..Default::default()
            })
            .unwrap();
        let f2 = brain
            .remember(RememberParams {
                subject: "temp".into(),
                predicate: "value".into(),
                object: "drop-me".into(),
                rationale: None,
                source: None,
                page_slug: None,
                confidence: None,
                ..Default::default()
            })
            .unwrap();
        brain
            .forget(ForgetParams {
                fact_id: Some(f2.fact.id),
                slug: None,
            })
            .unwrap();

        let doc = brain.doctor(true).unwrap();
        assert!(doc.integrity_ok);
        assert!(doc.rebuilt);
        assert_eq!(doc.pages_reindexed, 2);
        assert_eq!(doc.facts_replayed, 3);

        let page = brain.get_page("ops/alerts").unwrap();
        assert_eq!(page.backlinks.len(), 1);
        assert_eq!(page.backlinks[0].src_slug, "ops/runbook");
        assert_eq!(page.linked_facts.len(), 1);
        assert_eq!(page.linked_facts[0].id, f1.fact.id);

        let rec = brain
            .recall(RecallParams {
                query: "drop-me".into(),
                source: None,
                include_superseded: true,
                limit: Some(5),
                ..Default::default()
            })
            .unwrap();
        assert!(rec.facts.is_empty());
    }
}
