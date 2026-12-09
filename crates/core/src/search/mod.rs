pub mod query;
pub mod rank;

use crate::config::BrainConfig;
use crate::db::{Db, VAULT_SOURCE_NAME};
use crate::embed::{build_embedder, has_embeddings_on, vector_search_on};
use crate::error::Result;
use crate::search::query::{ParsedSearchQuery, normalize_lang_filter, parse_search_query};
use crate::search::rank::{
    ACTIVE_FACT_BOOST, DECISION_BOOST, EXPORTED_SYMBOL_BOOST, freshness_boost,
    graph_proximity_boost, normalized_rrf,
};
use crate::text::{centered_snippet, now_unix, split_identifiers};
use crate::types::*;
use rusqlite::{Connection, OptionalExtension, params};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum HitKey {
    Chunk(i64),
    Symbol(i64),
    Fact(i64),
}

impl HitKey {
    fn from_kind_id(kind: &str, id: i64) -> Option<Self> {
        match kind {
            "chunk" => Some(Self::Chunk(id)),
            "symbol" => Some(Self::Symbol(id)),
            "fact" => Some(Self::Fact(id)),
            _ => None,
        }
    }

    fn kind_str(&self) -> &'static str {
        match self {
            Self::Chunk(_) => "chunk",
            Self::Symbol(_) => "symbol",
            Self::Fact(_) => "fact",
        }
    }
}

#[derive(Debug, Clone)]
enum KindFilter {
    All,
    OnlyChunks,
    OnlySymbols,
    OnlyFacts,
    PageKind(String),
    SymbolKind(String),
    Unknown,
}

impl KindFilter {
    fn parse(raw: Option<&str>) -> Self {
        let Some(k) = raw.map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty()) else {
            return Self::All;
        };
        match k.as_str() {
            "chunk" | "chunks" | "page" | "pages" => Self::OnlyChunks,
            "symbol" | "symbols" | "code" => Self::OnlySymbols,
            "fact" | "facts" => Self::OnlyFacts,
            "note" | "decision" | "doc" | "entity" => Self::PageKind(k),
            "fn" | "method" | "class" | "struct" | "trait" | "interface" | "enum" | "type"
            | "const" | "mod" => Self::SymbolKind(k),
            _ => Self::Unknown,
        }
    }

    fn allows_chunks(&self) -> bool {
        matches!(self, Self::All | Self::OnlyChunks | Self::PageKind(_))
    }

    fn allows_symbols(&self) -> bool {
        matches!(self, Self::All | Self::OnlySymbols | Self::SymbolKind(_))
    }

    fn allows_facts(&self) -> bool {
        matches!(self, Self::All | Self::OnlyFacts)
    }

    fn vector_target_kind(&self) -> Option<&'static str> {
        match self {
            Self::OnlyChunks | Self::PageKind(_) => Some("chunk"),
            Self::OnlySymbols | Self::SymbolKind(_) => Some("symbol"),
            Self::OnlyFacts => Some("fact"),
            Self::All | Self::Unknown => None,
        }
    }
}

#[derive(Debug, Clone)]
struct Candidate {
    key: HitKey,
    id: i64,
    source: String,
    title: String,
    path: String,
    slug: Option<String>,
    line: Option<i64>,
    raw_text: String,
    page_id: Option<i64>,
    page_kind: Option<String>,
    is_exported: bool,
    fact_confidence: Option<f64>,
    updated_at: i64,
    last_accessed_at: i64,
    taint: TaintLevel,
    pinned: bool,
    bm25_norm: Option<f64>,
    lex_rank: Option<usize>,
    vec_rank: Option<usize>,
    vec_sim: Option<f64>,
}

#[derive(Debug, Default)]
struct GraphDegrees {
    page_in_links: HashMap<i64, i64>,
    page_out_links: HashMap<i64, i64>,
    symbol_vault_refs: HashMap<i64, i64>,
    symbol_code_edges: HashMap<i64, i64>,
}

impl GraphDegrees {
    fn weighted_for(&self, cand: &Candidate) -> f64 {
        match cand.key {
            HitKey::Chunk(_) => {
                let Some(pid) = cand.page_id else {
                    return 0.0;
                };
                let in_cnt = *self.page_in_links.get(&pid).unwrap_or(&0) as f64;
                let out_cnt = *self.page_out_links.get(&pid).unwrap_or(&0) as f64;
                in_cnt * 1.5 + out_cnt * 0.5
            }
            HitKey::Symbol(sid) => {
                let vault_refs = *self.symbol_vault_refs.get(&sid).unwrap_or(&0) as f64;
                let code_edges = *self.symbol_code_edges.get(&sid).unwrap_or(&0) as f64;
                vault_refs * 2.0 + code_edges * 0.5
            }
            HitKey::Fact(_) => {
                let Some(pid) = cand.page_id else {
                    return 0.0;
                };
                let in_cnt = *self.page_in_links.get(&pid).unwrap_or(&0) as f64;
                let out_cnt = *self.page_out_links.get(&pid).unwrap_or(&0) as f64;
                1.5 + (in_cnt + out_cnt) * 0.5
            }
        }
    }
}

/// 3-stage hybrid search:
/// 1. Weighted BM25 across `chunks_fts` and `symbols_fts` (+ active `facts` lexical match).
/// 2. Optional vector cosine scan via `embed::vector_search_on` fused with RRF (`k = 60`),
///    reusing a single SQLite connection.
/// 3. Batched graph proximity boosts (`+0..0.15`), decision/active priority, 90-day recency
///    (`+0..0.10`), and match-centered snippets.
pub fn search(db: &Db, config: &BrainConfig, params: SearchParams) -> Result<SearchResponse> {
    let parsed = parse_search_query(&params.query);
    let raw_source = params.source.or_else(|| parsed.source.clone());
    let effective_source = raw_source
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
    let effective_kind = params.kind.or_else(|| parsed.kind.clone());
    let effective_lang = params
        .lang
        .or_else(|| parsed.lang.clone())
        .map(|l| normalize_lang_filter(&l))
        .filter(|l| !l.is_empty());

    let kind_filter = KindFilter::parse(effective_kind.as_deref());
    if matches!(kind_filter, KindFilter::Unknown) {
        return Ok(SearchResponse {
            query: params.query,
            mode: "lexical".into(),
            hits: Vec::new(),
            untrusted_note: UNTRUSTED_DATA_NOTE,
        });
    }

    let limit = params
        .limit
        .unwrap_or(config.search.limit)
        .clamp(1, 100);
    let snippet_chars = params
        .snippet_chars
        .unwrap_or(config.search.snippet_chars)
        .clamp(64, 4000);
    let candidate_limit = (limit * 4).max(40);

    // Single SQLite connection reused across lexical retrieval, vector checks/scan, and graph boosts.
    let conn = db.connect()?;
    let source_id = match effective_source.as_deref() {
        Some(name) => match Db::resolve_source_id(&conn, name)? {
            Some(id) => Some(id),
            None => {
                return Ok(SearchResponse {
                    query: params.query,
                    mode: "lexical".into(),
                    hits: Vec::new(),
                    untrusted_note: UNTRUSTED_DATA_NOTE,
                });
            }
        },
        None => None,
    };

    // -----------------------------------------------------------------------
    // Stage 1: Weighted BM25 across chunks_fts & symbols_fts (+ active facts)
    // -----------------------------------------------------------------------
    let mut candidates: HashMap<HitKey, Candidate> = HashMap::new();
    let mut lex_order: Vec<(HitKey, f64)> = Vec::new();

    if kind_filter.allows_chunks() {
        for cand in query_chunks_lexical(
            &conn,
            &parsed,
            source_id,
            &kind_filter,
            effective_lang.as_deref(),
            candidate_limit,
        )? {
            let score = cand.bm25_norm.unwrap_or(0.0);
            lex_order.push((cand.key, score));
            candidates.insert(cand.key, cand);
        }
    }

    if kind_filter.allows_symbols() {
        for cand in query_symbols_lexical(
            &conn,
            &parsed,
            source_id,
            &kind_filter,
            effective_lang.as_deref(),
            candidate_limit,
        )? {
            let score = cand.bm25_norm.unwrap_or(0.0);
            lex_order.push((cand.key, score));
            candidates.insert(cand.key, cand);
        }
    }

    if kind_filter.allows_facts() && effective_lang.is_none() && !parsed.terms.is_empty() {
        for cand in query_facts_lexical(&conn, &parsed, source_id, candidate_limit)? {
            let score = cand.bm25_norm.unwrap_or(0.0);
            lex_order.push((cand.key, score));
            candidates.insert(cand.key, cand);
        }
    }

    lex_order.sort_by(|a, b| b.1.total_cmp(&a.1));
    for (idx, (key, _)) in lex_order.iter().enumerate() {
        if let Some(c) = candidates.get_mut(key) {
            c.lex_rank = Some(idx + 1);
        }
    }

    // -----------------------------------------------------------------------
    // Stage 2: Optional vector retrieval + RRF (k = 60)
    // -----------------------------------------------------------------------
    let mut mode = "lexical".to_string();
    let embed_cfg = &config.embeddings;
    let embeddings_configured = !embed_cfg.provider.trim().is_empty()
        && !embed_cfg.provider.eq_ignore_ascii_case("none")
        && !embed_cfg.model.trim().is_empty();

    if embeddings_configured
        && !parsed.text.is_empty()
        && has_embeddings_on(&conn, &embed_cfg.model, source_id)?
    {
        match build_embedder(embed_cfg) {
            Ok(Some(embedder)) => match embedder.embed_batch(std::slice::from_ref(&parsed.text)) {
                Ok(mut vecs) if !vecs.is_empty() => {
                    let query_vec = vecs.remove(0);
                    let vec_hits = vector_search_on(
                        &conn,
                        &embed_cfg.model,
                        &query_vec,
                        source_id,
                        kind_filter.vector_target_kind(),
                        candidate_limit,
                    )?;
                    let mut accepted_vec_rank = 0usize;
                    for vh in vec_hits {
                        let Some(key) = HitKey::from_kind_id(&vh.target_kind, vh.target_id) else {
                            continue;
                        };
                        if let std::collections::hash_map::Entry::Vacant(entry) =
                            candidates.entry(key)
                        {
                            if let Some(hydrated) = hydrate_vector_candidate(
                                &conn,
                                key,
                                source_id,
                                &kind_filter,
                                effective_lang.as_deref(),
                            )? {
                                entry.insert(hydrated);
                            } else {
                                continue;
                            }
                        }
                        accepted_vec_rank += 1;
                        if let Some(c) = candidates.get_mut(&key) {
                            c.vec_rank = Some(accepted_vec_rank);
                            c.vec_sim = Some(vh.score);
                        }
                    }
                    if accepted_vec_rank > 0 {
                        mode = "hybrid".to_string();
                    }
                }
                Ok(_) => {}
                Err(err) => {
                    tracing::warn!("vector query embedding failed; falling back to lexical: {err}");
                }
            },
            Ok(None) => {}
            Err(err) => {
                tracing::warn!("embedder init failed during search; falling back to lexical: {err}");
            }
        }
    }

    // -----------------------------------------------------------------------
    // Stage 3: Batched graph degrees + bounded boosts + centered snippets
    // -----------------------------------------------------------------------
    let graph_degrees = load_graph_degrees(&conn, candidates.values())?;

    let hybrid = mode == "hybrid";
    let now = now_unix();
    let half_life_days = params
        .half_life_days
        .unwrap_or(config.search.freshness_half_life_days);
    let max_freshness = config.search.freshness_weight.clamp(0.0, 0.5);
    let mut scored_hits: Vec<SearchHit> = Vec::with_capacity(candidates.len());

    for cand in candidates.into_values() {
        if params.exclude_untrusted && cand.taint.is_untrusted() {
            continue;
        }
        if let Some(want_taint) = params.taint
            && cand.taint != want_taint
        {
            continue;
        }

        let base_score = normalized_rrf(cand.lex_rank, cand.vec_rank, hybrid);
        let mut signals = Vec::new();
        if cand.lex_rank.is_some() {
            signals.push("bm25".to_string());
        }
        if cand.vec_rank.is_some() {
            signals.push("vector".to_string());
        }
        if cand.lex_rank.is_some() && cand.vec_rank.is_some() {
            signals.push("rrf".to_string());
        }

        let weighted_degree = graph_degrees.weighted_for(&cand);
        let g_boost = graph_proximity_boost(weighted_degree);
        if g_boost > 0.001 {
            signals.push("graph".to_string());
        }

        let mut priority_boost = 0.0;
        if cand.page_kind.as_deref() == Some("decision") {
            priority_boost += DECISION_BOOST;
            signals.push("decision".to_string());
        }
        if let Some(conf) = cand.fact_confidence {
            priority_boost += ACTIVE_FACT_BOOST * conf.clamp(0.0, 1.0);
            signals.push("active_fact".to_string());
        }
        if cand.is_exported {
            priority_boost += EXPORTED_SYMBOL_BOOST;
            signals.push("exported".to_string());
        }
        if cand.pinned {
            signals.push("pinned".to_string());
        }
        if cand.taint != TaintLevel::User {
            signals.push(format!("taint:{}", cand.taint.as_str()));
        }

        let r_boost = freshness_boost(
            cand.updated_at,
            cand.last_accessed_at,
            now,
            cand.pinned,
            half_life_days,
            max_freshness,
        );
        if r_boost > 0.01 {
            signals.push("recent".to_string());
        }

        let final_score = base_score + g_boost + priority_boost + r_boost;
        let snippet = centered_snippet(&cand.raw_text, &parsed.terms, snippet_chars);

        scored_hits.push(SearchHit {
            hit_kind: cand.key.kind_str().to_string(),
            id: cand.id,
            source: cand.source,
            title: cand.title,
            path: cand.path,
            slug: cand.slug,
            line: cand.line,
            snippet,
            score: final_score,
            signals,
            taint: cand.taint,
            pinned: cand.pinned,
        });
    }

    scored_hits.sort_by(|a, b| {
        b.score
            .total_cmp(&a.score)
            .then_with(|| a.hit_kind.cmp(&b.hit_kind))
            .then_with(|| a.id.cmp(&b.id))
    });
    scored_hits.truncate(limit);

    Ok(SearchResponse {
        query: params.query,
        mode,
        hits: scored_hits,
        untrusted_note: UNTRUSTED_DATA_NOTE,
    })
}

fn load_graph_degrees<'a>(
    conn: &Connection,
    candidates: impl Iterator<Item = &'a Candidate>,
) -> Result<GraphDegrees> {
    let mut page_ids_set: HashSet<i64> = HashSet::new();
    let mut symbol_ids_set: HashSet<i64> = HashSet::new();

    for cand in candidates {
        match cand.key {
            HitKey::Chunk(_) | HitKey::Fact(_) => {
                if let Some(pid) = cand.page_id {
                    page_ids_set.insert(pid);
                }
            }
            HitKey::Symbol(sid) => {
                symbol_ids_set.insert(sid);
            }
        }
    }

    let mut degrees = GraphDegrees::default();

    let page_ids: Vec<i64> = page_ids_set.into_iter().collect();
    for chunk in page_ids.chunks(400) {
        let ph = vec!["?"; chunk.len()].join(", ");

        let sql_in = format!(
            "SELECT dst_page_id, COUNT(*) FROM links WHERE dst_page_id IN ({ph}) GROUP BY dst_page_id"
        );
        let mut stmt = conn.prepare(&sql_in)?;
        let mut rows = stmt.query(rusqlite::params_from_iter(chunk.iter().copied()))?;
        while let Some(r) = rows.next()? {
            degrees.page_in_links.insert(r.get(0)?, r.get(1)?);
        }

        let sql_out = format!(
            "SELECT src_page_id, COUNT(*) FROM links WHERE src_page_id IN ({ph}) GROUP BY src_page_id"
        );
        let mut stmt = conn.prepare(&sql_out)?;
        let mut rows = stmt.query(rusqlite::params_from_iter(chunk.iter().copied()))?;
        while let Some(r) = rows.next()? {
            degrees.page_out_links.insert(r.get(0)?, r.get(1)?);
        }
    }

    let symbol_ids: Vec<i64> = symbol_ids_set.into_iter().collect();
    for chunk in symbol_ids.chunks(400) {
        let ph = vec!["?"; chunk.len()].join(", ");

        let sql_vrefs = format!(
            "SELECT dst_symbol_id, COUNT(*) FROM links WHERE dst_symbol_id IN ({ph}) GROUP BY dst_symbol_id"
        );
        let mut stmt = conn.prepare(&sql_vrefs)?;
        let mut rows = stmt.query(rusqlite::params_from_iter(chunk.iter().copied()))?;
        while let Some(r) = rows.next()? {
            degrees.symbol_vault_refs.insert(r.get(0)?, r.get(1)?);
        }

        let sql_callee = format!(
            "SELECT callee_symbol_id, COUNT(*) FROM symbol_edges WHERE callee_symbol_id IN ({ph}) GROUP BY callee_symbol_id"
        );
        let mut stmt = conn.prepare(&sql_callee)?;
        let mut rows = stmt.query(rusqlite::params_from_iter(chunk.iter().copied()))?;
        while let Some(r) = rows.next()? {
            let sid: i64 = r.get(0)?;
            let cnt: i64 = r.get(1)?;
            *degrees.symbol_code_edges.entry(sid).or_insert(0) += cnt;
        }

        let sql_caller = format!(
            "SELECT caller_symbol_id, COUNT(*) FROM symbol_edges WHERE caller_symbol_id IN ({ph}) GROUP BY caller_symbol_id"
        );
        let mut stmt = conn.prepare(&sql_caller)?;
        let mut rows = stmt.query(rusqlite::params_from_iter(chunk.iter().copied()))?;
        while let Some(r) = rows.next()? {
            let sid: i64 = r.get(0)?;
            let cnt: i64 = r.get(1)?;
            *degrees.symbol_code_edges.entry(sid).or_insert(0) += cnt;
        }
    }

    Ok(degrees)
}

fn query_chunks_lexical(
    conn: &Connection,
    parsed: &ParsedSearchQuery,
    source_id: Option<i64>,
    kind_filter: &KindFilter,
    lang: Option<&str>,
    limit: usize,
) -> Result<Vec<Candidate>> {
    let Some(ref fts_strict) = parsed.fts_strict else {
        return Ok(Vec::new());
    };

    let mut out = run_chunks_fts(conn, fts_strict, source_id, kind_filter, lang, limit, 1.0)?;
    if out.len() < limit
        && let Some(ref fts_relaxed) = parsed.fts_relaxed
    {
        let seen: HashSet<i64> = out.iter().map(|c| c.id).collect();
        let fallback = run_chunks_fts(conn, fts_relaxed, source_id, kind_filter, lang, limit, 0.5)?;
        for cand in fallback {
            if !seen.contains(&cand.id) {
                out.push(cand);
                if out.len() >= limit {
                    break;
                }
            }
        }
    }
    Ok(out)
}

fn run_chunks_fts(
    conn: &Connection,
    fts_expr: &str,
    source_id: Option<i64>,
    kind_filter: &KindFilter,
    lang: Option<&str>,
    limit: usize,
    scale_factor: f64,
) -> Result<Vec<Candidate>> {
    // Weighted BM25 over (title=4.0, heading_path=2.5, content=1.0, ident_tokens=2.0), sum=9.5.
    let mut sql = String::from(
        "SELECT
            c.id, s.name, c.title, c.heading_path, COALESCE(f.rel_path, ''),
            p.slug, c.start_line, c.content, c.page_id, p.kind,
            COALESCE(p.updated_at, f.indexed_at, 0),
            COALESCE(p.last_accessed_at, 0),
            COALESCE(p.taint, 'user'),
            COALESCE(p.pinned, 0),
            bm25(chunks_fts, 4.0, 2.5, 1.0, 2.0) AS rank_score
         FROM chunks_fts
         JOIN chunks c ON c.id = chunks_fts.rowid
         JOIN sources s ON s.id = c.source_id
         LEFT JOIN pages p ON p.id = c.page_id
         LEFT JOIN files f ON f.id = c.file_id
         WHERE chunks_fts MATCH ?",
    );
    let mut sql_params: Vec<rusqlite::types::Value> =
        vec![rusqlite::types::Value::Text(fts_expr.to_string())];

    if let Some(sid) = source_id {
        sql.push_str(" AND c.source_id = ?");
        sql_params.push(rusqlite::types::Value::Integer(sid));
    }
    if let KindFilter::PageKind(pk) = kind_filter {
        sql.push_str(" AND p.kind = ?");
        sql_params.push(rusqlite::types::Value::Text(pk.clone()));
    }
    if let Some(l) = lang {
        sql.push_str(" AND lower(COALESCE(f.lang, '')) = ?");
        sql_params.push(rusqlite::types::Value::Text(l.to_string()));
    }
    sql.push_str(" ORDER BY rank_score ASC LIMIT ?");
    sql_params.push(rusqlite::types::Value::Integer(limit as i64));

    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(rusqlite::params_from_iter(sql_params), |r| {
        let id: i64 = r.get(0)?;
        let source: String = r.get(1)?;
        let title_raw: String = r.get(2)?;
        let heading: String = r.get(3)?;
        let path: String = r.get(4)?;
        let slug: Option<String> = r.get(5)?;
        let line: i64 = r.get(6)?;
        let content: String = r.get(7)?;
        let page_id: Option<i64> = r.get(8)?;
        let page_kind: Option<String> = r.get(9)?;
        let updated_at: i64 = r.get(10)?;
        let last_accessed_at: i64 = r.get(11)?;
        let taint_str: String = r.get(12)?;
        let pinned_int: i64 = r.get(13)?;
        let raw_bm25: f64 = r.get(14)?;

        let title = if heading.is_empty() {
            title_raw
        } else if title_raw.is_empty() {
            heading
        } else {
            format!("{title_raw} — {heading}")
        };

        // SQLite BM25 is negative (more negative = better match).
        let norm = ((-raw_bm25).max(0.0) / 9.5) * scale_factor;

        Ok(Candidate {
            key: HitKey::Chunk(id),
            id,
            source,
            title,
            path,
            slug,
            line: Some(line),
            raw_text: content,
            page_id,
            page_kind,
            is_exported: false,
            fact_confidence: None,
            updated_at,
            last_accessed_at,
            taint: TaintLevel::parse(&taint_str),
            pinned: pinned_int != 0,
            bm25_norm: Some(norm),
            lex_rank: None,
            vec_rank: None,
            vec_sim: None,
        })
    })?;

    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

fn query_symbols_lexical(
    conn: &Connection,
    parsed: &ParsedSearchQuery,
    source_id: Option<i64>,
    kind_filter: &KindFilter,
    lang: Option<&str>,
    limit: usize,
) -> Result<Vec<Candidate>> {
    let Some(ref fts_strict) = parsed.fts_strict else {
        return Ok(Vec::new());
    };

    let mut out = run_symbols_fts(conn, fts_strict, source_id, kind_filter, lang, limit, 1.0)?;
    if out.len() < limit
        && let Some(ref fts_relaxed) = parsed.fts_relaxed
    {
        let seen: HashSet<i64> = out.iter().map(|c| c.id).collect();
        let fallback = run_symbols_fts(conn, fts_relaxed, source_id, kind_filter, lang, limit, 0.5)?;
        for cand in fallback {
            if !seen.contains(&cand.id) {
                out.push(cand);
                if out.len() >= limit {
                    break;
                }
            }
        }
    }
    Ok(out)
}

fn run_symbols_fts(
    conn: &Connection,
    fts_expr: &str,
    source_id: Option<i64>,
    kind_filter: &KindFilter,
    lang: Option<&str>,
    limit: usize,
    scale_factor: f64,
) -> Result<Vec<Candidate>> {
    // Weighted BM25 over (name=5.0, qualified_name=4.0, signature=2.0, doc_comment=1.5, ident_tokens=3.0), sum=15.5.
    let mut sql = String::from(
        "SELECT
            sy.id, s.name, sy.name, sy.qualified_name, sy.kind, sy.signature, sy.doc_comment,
            f.rel_path, sy.start_line, sy.is_exported, f.indexed_at,
            bm25(symbols_fts, 5.0, 4.0, 2.0, 1.5, 3.0) AS rank_score
         FROM symbols_fts
         JOIN symbols sy ON sy.id = symbols_fts.rowid
         JOIN sources s ON s.id = sy.source_id
         JOIN files f ON f.id = sy.file_id
         WHERE symbols_fts MATCH ?",
    );
    let mut sql_params: Vec<rusqlite::types::Value> =
        vec![rusqlite::types::Value::Text(fts_expr.to_string())];

    if let Some(sid) = source_id {
        sql.push_str(" AND sy.source_id = ?");
        sql_params.push(rusqlite::types::Value::Integer(sid));
    }
    if let KindFilter::SymbolKind(sk) = kind_filter {
        sql.push_str(" AND sy.kind = ?");
        sql_params.push(rusqlite::types::Value::Text(sk.clone()));
    }
    if let Some(l) = lang {
        sql.push_str(" AND lower(f.lang) = ?");
        sql_params.push(rusqlite::types::Value::Text(l.to_string()));
    }
    sql.push_str(" ORDER BY rank_score ASC LIMIT ?");
    sql_params.push(rusqlite::types::Value::Integer(limit as i64));

    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(rusqlite::params_from_iter(sql_params), |r| {
        let id: i64 = r.get(0)?;
        let source: String = r.get(1)?;
        let sym_name: String = r.get(2)?;
        let qname: String = r.get(3)?;
        let sym_kind: String = r.get(4)?;
        let sig: String = r.get(5)?;
        let doc: String = r.get(6)?;
        let path: String = r.get(7)?;
        let start_line: i64 = r.get(8)?;
        let is_exported: i64 = r.get(9)?;
        let indexed_at: i64 = r.get(10)?;
        let raw_bm25: f64 = r.get(11)?;

        let title = if qname.is_empty() {
            format!("{sym_kind} {sym_name}")
        } else {
            format!("{sym_kind} {qname}")
        };
        let raw_text = match (sig.is_empty(), doc.is_empty()) {
            (false, false) => format!("{sig}\n{doc}"),
            (false, true) => sig,
            (true, false) => doc,
            (true, true) => qname,
        };
        let norm = ((-raw_bm25).max(0.0) / 15.5) * scale_factor;

        Ok(Candidate {
            key: HitKey::Symbol(id),
            id,
            source,
            title,
            path,
            slug: None,
            line: Some(start_line),
            raw_text,
            page_id: None,
            page_kind: None,
            is_exported: is_exported != 0,
            fact_confidence: None,
            updated_at: indexed_at,
            last_accessed_at: 0,
            taint: TaintLevel::User,
            pinned: false,
            bm25_norm: Some(norm),
            lex_rank: None,
            vec_rank: None,
            vec_sim: None,
        })
    })?;

    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

fn query_facts_lexical(
    conn: &Connection,
    parsed: &ParsedSearchQuery,
    source_id: Option<i64>,
    limit: usize,
) -> Result<Vec<Candidate>> {
    let mut sql = String::from(
        "SELECT f.id, s.name, f.page_id, p.slug, f.subject, f.predicate, f.object, f.rationale,
                f.confidence, f.updated_at, f.last_accessed_at, f.taint, f.pinned
         FROM facts f
         JOIN sources s ON s.id = f.source_id
         LEFT JOIN pages p ON p.id = f.page_id
         WHERE f.status = 'active'",
    );
    let mut sql_params: Vec<rusqlite::types::Value> = Vec::new();
    if let Some(sid) = source_id {
        sql.push_str(" AND f.source_id = ?");
        sql_params.push(rusqlite::types::Value::Integer(sid));
    }
    sql.push_str(" ORDER BY f.updated_at DESC");

    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(rusqlite::params_from_iter(sql_params), |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, Option<i64>>(2)?,
            r.get::<_, Option<String>>(3)?,
            r.get::<_, String>(4)?,
            r.get::<_, String>(5)?,
            r.get::<_, String>(6)?,
            r.get::<_, String>(7)?,
            r.get::<_, f64>(8)?,
            r.get::<_, i64>(9)?,
            r.get::<_, i64>(10)?,
            r.get::<_, String>(11)?,
            r.get::<_, i64>(12)?,
        ))
    })?;

    let mut scored = Vec::new();
    let match_terms: Vec<&str> = parsed
        .terms
        .iter()
        .map(String::as_str)
        .filter(|t| !t.contains('_'))
        .collect();
    let effective_terms: Vec<&str> = if match_terms.is_empty() {
        parsed.terms.iter().map(String::as_str).collect()
    } else {
        match_terms
    };

    for r in rows {
        let (
            id,
            source,
            page_id,
            slug,
            subj,
            pred,
            obj,
            rat,
            conf,
            updated_at,
            last_accessed_at,
            taint_str,
            pinned_int,
        ) = r?;
        let combined = format!("{subj} {pred} {obj} {rat}");
        let searchable = format!(
            "{} {}",
            combined.to_lowercase(),
            split_identifiers(&combined)
        );
        let matched = effective_terms
            .iter()
            .filter(|t| searchable.contains(**t))
            .count();
        let coverage = (matched as f64) / (effective_terms.len().max(1) as f64);
        if matched == 0 || (effective_terms.len() >= 2 && coverage < 0.5 && matched < 2) {
            continue;
        }
        let raw_text = if rat.is_empty() {
            format!("{subj} {pred} {obj}")
        } else {
            format!("{subj} {pred} {obj} — {rat}")
        };
        scored.push(Candidate {
            key: HitKey::Fact(id),
            id,
            source,
            title: format!("{subj} {pred} {obj}"),
            path: slug
                .as_deref()
                .map(|s| format!("vault:{s}"))
                .unwrap_or_else(|| "vault/facts.jsonl".to_string()),
            slug,
            line: None,
            raw_text,
            page_id,
            page_kind: None,
            is_exported: false,
            fact_confidence: Some(conf),
            updated_at,
            last_accessed_at,
            taint: TaintLevel::parse(&taint_str),
            pinned: pinned_int != 0,
            bm25_norm: Some(coverage * 1.2 * conf.clamp(0.1, 1.0)),
            lex_rank: None,
            vec_rank: None,
            vec_sim: None,
        });
    }

    scored.sort_by(|a, b| {
        b.bm25_norm
            .unwrap_or(0.0)
            .total_cmp(&a.bm25_norm.unwrap_or(0.0))
    });
    scored.truncate(limit);
    Ok(scored)
}

fn hydrate_vector_candidate(
    conn: &Connection,
    key: HitKey,
    source_id: Option<i64>,
    kind_filter: &KindFilter,
    lang: Option<&str>,
) -> Result<Option<Candidate>> {
    match key {
        HitKey::Chunk(id) => {
            if !kind_filter.allows_chunks() {
                return Ok(None);
            }
            let row = conn
                .query_row(
                    "SELECT
                        c.id, c.source_id, s.name, c.title, c.heading_path, COALESCE(f.rel_path, ''),
                        COALESCE(f.lang, ''), p.slug, c.start_line, c.content, c.page_id, p.kind,
                        COALESCE(p.updated_at, f.indexed_at, 0),
                        COALESCE(p.last_accessed_at, 0),
                        COALESCE(p.taint, 'user'),
                        COALESCE(p.pinned, 0)
                     FROM chunks c
                     JOIN sources s ON s.id = c.source_id
                     LEFT JOIN pages p ON p.id = c.page_id
                     LEFT JOIN files f ON f.id = c.file_id
                     WHERE c.id = ?1",
                    params![id],
                    |r| {
                        Ok((
                            r.get::<_, i64>(0)?,
                            r.get::<_, i64>(1)?,
                            r.get::<_, String>(2)?,
                            r.get::<_, String>(3)?,
                            r.get::<_, String>(4)?,
                            r.get::<_, String>(5)?,
                            r.get::<_, String>(6)?,
                            r.get::<_, Option<String>>(7)?,
                            r.get::<_, i64>(8)?,
                            r.get::<_, String>(9)?,
                            r.get::<_, Option<i64>>(10)?,
                            r.get::<_, Option<String>>(11)?,
                            r.get::<_, i64>(12)?,
                            r.get::<_, i64>(13)?,
                            r.get::<_, String>(14)?,
                            r.get::<_, i64>(15)?,
                        ))
                    },
                )
                .optional()?;
            let Some((
                id,
                sid,
                source,
                title_raw,
                heading,
                path,
                file_lang,
                slug,
                line,
                content,
                page_id,
                page_kind,
                updated_at,
                last_accessed_at,
                taint_str,
                pinned_int,
            )) = row
            else {
                return Ok(None);
            };
            if source_id.is_some_and(|want| want != sid) {
                return Ok(None);
            }
            if let KindFilter::PageKind(want_pk) = kind_filter
                && page_kind.as_deref() != Some(want_pk.as_str())
            {
                return Ok(None);
            }
            if let Some(want_lang) = lang
                && !file_lang.eq_ignore_ascii_case(want_lang)
            {
                return Ok(None);
            }
            let title = if heading.is_empty() {
                title_raw
            } else if title_raw.is_empty() {
                heading
            } else {
                format!("{title_raw} — {heading}")
            };
            Ok(Some(Candidate {
                key,
                id,
                source,
                title,
                path,
                slug,
                line: Some(line),
                raw_text: content,
                page_id,
                page_kind,
                is_exported: false,
                fact_confidence: None,
                updated_at,
                last_accessed_at,
                taint: TaintLevel::parse(&taint_str),
                pinned: pinned_int != 0,
                bm25_norm: None,
                lex_rank: None,
                vec_rank: None,
                vec_sim: None,
            }))
        }
        HitKey::Symbol(id) => {
            if !kind_filter.allows_symbols() {
                return Ok(None);
            }
            let row = conn
                .query_row(
                    "SELECT
                        sy.id, sy.source_id, s.name, sy.name, sy.qualified_name, sy.kind,
                        sy.signature, sy.doc_comment, f.rel_path, f.lang, sy.start_line,
                        sy.is_exported, f.indexed_at
                     FROM symbols sy
                     JOIN sources s ON s.id = sy.source_id
                     JOIN files f ON f.id = sy.file_id
                     WHERE sy.id = ?1",
                    params![id],
                    |r| {
                        Ok((
                            r.get::<_, i64>(0)?,
                            r.get::<_, i64>(1)?,
                            r.get::<_, String>(2)?,
                            r.get::<_, String>(3)?,
                            r.get::<_, String>(4)?,
                            r.get::<_, String>(5)?,
                            r.get::<_, String>(6)?,
                            r.get::<_, String>(7)?,
                            r.get::<_, String>(8)?,
                            r.get::<_, String>(9)?,
                            r.get::<_, i64>(10)?,
                            r.get::<_, i64>(11)?,
                            r.get::<_, i64>(12)?,
                        ))
                    },
                )
                .optional()?;
            let Some((
                id,
                sid,
                source,
                sym_name,
                qname,
                sym_kind,
                sig,
                doc,
                path,
                file_lang,
                line,
                is_exported,
                indexed_at,
            )) = row
            else {
                return Ok(None);
            };
            if source_id.is_some_and(|want| want != sid) {
                return Ok(None);
            }
            if let KindFilter::SymbolKind(want_sk) = kind_filter
                && sym_kind != *want_sk
            {
                return Ok(None);
            }
            if let Some(want_lang) = lang
                && !file_lang.eq_ignore_ascii_case(want_lang)
            {
                return Ok(None);
            }
            let title = if qname.is_empty() {
                format!("{sym_kind} {sym_name}")
            } else {
                format!("{sym_kind} {qname}")
            };
            let raw_text = match (sig.is_empty(), doc.is_empty()) {
                (false, false) => format!("{sig}\n{doc}"),
                (false, true) => sig,
                (true, false) => doc,
                (true, true) => qname,
            };
            Ok(Some(Candidate {
                key,
                id,
                source,
                title,
                path,
                slug: None,
                line: Some(line),
                raw_text,
                page_id: None,
                page_kind: None,
                is_exported: is_exported != 0,
                fact_confidence: None,
                updated_at: indexed_at,
                last_accessed_at: 0,
                taint: TaintLevel::User,
                pinned: false,
                bm25_norm: None,
                lex_rank: None,
                vec_rank: None,
                vec_sim: None,
            }))
        }
        HitKey::Fact(id) => {
            if !kind_filter.allows_facts() || lang.is_some() {
                return Ok(None);
            }
            // Exclude superseded and forgotten facts!
            let row = conn
                .query_row(
                    "SELECT f.id, f.source_id, s.name, f.page_id, p.slug, f.subject, f.predicate,
                            f.object, f.rationale, f.confidence, f.updated_at, f.last_accessed_at,
                            f.taint, f.pinned
                     FROM facts f
                     JOIN sources s ON s.id = f.source_id
                     LEFT JOIN pages p ON p.id = f.page_id
                     WHERE f.id = ?1 AND f.status = 'active'",
                    params![id],
                    |r| {
                        Ok((
                            r.get::<_, i64>(0)?,
                            r.get::<_, i64>(1)?,
                            r.get::<_, String>(2)?,
                            r.get::<_, Option<i64>>(3)?,
                            r.get::<_, Option<String>>(4)?,
                            r.get::<_, String>(5)?,
                            r.get::<_, String>(6)?,
                            r.get::<_, String>(7)?,
                            r.get::<_, String>(8)?,
                            r.get::<_, f64>(9)?,
                            r.get::<_, i64>(10)?,
                            r.get::<_, i64>(11)?,
                            r.get::<_, String>(12)?,
                            r.get::<_, i64>(13)?,
                        ))
                    },
                )
                .optional()?;
            let Some((
                id,
                sid,
                source,
                page_id,
                slug,
                subj,
                pred,
                obj,
                rat,
                conf,
                updated_at,
                last_accessed_at,
                taint_str,
                pinned_int,
            )) = row
            else {
                return Ok(None);
            };
            if source_id.is_some_and(|want| want != sid) {
                return Ok(None);
            }
            let raw_text = if rat.is_empty() {
                format!("{subj} {pred} {obj}")
            } else {
                format!("{subj} {pred} {obj} — {rat}")
            };
            Ok(Some(Candidate {
                key,
                id,
                source,
                title: format!("{subj} {pred} {obj}"),
                path: slug
                    .as_deref()
                    .map(|s| format!("vault:{s}"))
                    .unwrap_or_else(|| "vault/facts.jsonl".to_string()),
                slug,
                line: None,
                raw_text,
                page_id,
                page_kind: None,
                is_exported: false,
                fact_confidence: Some(conf),
                updated_at,
                last_accessed_at,
                taint: TaintLevel::parse(&taint_str),
                pinned: pinned_int != 0,
                bm25_norm: None,
                lex_rank: None,
                vec_rank: None,
                vec_sim: None,
            }))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::EmbeddingConfig;
    use crate::embed::Embedder;
    use crate::embed::embed_pending_with;
    use crate::facts::remember;
    use crate::vault::put_page;
    use tempfile::TempDir;

    struct StaticEmbedder;
    impl Embedder for StaticEmbedder {
        fn provider_name(&self) -> &str {
            "mock"
        }
        fn model_name(&self) -> &str {
            "test-model"
        }
        fn embed_batch(&self, texts: &[String]) -> Result<Vec<Vec<f32>>> {
            Ok(texts
                .iter()
                .map(|t| {
                    let l = t.to_ascii_lowercase();
                    vec![
                        if l.contains("wal") || l.contains("sqlite") { 1.0 } else { 0.05 },
                        if l.contains("auth") || l.contains("session") { 1.0 } else { 0.05 },
                        0.1,
                    ]
                })
                .collect())
        }
    }

    #[test]
    fn lexical_search_handles_filters_unknown_kind_symbols_and_graph_decision_boosts() {
        let tmp = TempDir::new().unwrap();
        let vault_dir = tmp.path().join("vault");
        let db = Db::open(tmp.path().join("brain.db"), &vault_dir).unwrap();
        let cfg = BrainConfig::default();

        // Two pages mentioning pool-unify: one plain note, one linked decision page.
        put_page(
            &db,
            &vault_dir,
            PutPageParams {
                slug: "notes/pool-plain".into(),
                title: "Pool Unify Note".into(),
                body: "Notes about pool-unify gateway.\n".into(),
                kind: PageKind::Note,
                tags: vec![],
                source: None,
                summary: None,
                ..Default::default()
            },
        )
        .unwrap();
        put_page(
            &db,
            &vault_dir,
            PutPageParams {
                slug: "decisions/pool-unify".into(),
                title: "Pool Unify Decision".into(),
                body: "Architecture decision about pool-unify gateway.\n".into(),
                kind: PageKind::Decision,
                tags: vec!["gateway".into()],
                source: None,
                summary: None,
                ..Default::default()
            },
        )
        .unwrap();
        // Add an incoming link to `decisions/pool-unify` so graph boost applies.
        put_page(
            &db,
            &vault_dir,
            PutPageParams {
                slug: "index".into(),
                title: "Index".into(),
                body: "Links to [[decisions/pool-unify]].\n".into(),
                kind: PageKind::Doc,
                tags: vec![],
                source: None,
                summary: None,
                ..Default::default()
            },
        )
        .unwrap();

        // Seed a code symbol `getUserSession` in a repo source.
        db.with_write_tx(|tx| {
            let repo_id = Db::ensure_named_source(tx, "app", SourceKind::Repo, "/tmp/app")?;
            tx.execute(
                "INSERT INTO files(source_id, rel_path, blake3, mtime_ns, size_bytes, lang, indexed_at)
                 VALUES (?1, 'src/auth/session.ts', 'h1', 1, 50, 'typescript', ?2)",
                params![repo_id, now_unix()],
            )?;
            let fid = tx.last_insert_rowid();
            tx.execute(
                "INSERT INTO symbols(file_id, source_id, name, qualified_name, kind, signature, doc_comment, ident_tokens, start_line, end_line, is_exported)
                 VALUES (?1, ?2, 'getUserSession', 'src/auth/session.ts::getUserSession', 'fn', 'export function getUserSession(id: string)', 'Loads user session', 'getusersession get user session', 12, 30, 1)",
                params![fid, repo_id],
            )?;
            Ok(())
        })
        .unwrap();

        // Search `pool-unify` -> linked decision page ranks #1 over plain note!
        let resp = search(
            &db,
            &cfg,
            SearchParams {
                query: "pool-unify".into(),
                source: None,
                kind: None,
                lang: None,
                limit: Some(5),
                snippet_chars: Some(200),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(resp.mode, "lexical");
        assert!(resp.hits.len() >= 2);
        assert_eq!(resp.hits[0].slug.as_deref(), Some("decisions/pool-unify"));
        assert!(resp.hits[0].signals.contains(&"decision".to_string()));
        assert!(resp.hits[0].signals.contains(&"graph".to_string()));

        // Unknown `kind` filter (both param and inline) returns empty hits instead of falling back to All!
        let unknown_param = search(
            &db,
            &cfg,
            SearchParams {
                query: "pool-unify".into(),
                source: None,
                kind: Some("totally_unknown_kind".into()),
                lang: None,
                limit: Some(5),
                snippet_chars: None,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(unknown_param.hits.is_empty());

        let unknown_inline = search(
            &db,
            &cfg,
            SearchParams {
                query: "kind:nonexistent pool-unify".into(),
                source: None,
                kind: None,
                lang: None,
                limit: Some(5),
                snippet_chars: None,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(unknown_inline.hits.is_empty());

        // Inline filter `lang:ts` + camelCase identifier finds the TypeScript symbol.
        let sym_resp = search(
            &db,
            &cfg,
            SearchParams {
                query: "lang:ts getUserSession".into(),
                source: None,
                kind: None,
                lang: None,
                limit: Some(5),
                snippet_chars: None,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(sym_resp.hits.len(), 1);
        assert_eq!(sym_resp.hits[0].hit_kind, "symbol");
        assert_eq!(sym_resp.hits[0].path, "src/auth/session.ts");
    }

    #[test]
    fn hybrid_search_falls_back_gracefully_and_fuses_with_rrf() {
        use std::io::{BufRead, BufReader, Read, Write};
        use std::net::TcpListener;
        use std::thread;

        let tmp = TempDir::new().unwrap();
        let vault_dir = tmp.path().join("vault");
        let db = Db::open(tmp.path().join("brain.db"), &vault_dir).unwrap();

        put_page(
            &db,
            &vault_dir,
            PutPageParams {
                slug: "db/wal".into(),
                title: "Database WAL".into(),
                body: "SQLite WAL mode prevents reader stalls.\n".into(),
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
                object: "session cookies".into(),
                rationale: None,
                source: None,
                page_slug: None,
                confidence: Some(1.0),
                ..Default::default()
            },
        )
        .unwrap();

        // Populate embeddings using StaticEmbedder under model `"test-model"`.
        embed_pending_with(&db, &StaticEmbedder, 8, false, EmbedParams::default()).unwrap();

        // Spin up a local 1-request HTTP mock server so `search` runs real hybrid mode!
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut content_len = 0usize;
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                if line == "\r\n" || line == "\n" || line.is_empty() {
                    break;
                }
                if let Some((k, v)) = line.split_once(':')
                    && k.eq_ignore_ascii_case("content-length")
                {
                    content_len = v.trim().parse().unwrap_or(0);
                }
            }
            let mut body = vec![0u8; content_len];
            reader.read_exact(&mut body).unwrap();
            let resp_body = serde_json::json!({
                "data": [{ "index": 0, "embedding": [1.0, 0.05, 0.1] }]
            })
            .to_string();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                resp_body.len(),
                resp_body
            );
            stream.write_all(resp.as_bytes()).unwrap();
            stream.flush().unwrap();
        });

        let cfg = BrainConfig {
            embeddings: EmbeddingConfig {
                provider: "http".into(),
                endpoint: Some(format!("http://{addr}")),
                model: "test-model".into(),
                api_key_env: None,
                batch_size: 8,
                timeout_secs: 5,
                quantize_i8: false,
            },
            ..Default::default()
        };

        let resp = search(
            &db,
            &cfg,
            SearchParams {
                query: "sqlite wal".into(),
                source: None,
                kind: None,
                lang: None,
                limit: Some(5),
                snippet_chars: None,
                ..Default::default()
            },
        )
        .unwrap();

        server.join().unwrap();
        assert_eq!(resp.mode, "hybrid");
        assert!(!resp.hits.is_empty());
        assert_eq!(resp.hits[0].slug.as_deref(), Some("db/wal"));
        assert!(resp.hits[0].signals.contains(&"rrf".to_string()));
        assert!(resp.hits[0].signals.contains(&"bm25".to_string()));
        assert!(resp.hits[0].signals.contains(&"vector".to_string()));
    }

    #[test]
    fn search_excludes_superseded_and_forgotten_facts_and_centers_snippets() {
        let tmp = TempDir::new().unwrap();
        let vault_dir = tmp.path().join("vault");
        let db = Db::open(tmp.path().join("brain.db"), &vault_dir).unwrap();
        let cfg = BrainConfig::default();

        // Long page with target keyword buried in the middle.
        let filler = "lorem ipsum dolor sit amet consectetur adipiscing elit. ".repeat(12);
        let body = format!("{filler} UNIQUE_NEEDLE_TOKEN {filler}\n");
        put_page(
            &db,
            &vault_dir,
            PutPageParams {
                slug: "notes/long".into(),
                title: "Long Page".into(),
                body,
                kind: PageKind::Note,
                tags: vec![],
                source: None,
                summary: None,
                ..Default::default()
            },
        )
        .unwrap();

        let f_old = remember(
            &db,
            &vault_dir,
            RememberParams {
                subject: "cache".into(),
                predicate: "backend".into(),
                object: "OBSOLETE_REDIS_TOKEN".into(),
                rationale: None,
                source: None,
                page_slug: None,
                confidence: Some(1.0),
                ..Default::default()
            },
        )
        .unwrap();
        // Supersede `OBSOLETE_REDIS_TOKEN`.
        remember(
            &db,
            &vault_dir,
            RememberParams {
                subject: "cache".into(),
                predicate: "backend".into(),
                object: "ACTIVE_SQLITE_TOKEN".into(),
                rationale: None,
                source: None,
                page_slug: None,
                confidence: Some(1.0),
                ..Default::default()
            },
        )
        .unwrap();
        // Forget another fact.
        let f_del = remember(
            &db,
            &vault_dir,
            RememberParams {
                subject: "secret".into(),
                predicate: "mode".into(),
                object: "FORGOTTEN_SECRET_TOKEN".into(),
                rationale: None,
                source: None,
                page_slug: None,
                confidence: Some(1.0),
                ..Default::default()
            },
        )
        .unwrap();
        crate::facts::forget(
            &db,
            &vault_dir,
            ForgetParams {
                fact_id: Some(f_del.fact.id),
                slug: None,
            },
        )
        .unwrap();
        let _ = f_old;

        // Centered snippet must contain `UNIQUE_NEEDLE_TOKEN` within bounded snippet_chars.
        let s_needle = search(
            &db,
            &cfg,
            SearchParams {
                query: "UNIQUE_NEEDLE_TOKEN".into(),
                source: None,
                kind: Some("chunk".into()),
                lang: None,
                limit: Some(5),
                snippet_chars: Some(140),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(s_needle.hits.len(), 1);
        assert!(s_needle.hits[0].snippet.contains("UNIQUE_NEEDLE_TOKEN"));
        assert!(s_needle.hits[0].snippet.chars().count() <= 145);

        // Superseded and forgotten facts must NEVER show up in search.
        let s_sup = search(
            &db,
            &cfg,
            SearchParams {
                query: "OBSOLETE_REDIS_TOKEN".into(),
                source: None,
                kind: Some("fact".into()),
                lang: None,
                limit: Some(5),
                snippet_chars: None,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(s_sup.hits.is_empty());

        let s_for = search(
            &db,
            &cfg,
            SearchParams {
                query: "FORGOTTEN_SECRET_TOKEN".into(),
                source: None,
                kind: Some("fact".into()),
                lang: None,
                limit: Some(5),
                snippet_chars: None,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(s_for.hits.is_empty());

        let s_act = search(
            &db,
            &cfg,
            SearchParams {
                query: "ACTIVE_SQLITE_TOKEN".into(),
                source: None,
                kind: Some("fact".into()),
                lang: None,
                limit: Some(5),
                snippet_chars: None,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(s_act.hits.len(), 1);
        assert_eq!(s_act.hits[0].hit_kind, "fact");
    }
}
