use crate::code::lang::{is_test_file, normalize_rel_path};
use crate::db::Db;
use crate::error::Result;
use crate::text::{escape_like, split_identifiers};
use crate::types::*;
use rusqlite::{Connection, params, params_from_iter, types::Value};
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};

const MAX_FLOW_DEPTH: usize = 8;
const MAX_FLOW_PATHS: usize = 5;
const MAX_FLOW_EXPANSIONS: usize = 50_000;
const MAX_FTS_TOKENS: usize = 24;

/// `code_def`: exact -> qualified -> FTS5 match, plus linked vault/doc pages and active facts.
pub fn code_def(db: &Db, params_in: CodeSymbolParams) -> Result<CodeDefResponse> {
    let conn = db.connect()?;
    let limit = params_in.limit.unwrap_or(20).clamp(1, 100);
    let source_id = match params_in.source.as_deref() {
        Some(name) => match Db::resolve_source_id(&conn, name)? {
            Some(id) => Some(id),
            None => {
                return Ok(CodeDefResponse {
                    query: params_in.symbol,
                    definitions: Vec::new(),
                    linked_pages: Vec::new(),
                    linked_facts: Vec::new(),
                    untrusted_note: UNTRUSTED_DATA_NOTE,
                });
            }
        },
        None => None,
    };

    let definitions = find_matching_symbols(&conn, &params_in.symbol, source_id, limit, true)?;
    let (linked_pages, linked_facts) =
        fetch_linked_context(&conn, &definitions, &params_in.symbol, source_id)?;

    Ok(CodeDefResponse {
        query: params_in.symbol,
        definitions,
        linked_pages,
        linked_facts,
        untrusted_note: UNTRUSTED_DATA_NOTE,
    })
}

/// `code_refs`: all incoming edges matching resolved `callee_symbol_id` or unresolved `callee_name`.
/// Uses an indexed `UNION` so SQLite drives via `idx_edges_callee_id` and `idx_edges_callee_name`.
pub fn code_refs(db: &Db, params_in: CodeSymbolParams) -> Result<CodeRefsResponse> {
    let conn = db.connect()?;
    let limit = params_in.limit.unwrap_or(50).clamp(1, 500);
    let source_id = match params_in.source.as_deref() {
        Some(name) => match Db::resolve_source_id(&conn, name)? {
            Some(id) => Some(id),
            None => {
                return Ok(CodeRefsResponse {
                    query: params_in.symbol,
                    references: Vec::new(),
                    untrusted_note: UNTRUSTED_DATA_NOTE,
                });
            }
        },
        None => None,
    };

    let trimmed = params_in.symbol.trim();
    if trimmed.is_empty() {
        return Ok(CodeRefsResponse {
            query: params_in.symbol,
            references: Vec::new(),
            untrusted_note: UNTRUSTED_DATA_NOTE,
        });
    }

    // Resolve exact/qualified targets (do not FTS-fuzz here so refs remain precise).
    let matched = find_matching_symbols(&conn, trimmed, source_id, 50, false)?;
    let matched_ids: Vec<i64> = matched.iter().map(|s| s.id).collect();
    let norm_dotted = normalize_dotted_symbol(trimmed);
    let leaf_name = norm_dotted
        .rsplit("::")
        .next()
        .unwrap_or(trimmed)
        .to_string();

    let mut name_terms: Vec<String> = vec![trimmed.to_string()];
    if leaf_name != trimmed {
        name_terms.push(leaf_name);
    }

    let base_select = "SELECT
            e.id AS edge_id,
            so.name AS src_name,
            f.rel_path AS file_path,
            e.line AS line,
            e.kind AS edge_kind,
            e.confidence AS confidence,
            caller.name AS caller_name,
            caller.qualified_name AS caller_qualified,
            e.callee_name AS callee_name,
            e.callee_symbol_id AS callee_symbol_id
         FROM symbol_edges e
         JOIN files f ON f.id = e.file_id
         JOIN sources so ON so.id = e.source_id
         LEFT JOIN symbols caller ON caller.id = e.caller_symbol_id";

    let mut branches: Vec<String> = Vec::new();
    let mut bind_vals: Vec<Value> = Vec::new();

    if !matched_ids.is_empty() {
        let ph = vec!["?"; matched_ids.len()].join(", ");
        let mut b1 = format!("{base_select} WHERE e.callee_symbol_id IN ({ph})");
        for &id in &matched_ids {
            bind_vals.push(Value::Integer(id));
        }
        if let Some(sid) = source_id {
            b1.push_str(" AND e.source_id = ?");
            bind_vals.push(Value::Integer(sid));
        }
        branches.push(b1);
    }

    {
        let ph = vec!["?"; name_terms.len()].join(", ");
        let mut b2 = format!(
            "{base_select} WHERE e.callee_symbol_id IS NULL AND e.callee_name IN ({ph})"
        );
        for n in &name_terms {
            bind_vals.push(Value::Text(n.clone()));
        }
        if let Some(sid) = source_id {
            b2.push_str(" AND e.source_id = ?");
            bind_vals.push(Value::Integer(sid));
        }
        branches.push(b2);
    }

    let sql = format!(
        "SELECT src_name, file_path, line, edge_kind, confidence,
                caller_name, caller_qualified, callee_name, callee_symbol_id
         FROM ({}) sub
         ORDER BY
            CASE confidence
                WHEN 'exact' THEN 0
                WHEN 'import' THEN 1
                WHEN 'unique_export' THEN 2
                ELSE 3
            END ASC,
            file_path ASC,
            line ASC
         LIMIT ?",
        branches.join(" UNION ")
    );
    bind_vals.push(Value::Integer(limit as i64));

    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(params_from_iter(bind_vals), |row| {
        let conf_str: String = row.get(4)?;
        Ok(CodeRefRecord {
            source: row.get(0)?,
            file_path: row.get(1)?,
            line: row.get(2)?,
            edge_kind: row.get(3)?,
            confidence: EdgeConfidence::parse(&conf_str),
            caller_name: row.get(5)?,
            caller_qualified: row.get(6)?,
            callee_name: row.get(7)?,
            resolved_symbol_id: row.get(8)?,
        })
    })?;

    let mut references = Vec::new();
    for r in rows {
        references.push(r?);
    }

    Ok(CodeRefsResponse {
        query: params_in.symbol,
        references,
        untrusted_note: UNTRUSTED_DATA_NOTE,
    })
}

/// `code_callers`: bounded level-by-level reverse call graph (`depth` clamped `1..=5`, global visited guard).
pub fn code_callers(db: &Db, params_in: CodeGraphParams) -> Result<CodeGraphResponse> {
    let conn = db.connect()?;
    let depth = params_in
        .depth
        .unwrap_or(DEFAULT_GRAPH_DEPTH)
        .clamp(1, MAX_GRAPH_DEPTH);
    let limit = params_in.limit.unwrap_or(100).clamp(1, 500);
    let source_id = match params_in.source.as_deref() {
        Some(name) => match Db::resolve_source_id(&conn, name)? {
            Some(id) => Some(id),
            None => {
                return Ok(CodeGraphResponse {
                    query: params_in.symbol,
                    direction: "callers".into(),
                    roots: Vec::new(),
                    nodes: Vec::new(),
                    untrusted_note: UNTRUSTED_DATA_NOTE,
                });
            }
        },
        None => None,
    };

    let roots = find_matching_symbols(&conn, &params_in.symbol, source_id, 20, true)?;
    if roots.is_empty() {
        return Ok(CodeGraphResponse {
            query: params_in.symbol,
            direction: "callers".into(),
            roots,
            nodes: Vec::new(),
            untrusted_note: UNTRUSTED_DATA_NOTE,
        });
    }

    let nodes = walk_callers_bfs(&conn, &roots, depth, limit)?;

    Ok(CodeGraphResponse {
        query: params_in.symbol,
        direction: "callers".into(),
        roots,
        nodes,
        untrusted_note: UNTRUSTED_DATA_NOTE,
    })
}

/// `code_callees`: bounded level-by-level forward call graph (`depth` clamped `1..=5`, global visited guard).
pub fn code_callees(db: &Db, params_in: CodeGraphParams) -> Result<CodeGraphResponse> {
    let conn = db.connect()?;
    let depth = params_in
        .depth
        .unwrap_or(DEFAULT_GRAPH_DEPTH)
        .clamp(1, MAX_GRAPH_DEPTH);
    let limit = params_in.limit.unwrap_or(100).clamp(1, 500);
    let source_id = match params_in.source.as_deref() {
        Some(name) => match Db::resolve_source_id(&conn, name)? {
            Some(id) => Some(id),
            None => {
                return Ok(CodeGraphResponse {
                    query: params_in.symbol,
                    direction: "callees".into(),
                    roots: Vec::new(),
                    nodes: Vec::new(),
                    untrusted_note: UNTRUSTED_DATA_NOTE,
                });
            }
        },
        None => None,
    };

    let roots = find_matching_symbols(&conn, &params_in.symbol, source_id, 20, true)?;
    if roots.is_empty() {
        return Ok(CodeGraphResponse {
            query: params_in.symbol,
            direction: "callees".into(),
            roots,
            nodes: Vec::new(),
            untrusted_note: UNTRUSTED_DATA_NOTE,
        });
    }

    let root_ids: Vec<i64> = roots.iter().map(|s| s.id).collect();
    let nodes = walk_callees_bfs(&conn, &root_ids, depth, limit)?;

    Ok(CodeGraphResponse {
        query: params_in.symbol,
        direction: "callees".into(),
        roots,
        nodes,
        untrusted_note: UNTRUSTED_DATA_NOTE,
    })
}

/// `code_flow`: bounded shortest path BFS (`max_depth` clamped `1..=8`, up to 5 shortest paths,
/// hard expansion cap `50_000` to protect against dense diamond blowups).
pub fn code_flow(db: &Db, params_in: CodeFlowParams) -> Result<CodeFlowResponse> {
    let conn = db.connect()?;
    let max_depth = params_in
        .max_depth
        .unwrap_or(DEFAULT_FLOW_DEPTH)
        .clamp(1, MAX_FLOW_DEPTH);
    let source_id = match params_in.source.as_deref() {
        Some(name) => match Db::resolve_source_id(&conn, name)? {
            Some(id) => Some(id),
            None => {
                return Ok(CodeFlowResponse {
                    from: params_in.from,
                    to: params_in.to,
                    paths: Vec::new(),
                    untrusted_note: UNTRUSTED_DATA_NOTE,
                });
            }
        },
        None => None,
    };

    let from_syms = find_matching_symbols(&conn, &params_in.from, source_id, 20, true)?;
    let to_syms = find_matching_symbols(&conn, &params_in.to, source_id, 20, true)?;
    if from_syms.is_empty() || to_syms.is_empty() {
        return Ok(CodeFlowResponse {
            from: params_in.from,
            to: params_in.to,
            paths: Vec::new(),
            untrusted_note: UNTRUSTED_DATA_NOTE,
        });
    }

    let to_set: HashSet<i64> = to_syms.iter().map(|s| s.id).collect();
    let mut sym_cache: HashMap<i64, SymbolRecord> = HashMap::new();
    for s in from_syms.iter().chain(to_syms.iter()) {
        sym_cache.insert(s.id, s.clone());
    }

    // Immediate 0-hop match if any start symbol is already a target symbol.
    let mut found_paths: Vec<Vec<(i64, Option<EdgeConfidence>)>> = Vec::new();
    for s in &from_syms {
        if to_set.contains(&s.id) {
            found_paths.push(vec![(s.id, None)]);
            if found_paths.len() >= MAX_FLOW_PATHS {
                break;
            }
        }
    }

    if found_paths.is_empty() {
        let mut queue: VecDeque<Vec<(i64, Option<EdgeConfidence>)>> = VecDeque::new();
        let mut best_depth: HashMap<i64, usize> = HashMap::new();
        for s in &from_syms {
            queue.push_back(vec![(s.id, None)]);
            best_depth.insert(s.id, 0);
        }

        let mut outgoing_cache: HashMap<i64, Vec<(i64, EdgeConfidence)>> = HashMap::new();
        let mut shortest_found_depth: Option<usize> = None;
        let mut expansions: usize = 0;

        while let Some(path) = queue.pop_front() {
            expansions += 1;
            if expansions > MAX_FLOW_EXPANSIONS {
                break;
            }
            let cur_depth = path.len() - 1;
            if let Some(target_d) = shortest_found_depth
                && cur_depth >= target_d
            {
                break;
            }
            if cur_depth >= max_depth {
                continue;
            }
            let cur_id = path.last().unwrap().0;

            if let std::collections::hash_map::Entry::Vacant(e) = outgoing_cache.entry(cur_id) {
                let neighbors = load_outgoing_callees(&conn, cur_id)?;
                e.insert(neighbors);
            }
            let neighbors = outgoing_cache.get(&cur_id).cloned().unwrap_or_default();
            let next_depth = cur_depth + 1;

            for (next_id, conf) in neighbors {
                // Cycle guard along current path
                if path.iter().any(|(id, _)| *id == next_id) {
                    continue;
                }
                if let Some(&prev_d) = best_depth.get(&next_id)
                    && next_depth > prev_d
                {
                    continue;
                }
                best_depth.insert(next_id, next_depth);

                let mut next_path = path.clone();
                next_path.push((next_id, Some(conf)));

                if to_set.contains(&next_id) {
                    shortest_found_depth = Some(next_depth);
                    found_paths.push(next_path);
                    if found_paths.len() >= MAX_FLOW_PATHS {
                        break;
                    }
                } else if shortest_found_depth.is_none()
                    && next_depth < max_depth
                    && queue.len() + expansions < MAX_FLOW_EXPANSIONS
                {
                    queue.push_back(next_path);
                }
            }

            if found_paths.len() >= MAX_FLOW_PATHS {
                break;
            }
        }
    }

    // Hydrate all symbol IDs appearing in found paths.
    let needed_ids: Vec<i64> = found_paths
        .iter()
        .flat_map(|p| p.iter().map(|(id, _)| *id))
        .filter(|id| !sym_cache.contains_key(id))
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    if !needed_ids.is_empty() {
        for sym in load_symbols_by_ids(&conn, &needed_ids)? {
            sym_cache.insert(sym.id, sym);
        }
    }

    let mut paths = Vec::with_capacity(found_paths.len());
    for raw_path in found_paths {
        let mut steps = Vec::with_capacity(raw_path.len());
        for (sym_id, conf) in raw_path {
            if let Some(sym) = sym_cache.get(&sym_id) {
                steps.push(CallPathStep {
                    symbol_id: sym.id,
                    name: sym.name.clone(),
                    qualified_name: sym.qualified_name.clone(),
                    file_path: sym.file_path.clone(),
                    line: sym.start_line,
                    confidence: conf,
                });
            }
        }
        if !steps.is_empty() {
            paths.push(steps);
        }
    }

    Ok(CodeFlowResponse {
        from: params_in.from,
        to: params_in.to,
        paths,
        untrusted_note: UNTRUSTED_DATA_NOTE,
    })
}

/// `code_blast`: reverse impact from EITHER a symbol name OR a relative file path.
pub fn code_blast(db: &Db, params_in: CodeBlastParams) -> Result<CodeBlastResponse> {
    let conn = db.connect()?;
    let depth = params_in
        .depth
        .unwrap_or(DEFAULT_BLAST_DEPTH)
        .clamp(1, MAX_GRAPH_DEPTH);
    let source_id = match params_in.source.as_deref() {
        Some(name) => match Db::resolve_source_id(&conn, name)? {
            Some(id) => Some(id),
            None => {
                return Ok(CodeBlastResponse {
                    target: params_in.target,
                    matched_symbols: Vec::new(),
                    impacted_callers: Vec::new(),
                    impacted_files: Vec::new(),
                    impacted_tests: Vec::new(),
                    linked_pages: Vec::new(),
                    linked_facts: Vec::new(),
                    untrusted_note: UNTRUSTED_DATA_NOTE,
                });
            }
        },
        None => None,
    };

    let target_trimmed = params_in.target.trim();
    if target_trimmed.is_empty() {
        return Ok(CodeBlastResponse {
            target: params_in.target,
            matched_symbols: Vec::new(),
            impacted_callers: Vec::new(),
            impacted_files: Vec::new(),
            impacted_tests: Vec::new(),
            linked_pages: Vec::new(),
            linked_facts: Vec::new(),
            untrusted_note: UNTRUSTED_DATA_NOTE,
        });
    }

    // 1. Check whether target matches an indexed relative file path.
    let mut impacted_file_set: BTreeSet<String> = BTreeSet::new();
    let matched_files = find_matching_files(&conn, target_trimmed, source_id)?;
    let matched_symbols = if !matched_files.is_empty() {
        for (_, rel_path) in &matched_files {
            impacted_file_set.insert(rel_path.clone());
        }
        let file_ids: Vec<i64> = matched_files.iter().map(|(id, _)| *id).collect();
        load_symbols_in_files(&conn, &file_ids)?
    } else {
        find_matching_symbols(&conn, target_trimmed, source_id, 30, true)?
    };

    for s in &matched_symbols {
        impacted_file_set.insert(s.file_path.clone());
    }

    // 2. Walk reverse callers via bounded level-by-level BFS.
    let impacted_callers = if !matched_symbols.is_empty() {
        walk_callers_bfs(&conn, &matched_symbols, depth, 500)?
    } else {
        Vec::new()
    };

    for node in &impacted_callers {
        impacted_file_set.insert(node.file_path.clone());
    }

    // 3. Also capture any files with incoming edges (including top-level test/spec imports & calls
    // where `caller_symbol_id` may be NULL) targeting any matched or impacted symbol.
    let mut all_impacted_sym_ids: Vec<i64> = matched_symbols.iter().map(|s| s.id).collect();
    for node in &impacted_callers {
        all_impacted_sym_ids.push(node.symbol_id);
    }
    all_impacted_sym_ids.sort_unstable();
    all_impacted_sym_ids.dedup();

    if !all_impacted_sym_ids.is_empty() {
        for rel in find_files_referencing_symbols(&conn, &all_impacted_sym_ids, &matched_symbols)? {
            impacted_file_set.insert(rel);
        }
    }

    let impacted_files: Vec<String> = impacted_file_set.into_iter().collect();
    let impacted_tests: Vec<String> = impacted_files
        .iter()
        .filter(|p| is_test_file(p))
        .cloned()
        .collect();

    // 4. Linked vault/doc pages & active facts.
    let (linked_pages, linked_facts) =
        fetch_linked_context(&conn, &matched_symbols, target_trimmed, source_id)?;

    Ok(CodeBlastResponse {
        target: params_in.target,
        matched_symbols,
        impacted_callers,
        impacted_files,
        impacted_tests,
        linked_pages,
        linked_facts,
        untrusted_note: UNTRUSTED_DATA_NOTE,
    })
}

// ---------------------------------------------------------------------------
// Level-by-Level BFS Call Graph Walkers (Global Visited + Per-Hop Edge Dedup)
// ---------------------------------------------------------------------------

struct HopEdgeRow {
    caller_id: i64,
    callee_id: i64,
    node_id: i64,
    name: String,
    qualified_name: String,
    kind: String,
    file_path: String,
    line: i64,
    edge_kind: String,
    confidence: EdgeConfidence,
    via_symbol: String,
}

fn confidence_rank(c: EdgeConfidence) -> u8 {
    match c {
        EdgeConfidence::Exact => 0,
        EdgeConfidence::Import => 1,
        EdgeConfidence::UniqueExport => 2,
        EdgeConfidence::NameMatch => 3,
    }
}

fn walk_callers_bfs(
    conn: &Connection,
    roots: &[SymbolRecord],
    max_depth: usize,
    limit: usize,
) -> Result<Vec<GraphEdgeNode>> {
    if roots.is_empty() || limit == 0 {
        return Ok(Vec::new());
    }

    let mut visited: HashSet<i64> = roots.iter().map(|s| s.id).collect();
    let mut frontier: Vec<i64> = roots.iter().map(|s| s.id).collect();
    let mut out: Vec<GraphEdgeNode> = Vec::new();

    // Load `(source_id, name, id, qualified_name)` of roots for hop-1 unresolved `name_match` lookup.
    let root_meta = load_root_source_meta(conn, &frontier)?;

    for depth in 1..=max_depth {
        if frontier.is_empty() || out.len() >= limit {
            break;
        }

        let mut hop_rows: Vec<HopEdgeRow> = Vec::new();

        // Indexed resolved callers (`idx_edges_callee_id`)
        for chunk in frontier.chunks(400) {
            let ph = vec!["?"; chunk.len()].join(", ");
            let sql = format!(
                "SELECT
                    e.caller_symbol_id,
                    e.callee_symbol_id,
                    caller.name,
                    caller.qualified_name,
                    caller.kind,
                    f.rel_path,
                    e.line,
                    e.kind,
                    e.confidence,
                    callee.qualified_name
                 FROM symbol_edges e
                 JOIN symbols caller ON caller.id = e.caller_symbol_id
                 JOIN files f ON f.id = caller.file_id
                 JOIN symbols callee ON callee.id = e.callee_symbol_id
                 WHERE e.callee_symbol_id IN ({ph})
                   AND e.caller_symbol_id IS NOT NULL"
            );
            let vals: Vec<Value> = chunk.iter().map(|&id| Value::Integer(id)).collect();
            let mut stmt = conn.prepare(&sql)?;
            let rows = stmt.query_map(params_from_iter(vals), |row| {
                let caller_id: i64 = row.get(0)?;
                let callee_id: i64 = row.get(1)?;
                let conf_str: String = row.get(8)?;
                Ok(HopEdgeRow {
                    caller_id,
                    callee_id,
                    node_id: caller_id,
                    name: row.get(2)?,
                    qualified_name: row.get(3)?,
                    kind: row.get(4)?,
                    file_path: row.get(5)?,
                    line: row.get(6)?,
                    edge_kind: row.get(7)?,
                    confidence: EdgeConfidence::parse(&conf_str),
                    via_symbol: row.get(9)?,
                })
            })?;
            for r in rows {
                hop_rows.push(r?);
            }
        }

        // At depth 1, also capture direct unresolved `name_match` callers using `idx_edges_callee_name`.
        if depth == 1 {
            let mut stmt = conn.prepare(
                "SELECT
                    e.caller_symbol_id,
                    caller.name,
                    caller.qualified_name,
                    caller.kind,
                    f.rel_path,
                    e.line,
                    e.kind,
                    e.confidence
                 FROM symbol_edges e
                 JOIN symbols caller ON caller.id = e.caller_symbol_id
                 JOIN files f ON f.id = caller.file_id
                 WHERE e.source_id = ?1
                   AND e.callee_name = ?2
                   AND e.callee_symbol_id IS NULL
                   AND e.caller_symbol_id IS NOT NULL",
            )?;
            for (root_id, src_id, root_name, root_qname) in &root_meta {
                let rows = stmt.query_map(params![src_id, root_name], |row| {
                    let caller_id: i64 = row.get(0)?;
                    let conf_str: String = row.get(7)?;
                    Ok(HopEdgeRow {
                        caller_id,
                        callee_id: *root_id,
                        node_id: caller_id,
                        name: row.get(1)?,
                        qualified_name: row.get(2)?,
                        kind: row.get(3)?,
                        file_path: row.get(4)?,
                        line: row.get(5)?,
                        edge_kind: row.get(6)?,
                        confidence: EdgeConfidence::parse(&conf_str),
                        via_symbol: root_qname.clone(),
                    })
                })?;
                for r in rows {
                    hop_rows.push(r?);
                }
            }
        }

        // Deterministic sort: highest confidence first, then file path & line.
        hop_rows.sort_by(|a, b| {
            confidence_rank(a.confidence)
                .cmp(&confidence_rank(b.confidence))
                .then_with(|| a.file_path.cmp(&b.file_path))
                .then_with(|| a.line.cmp(&b.line))
                .then_with(|| a.node_id.cmp(&b.node_id))
        });

        let mut seen_pairs: HashSet<(i64, i64)> = HashSet::new();
        let mut next_frontier: Vec<i64> = Vec::new();
        for row in hop_rows {
            if !seen_pairs.insert((row.caller_id, row.callee_id)) {
                continue;
            }
            if !visited.insert(row.node_id) {
                continue;
            }
            next_frontier.push(row.node_id);
            out.push(GraphEdgeNode {
                depth,
                symbol_id: row.node_id,
                name: row.name,
                qualified_name: row.qualified_name,
                kind: row.kind,
                file_path: row.file_path,
                line: row.line,
                edge_kind: row.edge_kind,
                confidence: row.confidence,
                via_symbol: row.via_symbol,
            });
            if out.len() >= limit {
                break;
            }
        }

        frontier = next_frontier;
    }

    Ok(out)
}

fn walk_callees_bfs(
    conn: &Connection,
    root_ids: &[i64],
    max_depth: usize,
    limit: usize,
) -> Result<Vec<GraphEdgeNode>> {
    if root_ids.is_empty() || limit == 0 {
        return Ok(Vec::new());
    }

    let mut visited: HashSet<i64> = root_ids.iter().copied().collect();
    let mut frontier: Vec<i64> = root_ids.to_vec();
    let mut out: Vec<GraphEdgeNode> = Vec::new();

    for depth in 1..=max_depth {
        if frontier.is_empty() || out.len() >= limit {
            break;
        }

        let mut hop_rows: Vec<HopEdgeRow> = Vec::new();

        // Indexed forward callees (`idx_edges_caller`)
        for chunk in frontier.chunks(400) {
            let ph = vec!["?"; chunk.len()].join(", ");
            let sql = format!(
                "SELECT
                    e.caller_symbol_id,
                    e.callee_symbol_id,
                    callee.name,
                    callee.qualified_name,
                    callee.kind,
                    f.rel_path,
                    e.line,
                    e.kind,
                    e.confidence,
                    caller.qualified_name
                 FROM symbol_edges e
                 JOIN symbols callee ON callee.id = e.callee_symbol_id
                 JOIN files f ON f.id = callee.file_id
                 JOIN symbols caller ON caller.id = e.caller_symbol_id
                 WHERE e.caller_symbol_id IN ({ph})
                   AND e.callee_symbol_id IS NOT NULL"
            );
            let vals: Vec<Value> = chunk.iter().map(|&id| Value::Integer(id)).collect();
            let mut stmt = conn.prepare(&sql)?;
            let rows = stmt.query_map(params_from_iter(vals), |row| {
                let caller_id: i64 = row.get(0)?;
                let callee_id: i64 = row.get(1)?;
                let conf_str: String = row.get(8)?;
                Ok(HopEdgeRow {
                    caller_id,
                    callee_id,
                    node_id: callee_id,
                    name: row.get(2)?,
                    qualified_name: row.get(3)?,
                    kind: row.get(4)?,
                    file_path: row.get(5)?,
                    line: row.get(6)?,
                    edge_kind: row.get(7)?,
                    confidence: EdgeConfidence::parse(&conf_str),
                    via_symbol: row.get(9)?,
                })
            })?;
            for r in rows {
                hop_rows.push(r?);
            }
        }

        hop_rows.sort_by(|a, b| {
            confidence_rank(a.confidence)
                .cmp(&confidence_rank(b.confidence))
                .then_with(|| a.file_path.cmp(&b.file_path))
                .then_with(|| a.line.cmp(&b.line))
                .then_with(|| a.node_id.cmp(&b.node_id))
        });

        let mut seen_pairs: HashSet<(i64, i64)> = HashSet::new();
        let mut next_frontier: Vec<i64> = Vec::new();
        for row in hop_rows {
            if !seen_pairs.insert((row.caller_id, row.callee_id)) {
                continue;
            }
            if !visited.insert(row.node_id) {
                continue;
            }
            next_frontier.push(row.node_id);
            out.push(GraphEdgeNode {
                depth,
                symbol_id: row.node_id,
                name: row.name,
                qualified_name: row.qualified_name,
                kind: row.kind,
                file_path: row.file_path,
                line: row.line,
                edge_kind: row.edge_kind,
                confidence: row.confidence,
                via_symbol: row.via_symbol,
            });
            if out.len() >= limit {
                break;
            }
        }

        frontier = next_frontier;
    }

    Ok(out)
}

fn load_root_source_meta(
    conn: &Connection,
    root_ids: &[i64],
) -> Result<Vec<(i64, i64, String, String)>> {
    let mut out = Vec::new();
    for chunk in root_ids.chunks(400) {
        let ph = vec!["?"; chunk.len()].join(", ");
        let sql = format!(
            "SELECT id, source_id, name, qualified_name FROM symbols WHERE id IN ({ph})"
        );
        let vals: Vec<Value> = chunk.iter().map(|&id| Value::Integer(id)).collect();
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(params_from_iter(vals), |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
            ))
        })?;
        for r in rows {
            out.push(r?);
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Symbol, File, Edge & Linked Context Helpers
// ---------------------------------------------------------------------------

fn normalize_dotted_symbol(raw: &str) -> String {
    if !raw.contains('/') && raw.contains('.') {
        raw.replace('.', "::")
    } else {
        raw.to_string()
    }
}

/// Find symbols matching `query` in priority order:
/// 1) Exact `name` match
/// 2) Qualified name match (`qualified_name = ?` or `qualified_name LIKE '%::' || ? ESCAPE '\'`,
///    supporting dotted `AuthService.verify` -> `AuthService::verify`, plus case-insensitive exact)
/// 3) Optional FTS5 match on `symbols_fts`
fn find_matching_symbols(
    conn: &Connection,
    query: &str,
    source_id: Option<i64>,
    limit: usize,
    allow_fts: bool,
) -> Result<Vec<SymbolRecord>> {
    let q = query.trim();
    if q.is_empty() {
        return Ok(Vec::new());
    }

    // Tier 1: Exact name match
    let exact = query_symbols_where(
        conn,
        "s.name = ?",
        vec![Value::Text(q.to_string())],
        source_id,
        limit,
    )?;
    if !exact.is_empty() {
        return Ok(exact);
    }

    // Tier 2: Qualified name match (`exact qualified_name` or `::Container::name` suffix;
    // also normalize dotted `AuthService.verify` -> `AuthService::verify`)
    let dotted_norm = normalize_dotted_symbol(q);
    let suffix_pat = format!("%::{}", escape_like(&dotted_norm));
    let qualified = query_symbols_where(
        conn,
        "(s.qualified_name = ? OR s.qualified_name = ? OR s.qualified_name LIKE ? ESCAPE '\\')",
        vec![
            Value::Text(q.to_string()),
            Value::Text(dotted_norm),
            Value::Text(suffix_pat),
        ],
        source_id,
        limit,
    )?;
    if !qualified.is_empty() {
        return Ok(qualified);
    }

    // Tier 2b: Case-insensitive exact name fallback
    let ci = query_symbols_where(
        conn,
        "LOWER(s.name) = LOWER(?)",
        vec![Value::Text(q.to_string())],
        source_id,
        limit,
    )?;
    if !ci.is_empty() {
        return Ok(ci);
    }

    if !allow_fts {
        return Ok(Vec::new());
    }

    // Tier 3: FTS5 search on `symbols_fts` (strict AND over split identifier sub-terms, capped at 24 tokens)
    if let Some(fts_query) = build_safe_fts5_query(q) {
        let mut sql = String::from(
            "SELECT
                s.id, so.name, f.rel_path, f.lang, s.name, s.qualified_name,
                s.kind, s.signature, s.doc_comment, s.start_line, s.end_line, s.is_exported
             FROM symbols_fts fts
             JOIN symbols s ON s.id = fts.rowid
             JOIN files f ON f.id = s.file_id
             JOIN sources so ON so.id = s.source_id
             WHERE symbols_fts MATCH ?",
        );
        let mut vals = vec![Value::Text(fts_query)];
        if let Some(sid) = source_id {
            sql.push_str(" AND s.source_id = ?");
            vals.push(Value::Integer(sid));
        }
        sql.push_str(" ORDER BY bm25(symbols_fts) ASC, s.is_exported DESC LIMIT ?");
        vals.push(Value::Integer(limit as i64));

        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(params_from_iter(vals), map_symbol_record)?;
        let mut hits = Vec::new();
        for r in rows {
            hits.push(r?);
        }
        if !hits.is_empty() {
            return Ok(hits);
        }
    }

    Ok(Vec::new())
}

fn query_symbols_where(
    conn: &Connection,
    where_clause: &str,
    mut vals: Vec<Value>,
    source_id: Option<i64>,
    limit: usize,
) -> Result<Vec<SymbolRecord>> {
    let mut sql = format!(
        "SELECT
            s.id, so.name, f.rel_path, f.lang, s.name, s.qualified_name,
            s.kind, s.signature, s.doc_comment, s.start_line, s.end_line, s.is_exported
         FROM symbols s
         JOIN files f ON f.id = s.file_id
         JOIN sources so ON so.id = s.source_id
         WHERE {where_clause}"
    );
    if let Some(sid) = source_id {
        sql.push_str(" AND s.source_id = ?");
        vals.push(Value::Integer(sid));
    }
    sql.push_str(" ORDER BY s.is_exported DESC, f.rel_path ASC, s.start_line ASC LIMIT ?");
    vals.push(Value::Integer(limit as i64));

    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(params_from_iter(vals), map_symbol_record)?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

fn load_symbols_by_ids(conn: &Connection, ids: &[i64]) -> Result<Vec<SymbolRecord>> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for chunk in ids.chunks(400) {
        let placeholders = vec!["?"; chunk.len()].join(", ");
        let sql = format!(
            "SELECT
                s.id, so.name, f.rel_path, f.lang, s.name, s.qualified_name,
                s.kind, s.signature, s.doc_comment, s.start_line, s.end_line, s.is_exported
             FROM symbols s
             JOIN files f ON f.id = s.file_id
             JOIN sources so ON so.id = s.source_id
             WHERE s.id IN ({placeholders})"
        );
        let vals: Vec<Value> = chunk.iter().map(|&id| Value::Integer(id)).collect();
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(params_from_iter(vals), map_symbol_record)?;
        for r in rows {
            out.push(r?);
        }
    }
    Ok(out)
}

fn load_symbols_in_files(conn: &Connection, file_ids: &[i64]) -> Result<Vec<SymbolRecord>> {
    if file_ids.is_empty() {
        return Ok(Vec::new());
    }
    let placeholders = vec!["?"; file_ids.len()].join(", ");
    let sql = format!(
        "SELECT
            s.id, so.name, f.rel_path, f.lang, s.name, s.qualified_name,
            s.kind, s.signature, s.doc_comment, s.start_line, s.end_line, s.is_exported
         FROM symbols s
         JOIN files f ON f.id = s.file_id
         JOIN sources so ON so.id = s.source_id
         WHERE s.file_id IN ({placeholders})
         ORDER BY f.rel_path ASC, s.start_line ASC"
    );
    let vals: Vec<Value> = file_ids.iter().map(|&id| Value::Integer(id)).collect();
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(params_from_iter(vals), map_symbol_record)?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

fn find_matching_files(
    conn: &Connection,
    target: &str,
    source_id: Option<i64>,
) -> Result<Vec<(i64, String)>> {
    let norm = normalize_rel_path(target);
    if norm.is_empty() {
        return Ok(Vec::new());
    }

    // 1. Exact rel_path match (uses `idx_files_rel_path` / `UNIQUE(source_id, rel_path)`)
    let mut sql = String::from("SELECT id, rel_path FROM files WHERE rel_path = ?");
    let mut vals = vec![Value::Text(norm.clone())];
    if let Some(sid) = source_id {
        sql.push_str(" AND source_id = ?");
        vals.push(Value::Integer(sid));
    }
    sql.push_str(" ORDER BY rel_path ASC");
    let mut stmt = conn.prepare(&sql)?;
    let mut out: Vec<(i64, String)> = stmt
        .query_map(params_from_iter(vals), |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    if !out.is_empty() {
        return Ok(out);
    }

    // 2. Escaped suffix path match when target looks like a path or filename with extension (`/` or `.`)
    if norm.contains('/') || norm.contains('.') {
        let mut sql2 =
            String::from("SELECT id, rel_path FROM files WHERE rel_path LIKE ? ESCAPE '\\'");
        let mut vals2 = vec![Value::Text(format!("%/{}", escape_like(&norm)))];
        if let Some(sid) = source_id {
            sql2.push_str(" AND source_id = ?");
            vals2.push(Value::Integer(sid));
        }
        sql2.push_str(" ORDER BY rel_path ASC LIMIT 20");
        let mut stmt2 = conn.prepare(&sql2)?;
        out = stmt2
            .query_map(params_from_iter(vals2), |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
    }
    Ok(out)
}

fn find_files_referencing_symbols(
    conn: &Connection,
    sym_ids: &[i64],
    root_symbols: &[SymbolRecord],
) -> Result<Vec<String>> {
    let mut out: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    // Indexed lookup via `idx_edges_callee_id`
    for chunk in sym_ids.chunks(400) {
        let placeholders = vec!["?"; chunk.len()].join(", ");
        let sql = format!(
            "SELECT DISTINCT f.rel_path
             FROM symbol_edges e
             JOIN files f ON f.id = e.file_id
             WHERE e.callee_symbol_id IN ({placeholders})"
        );
        let vals: Vec<Value> = chunk.iter().map(|&id| Value::Integer(id)).collect();
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(params_from_iter(vals), |r| r.get::<_, String>(0))?;
        for r in rows {
            let p = r?;
            if seen.insert(p.clone()) {
                out.push(p);
            }
        }
    }

    // Indexed lookup via `idx_edges_callee_name(source_id, callee_name)` for unresolved `name_match` edges
    let root_ids: Vec<i64> = root_symbols.iter().map(|s| s.id).collect();
    let root_meta = load_root_source_meta(conn, &root_ids)?;
    if !root_meta.is_empty() {
        let mut stmt = conn.prepare(
            "SELECT DISTINCT f.rel_path
             FROM symbol_edges e
             JOIN files f ON f.id = e.file_id
             WHERE e.source_id = ?1
               AND e.callee_name = ?2
               AND e.callee_symbol_id IS NULL",
        )?;
        let mut seen_src_name: HashSet<(i64, String)> = HashSet::new();
        for (_, src_id, name, _) in root_meta {
            if !seen_src_name.insert((src_id, name.clone())) {
                continue;
            }
            let rows = stmt.query_map(params![src_id, name], |r| r.get::<_, String>(0))?;
            for r in rows {
                let p = r?;
                if seen.insert(p.clone()) {
                    out.push(p);
                }
            }
        }
    }

    Ok(out)
}

fn load_outgoing_callees(conn: &Connection, caller_id: i64) -> Result<Vec<(i64, EdgeConfidence)>> {
    let mut stmt = conn.prepare_cached(
        "SELECT callee_symbol_id, confidence
         FROM symbol_edges
         WHERE caller_symbol_id = ?1 AND callee_symbol_id IS NOT NULL
         ORDER BY
            CASE confidence
                WHEN 'exact' THEN 0
                WHEN 'import' THEN 1
                WHEN 'unique_export' THEN 2
                ELSE 3
            END ASC,
            line ASC",
    )?;
    let rows = stmt.query_map(params![caller_id], |r| {
        let id: i64 = r.get(0)?;
        let conf: String = r.get(1)?;
        Ok((id, EdgeConfidence::parse(&conf)))
    })?;
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for r in rows {
        let (id, conf) = r?;
        if seen.insert(id) {
            out.push((id, conf));
        }
    }
    Ok(out)
}

fn map_symbol_record(row: &rusqlite::Row<'_>) -> rusqlite::Result<SymbolRecord> {
    Ok(SymbolRecord {
        id: row.get(0)?,
        source: row.get(1)?,
        file_path: row.get(2)?,
        lang: row.get(3)?,
        name: row.get(4)?,
        qualified_name: row.get(5)?,
        kind: row.get(6)?,
        signature: row.get(7)?,
        doc_comment: row.get(8)?,
        start_line: row.get(9)?,
        end_line: row.get(10)?,
        is_exported: row.get::<_, i64>(11)? != 0,
    })
}

/// Fetch vault/doc `links` and active `facts` associated with matched symbols or query target.
fn fetch_linked_context(
    conn: &Connection,
    symbols: &[SymbolRecord],
    raw_query: &str,
    source_id: Option<i64>,
) -> Result<(Vec<LinkRecord>, Vec<FactRecord>)> {
    let sym_ids: Vec<i64> = symbols.iter().map(|s| s.id).collect();
    let mut name_set: Vec<String> = Vec::new();
    let mut seen_names: HashSet<String> = HashSet::new();

    let mut push_name = |n: String| {
        if !n.is_empty() && seen_names.insert(n.clone()) {
            name_set.push(n);
        }
    };

    let trimmed = raw_query.trim();
    if !trimmed.is_empty() {
        push_name(trimmed.to_string());
        let dotted = normalize_dotted_symbol(trimmed);
        if dotted != trimmed {
            push_name(dotted);
        }
    }
    for s in symbols {
        push_name(s.name.clone());
        push_name(s.qualified_name.clone());
        push_name(s.file_path.clone());
        // Also include `Container::name` and `Container.name` forms so dotted `dst_symbol` links match.
        let parts: Vec<&str> = s.qualified_name.split("::").collect();
        if parts.len() >= 3 {
            let short_colon = format!("{}::{}", parts[parts.len() - 2], parts[parts.len() - 1]);
            let short_dot = format!("{}.{}", parts[parts.len() - 2], parts[parts.len() - 1]);
            push_name(short_colon);
            push_name(short_dot);
        }
    }

    // 1. Linked pages (`links` matching `dst_symbol_id` or `dst_symbol`)
    let mut linked_pages = Vec::new();
    let mut linked_page_ids: Vec<i64> = Vec::new();
    let mut seen_page_keys: HashSet<(String, Option<String>, String, String)> = HashSet::new();

    if !sym_ids.is_empty() || !name_set.is_empty() {
        let mut conds = Vec::new();
        let mut vals: Vec<Value> = Vec::new();
        if !sym_ids.is_empty() {
            let ph = vec!["?"; sym_ids.len()].join(", ");
            conds.push(format!("l.dst_symbol_id IN ({ph})"));
            for &id in &sym_ids {
                vals.push(Value::Integer(id));
            }
        }
        if !name_set.is_empty() {
            let ph = vec!["?"; name_set.len()].join(", ");
            conds.push(format!("l.dst_symbol IN ({ph})"));
            for n in &name_set {
                vals.push(Value::Text(n.clone()));
            }
        }

        let sql = format!(
            "SELECT p.id, p.slug, p.title, l.dst_slug, l.dst_symbol, l.kind, l.context
             FROM links l
             JOIN pages p ON p.id = l.src_page_id
             WHERE {}
             ORDER BY p.updated_at DESC
             LIMIT 50",
            conds.join(" OR ")
        );
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(params_from_iter(vals), |row| {
            Ok((
                row.get::<_, i64>(0)?,
                LinkRecord {
                    src_slug: row.get(1)?,
                    src_title: row.get(2)?,
                    dst_slug: row.get(3)?,
                    dst_symbol: row.get(4)?,
                    kind: row.get(5)?,
                    context: row.get(6)?,
                },
            ))
        })?;
        for r in rows {
            let (pid, rec) = r?;
            if !linked_page_ids.contains(&pid) {
                linked_page_ids.push(pid);
            }
            let key = (
                rec.src_slug.clone(),
                rec.dst_symbol.clone(),
                rec.kind.clone(),
                rec.context.clone(),
            );
            if seen_page_keys.insert(key) {
                linked_pages.push(rec);
            }
        }
    }

    // 2. Linked active facts (linked via `page_id` OR matching subject/object terms with escaped LIKE)
    let mut linked_facts = Vec::new();
    let mut seen_fact_ids: HashSet<i64> = HashSet::new();

    let mut fact_conds: Vec<String> = Vec::new();
    let mut fact_vals: Vec<Value> = Vec::new();

    if !linked_page_ids.is_empty() {
        let ph = vec!["?"; linked_page_ids.len()].join(", ");
        fact_conds.push(format!("fa.page_id IN ({ph})"));
        for &pid in &linked_page_ids {
            fact_vals.push(Value::Integer(pid));
        }
    }
    for term in name_set.iter().filter(|t| t.len() >= 3).take(12) {
        let pat = format!("%{}%", escape_like(&term.to_ascii_lowercase()));
        fact_conds.push(
            "(LOWER(fa.subject) LIKE ? ESCAPE '\\' OR LOWER(fa.object) LIKE ? ESCAPE '\\')"
                .to_string(),
        );
        fact_vals.push(Value::Text(pat.clone()));
        fact_vals.push(Value::Text(pat));
    }

    if !fact_conds.is_empty() {
        let mut sql = format!(
            "SELECT
                fa.id, so.name, p.slug, fa.subject, fa.predicate, fa.object,
                fa.rationale, fa.confidence, fa.status, fa.created_at, fa.updated_at, fa.access_count
             FROM facts fa
             JOIN sources so ON so.id = fa.source_id
             LEFT JOIN pages p ON p.id = fa.page_id
             WHERE fa.status = 'active' AND ({})",
            fact_conds.join(" OR ")
        );
        // Only global `vault` source (`so.name = 'vault'`) is shared across repo-scoped queries;
        // never leak facts scoped to another repository's placeholder source!
        if let Some(sid) = source_id {
            sql.push_str(" AND (fa.source_id = ? OR so.name = ?)");
            fact_vals.push(Value::Integer(sid));
            fact_vals.push(Value::Text(crate::db::VAULT_SOURCE_NAME.to_string()));
        }
        sql.push_str(" ORDER BY fa.confidence DESC, fa.updated_at DESC LIMIT 30");

        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(params_from_iter(fact_vals), |row| {
            let status_str: String = row.get(8)?;
            Ok(FactRecord {
                id: row.get(0)?,
                source: row.get(1)?,
                page_slug: row.get(2)?,
                subject: row.get(3)?,
                predicate: row.get(4)?,
                object: row.get(5)?,
                rationale: row.get(6)?,
                confidence: row.get(7)?,
                status: FactStatus::parse(&status_str),
                created_at: row.get(9)?,
                updated_at: row.get(10)?,
                access_count: row.get(11)?,
            })
        })?;
        for r in rows {
            let f = r?;
            if seen_fact_ids.insert(f.id) {
                linked_facts.push(f);
            }
        }
    }

    Ok((linked_pages, linked_facts))
}

pub(crate) fn build_safe_fts5_query(raw: &str) -> Option<String> {
    let mut tokens: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for raw_part in raw.split(|c: char| !c.is_alphanumeric() && c != '_') {
        if raw_part.is_empty() {
            continue;
        }
        let split = split_identifiers(raw_part);
        let parts: Vec<&str> = split.split_whitespace().collect();
        // When `split_identifiers` emits `[whole, sub1, sub2, ...]`, drop `whole` so cross-case
        // queries like `verify_token` match `verifyToken` via `"verify" AND "token"`.
        let sub_slice = if parts.len() > 1 {
            &parts[1..]
        } else {
            &parts[..]
        };
        for tok in sub_slice {
            let clean: String = tok
                .chars()
                .filter(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            if !clean.is_empty() && seen.insert(clean.clone()) {
                tokens.push(format!("\"{clean}\""));
                if tokens.len() >= MAX_FTS_TOKENS {
                    return Some(tokens.join(" AND "));
                }
            }
        }
    }
    if tokens.is_empty() {
        None
    } else {
        Some(tokens.join(" AND "))
    }
}
