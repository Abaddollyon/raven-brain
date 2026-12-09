use raven_brain_core::types::*;
use serde::Serialize;
use std::fmt::Write as _;

#[derive(Debug, Clone, Serialize)]
pub struct InitReport {
    pub home_dir: String,
    pub vault_dir: String,
    pub db_path: String,
    pub config_path: String,
}

pub fn format_init(r: &InitReport) -> String {
    format!(
        "Initialized raven-brain\n  home:   {}\n  vault:  {}\n  db:     {}\n  config: {}",
        r.home_dir, r.vault_dir, r.db_path, r.config_path
    )
}

pub fn format_status(r: &StatusReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "raven-brain status");
    let _ = writeln!(out, "  home:       {}", r.home_dir);
    let _ = writeln!(
        out,
        "  db:         {} ({}, schema v{})",
        r.db_path,
        human_bytes(r.db_size_bytes),
        r.schema_version
    );
    let embed_desc = if r.embedder_model.is_empty() {
        r.embedder_provider.clone()
    } else {
        format!("{} ({})", r.embedder_provider, r.embedder_model)
    };
    let _ = writeln!(out, "  embedder:   {embed_desc}");
    let _ = writeln!(
        out,
        "  totals:     {} sources, {} files, {} pages, {} chunks, {} active facts, {} symbols, {} edges, {} embeddings",
        r.total_sources,
        r.total_files,
        r.total_pages,
        r.total_chunks,
        r.total_facts_active,
        r.total_symbols,
        r.total_edges,
        r.total_embeddings
    );

    if !r.sources.is_empty() {
        let _ = writeln!(out, "  sources:");
        for s in &r.sources {
            let _ = writeln!(
                out,
                "    - {} [{}] files={} pages={} symbols={} edges={} ({})",
                s.name,
                s.kind.as_str(),
                s.files,
                s.pages,
                s.symbols,
                s.edges,
                s.root_path
            );
        }
    }
    out.trim_end().to_string()
}

pub fn format_doctor(r: &DoctorReport) -> String {
    let mut out = String::new();
    let status = if r.integrity_ok { "OK" } else { "FAILED" };
    let _ = writeln!(out, "doctor: integrity {status} ({})", r.integrity_detail);
    if r.rebuilt {
        let _ = writeln!(
            out,
            "  rebuilt: pages_reindexed={}, facts_replayed={}, repos_reindexed={}",
            r.pages_reindexed, r.facts_replayed, r.repos_reindexed
        );
    }
    if !r.issues.is_empty() {
        let _ = writeln!(out, "  issues:");
        for issue in &r.issues {
            let _ = writeln!(out, "    - {issue}");
        }
    }
    out.trim_end().to_string()
}

pub fn format_index_report(r: &IndexReport) -> String {
    format!(
        "indexed `{}` ({}) in {}ms\n  files: scanned={} indexed={} unchanged={} skipped={} removed={}\n  items: symbols={} edges={} (resolved={}) chunks={}",
        r.source,
        r.root_path,
        r.elapsed_ms,
        r.files_scanned,
        r.files_indexed,
        r.files_skipped_unchanged,
        r.files_skipped_ignored_or_large,
        r.files_removed,
        r.symbols_indexed,
        r.edges_indexed,
        r.edges_resolved,
        r.chunks_indexed
    )
}

pub fn format_embed_report(r: &EmbedReport) -> String {
    let model = if r.model.is_empty() {
        "-"
    } else {
        r.model.as_str()
    };
    format!(
        "embed: provider={} model={} embedded={} skipped={} elapsed={}ms",
        r.provider, model, r.items_embedded, r.items_skipped, r.elapsed_ms
    )
}

pub fn format_search(r: &SearchResponse) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "search {:?} [{}] — {} hit(s)",
        r.query,
        r.mode,
        r.hits.len()
    );
    for (idx, h) in r.hits.iter().enumerate() {
        let loc = match h.line {
            Some(line) if !h.path.is_empty() => format!("{}:{line}", h.path),
            _ if !h.path.is_empty() => h.path.clone(),
            _ => h.slug.clone().unwrap_or_default(),
        };
        let sigs = if h.signals.is_empty() {
            String::new()
        } else {
            format!(" [{}]", h.signals.join(","))
        };
        let _ = writeln!(
            out,
            "  {}. [{}] {} ({}{}{}) score={:.4}{}",
            idx + 1,
            h.hit_kind,
            h.title,
            h.source,
            if loc.is_empty() { "" } else { " | " },
            loc,
            h.score,
            sigs
        );
        if !h.snippet.is_empty() {
            let clean = compact_line(&h.snippet, 200);
            let _ = writeln!(out, "     {clean}");
        }
    }
    out.trim_end().to_string()
}

pub fn format_recall(r: &RecallResponse) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "recall {:?} — {} fact(s), {} chunk(s)",
        r.query,
        r.facts.len(),
        r.chunks.len()
    );
    for f in &r.facts {
        let _ = writeln!(out, "  {}", format_fact_line(f));
    }
    if !r.chunks.is_empty() {
        let _ = writeln!(out, "  context chunks:");
        for h in &r.chunks {
            let _ = writeln!(
                out,
                "    - [{}] {} ({} | {})",
                h.hit_kind, h.title, h.source, h.path
            );
            if !h.snippet.is_empty() {
                let _ = writeln!(out, "      {}", compact_line(&h.snippet, 160));
            }
        }
    }
    out.trim_end().to_string()
}

pub fn format_remember(r: &RememberResult) -> String {
    let mut out = format!("remembered {}", format_fact_line(&r.fact));
    if !r.superseded_ids.is_empty() {
        let ids: Vec<String> = r.superseded_ids.iter().map(|i| format!("#{i}")).collect();
        let _ = write!(out, "\n  superseded: {}", ids.join(", "));
    }
    out
}

pub fn format_forget(r: &ForgetResult) -> String {
    let mut parts = Vec::new();
    if let Some(id) = r.forgotten_fact_id {
        parts.push(format!("fact #{id}"));
    }
    if let Some(ref slug) = r.deleted_slug {
        parts.push(format!("page `{slug}`"));
    }
    if parts.is_empty() {
        return format!("forget: changed={}", r.changed);
    }
    format!(
        "forget: {} (changed={})",
        parts.join(", "),
        r.changed
    )
}

pub fn format_page_summary(p: &PageSummary) -> String {
    let tags = if p.tags.is_empty() {
        String::new()
    } else {
        format!(" tags=[{}]", p.tags.join(", "))
    };
    let taint = if p.taint != TaintLevel::User {
        format!(" taint={}", p.taint.as_str())
    } else {
        String::new()
    };
    let pin = if p.pinned { " [pinned]" } else { "" };
    let mut out = format!(
        "page `{}` [{}] — {} (source={}, path={}{}){}{}",
        p.slug,
        p.kind.as_str(),
        p.title,
        p.source,
        p.rel_path,
        taint,
        pin,
        tags
    );
    if !p.summary.is_empty() {
        let _ = write!(out, "\n  summary: {}", p.summary);
    }
    out
}

pub fn format_page_list(pages: &[PageSummary]) -> String {
    if pages.is_empty() {
        return "No pages found.".to_string();
    }
    let mut out = format!("{} page(s):\n", pages.len());
    for p in pages {
        let tags = if p.tags.is_empty() {
            String::new()
        } else {
            format!(" [{}]", p.tags.join(","))
        };
        let _ = writeln!(
            out,
            "  - {} ({}, {}): {}{}",
            p.slug,
            p.kind.as_str(),
            p.source,
            p.title,
            tags
        );
    }
    out.trim_end().to_string()
}

pub fn format_page_detail(d: &PageDetail) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "{}", format_page_summary(&d.page));
    let _ = writeln!(out, "---");
    let _ = writeln!(out, "{}", d.body.trim_end());
    if !d.outgoing_links.is_empty() {
        let _ = writeln!(out, "\noutgoing links ({}):", d.outgoing_links.len());
        for l in &d.outgoing_links {
            let dst = l
                .dst_slug
                .as_deref()
                .or(l.dst_symbol.as_deref())
                .unwrap_or("?");
            let _ = writeln!(out, "  -> [{}] {dst}", l.kind);
        }
    }
    if !d.backlinks.is_empty() {
        let _ = writeln!(out, "\nbacklinks ({}):", d.backlinks.len());
        for l in &d.backlinks {
            let _ = writeln!(out, "  <- [{}] {} ({})", l.kind, l.src_slug, l.src_title);
        }
    }
    if !d.linked_facts.is_empty() {
        let _ = writeln!(out, "\nlinked facts ({}):", d.linked_facts.len());
        for f in &d.linked_facts {
            let _ = writeln!(out, "  {}", format_fact_line(f));
        }
    }
    out.trim_end().to_string()
}

pub fn format_backlinks(r: &BacklinksResponse) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "backlinks for `{}` — {} link(s), {} fact(s)",
        r.target,
        r.backlinks.len(),
        r.linked_facts.len()
    );
    for l in &r.backlinks {
        let ctx = if l.context.is_empty() {
            String::new()
        } else {
            format!(": {}", compact_line(&l.context, 120))
        };
        let _ = writeln!(
            out,
            "  <- [{}] {} ({}){}",
            l.kind, l.src_slug, l.src_title, ctx
        );
    }
    for f in &r.linked_facts {
        let _ = writeln!(out, "  fact {}", format_fact_line(f));
    }
    out.trim_end().to_string()
}

pub fn format_code_def(r: &CodeDefResponse) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "code def `{}` — {} definition(s)",
        r.query,
        r.definitions.len()
    );
    for s in &r.definitions {
        let _ = writeln!(out, "  {}", format_symbol_line(s));
        if !s.signature.is_empty() {
            let _ = writeln!(out, "    sig: {}", compact_line(&s.signature, 160));
        }
        if !s.doc_comment.is_empty() {
            let _ = writeln!(out, "    doc: {}", compact_line(&s.doc_comment, 160));
        }
    }
    append_linked_context(&mut out, &r.linked_pages, &r.linked_facts);
    out.trim_end().to_string()
}

pub fn format_code_refs(r: &CodeRefsResponse) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "code refs `{}` — {} reference(s)",
        r.query,
        r.references.len()
    );
    for rf in &r.references {
        let caller = rf
            .caller_qualified
            .as_deref()
            .or(rf.caller_name.as_deref())
            .unwrap_or("<top-level>");
        let _ = writeln!(
            out,
            "  - {}:{} [{} | {}] {} -> {} ({})",
            rf.file_path,
            rf.line,
            rf.edge_kind,
            rf.confidence.as_str(),
            caller,
            rf.callee_name,
            rf.source
        );
    }
    out.trim_end().to_string()
}

pub fn format_code_graph(r: &CodeGraphResponse) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "code {} `{}` — {} root(s), {} node(s)",
        r.direction,
        r.query,
        r.roots.len(),
        r.nodes.len()
    );
    for root in &r.roots {
        let _ = writeln!(out, "  root: {}", format_symbol_line(root));
    }
    for n in &r.nodes {
        let indent = "  ".repeat(n.depth.min(6));
        let _ = writeln!(
            out,
            "{indent}d{} [{} | {}] {} ({}) @ {}:{} via {}",
            n.depth,
            n.edge_kind,
            n.confidence.as_str(),
            n.qualified_name,
            n.kind,
            n.file_path,
            n.line,
            n.via_symbol
        );
    }
    out.trim_end().to_string()
}

pub fn format_code_flow(r: &CodeFlowResponse) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "code flow `{}` -> `{}` — {} path(s)",
        r.from,
        r.to,
        r.paths.len()
    );
    for (idx, path) in r.paths.iter().enumerate() {
        let chain: Vec<String> = path
            .iter()
            .map(|step| {
                let conf = step
                    .confidence
                    .map(|c| format!("[{}] ", c.as_str()))
                    .unwrap_or_default();
                format!("{conf}{} ({}:{})", step.name, step.file_path, step.line)
            })
            .collect();
        let _ = writeln!(out, "  {}. {}", idx + 1, chain.join(" -> "));
    }
    out.trim_end().to_string()
}

pub fn format_code_blast(r: &CodeBlastResponse) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "code blast `{}` — {} symbol(s), {} caller(s), {} file(s), {} test(s)",
        r.target,
        r.matched_symbols.len(),
        r.impacted_callers.len(),
        r.impacted_files.len(),
        r.impacted_tests.len()
    );
    for s in &r.matched_symbols {
        let _ = writeln!(out, "  target: {}", format_symbol_line(s));
    }
    if !r.impacted_callers.is_empty() {
        let _ = writeln!(out, "  impacted callers:");
        for n in &r.impacted_callers {
            let _ = writeln!(
                out,
                "    d{} {} ({}) @ {}:{} [{} | {}]",
                n.depth,
                n.qualified_name,
                n.kind,
                n.file_path,
                n.line,
                n.edge_kind,
                n.confidence.as_str()
            );
        }
    }
    if !r.impacted_files.is_empty() {
        let _ = writeln!(out, "  impacted files:");
        for f in &r.impacted_files {
            let _ = writeln!(out, "    - {f}");
        }
    }
    if !r.impacted_tests.is_empty() {
        let _ = writeln!(out, "  impacted tests:");
        for t in &r.impacted_tests {
            let _ = writeln!(out, "    - {t}");
        }
    }
    append_linked_context(&mut out, &r.linked_pages, &r.linked_facts);
    out.trim_end().to_string()
}

fn format_fact_line(f: &FactRecord) -> String {
    let taint_tag = if f.taint != TaintLevel::User {
        format!(" | taint:{}", f.taint.as_str())
    } else {
        String::new()
    };
    let pin_tag = if f.pinned { " | pinned" } else { "" };
    let mut s = format!(
        "#{} [{} | {}{}{}] {} | {} | {} (conf={:.2})",
        f.id,
        f.status.as_str(),
        f.source,
        taint_tag,
        pin_tag,
        f.subject,
        f.predicate,
        f.object,
        f.confidence
    );
    if !f.rationale.is_empty() {
        let _ = write!(s, " — {}", compact_line(&f.rationale, 120));
    }
    if let Some(ref slug) = f.page_slug {
        let _ = write!(s, " [page:{slug}]");
    }
    s
}

fn format_symbol_line(s: &SymbolRecord) -> String {
    let exp = if s.is_exported { " [exported]" } else { "" };
    format!(
        "{} {} @ {}:{}-{} ({}, {}){}",
        s.kind, s.qualified_name, s.file_path, s.start_line, s.end_line, s.source, s.lang, exp
    )
}

fn append_linked_context(out: &mut String, pages: &[LinkRecord], facts: &[FactRecord]) {
    if !pages.is_empty() {
        let _ = writeln!(out, "  linked pages:");
        for p in pages {
            let _ = writeln!(out, "    - [{}] {} ({})", p.kind, p.src_slug, p.src_title);
        }
    }
    if !facts.is_empty() {
        let _ = writeln!(out, "  linked facts:");
        for f in facts {
            let _ = writeln!(out, "    - {}", format_fact_line(f));
        }
    }
}

fn compact_line(input: &str, max_chars: usize) -> String {
    let single: String = input.split_whitespace().collect::<Vec<_>>().join(" ");
    let count = single.chars().count();
    if count <= max_chars {
        return single;
    }
    let truncated: String = single.chars().take(max_chars.saturating_sub(1)).collect();
    format!("{truncated}…")
}

fn human_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GiB", b / GB)
    } else if b >= MB {
        format!("{:.2} MiB", b / MB)
    } else if b >= KB {
        format!("{:.1} KiB", b / KB)
    } else {
        format!("{bytes} B")
    }
}
