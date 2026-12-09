# raven-brain Design Specification

Date: 2026-12-09
Status: Approved for implementation
Repository: `~/coding/raven-brain`
Binary: `rbrain` (`rbrain.exe` on Windows)

---

## 1. Purpose & Scope

`raven-brain` is a small, fast, self-contained **Rust + SQLite** local knowledge and code-intelligence engine designed to ship natively inside **Raven Desktop** (Linux + Windows) and **Vesper**, while also acting as a zero-setup **MCP + CLI** server for Claude Code, Codex, and Antigravity.

It replaces heavy external GBrain infrastructure (Postgres + pgvector VM, SSH tunnels, `gbrain-owner`, Bun runtime, version-locked Ollama, and MCP `code_*` refusals) for project memory and AST code intelligence, starting cleanly from scratch with zero external runtime dependencies.

### Non-Goals for v1
- No homelab GBrain migration/importer (clean fresh start).
- No background system daemon, OAuth gateway, multi-tenant ACLs, or nightly LLM "dream" daemons.
- No bundled multi-hundred-MB neural model weights in the default binary.

---

## 2. Architecture Overview

**Chosen Architecture:** Daemonless single binary over SQLite WAL + `stdio` JSON-RPC 2.0 MCP + CLI + optional `rbrain watch`.

### 2.1 Cargo Workspace Layout

```text
raven-brain/
├── Cargo.toml
├── docs/specs/2026-12-09-raven-brain-design.md
└── crates/
    ├── core/                  # raven-brain-core (pure library crate)
    │   └── src/
    │       ├── lib.rs         # Brain facade
    │       ├── config.rs      # XDG / %LOCALAPPDATA% paths + config.toml
    │       ├── error.rs       # BrainError + Result
    │       ├── types.rs       # Shared domain & query contracts
    │       ├── db/            # rusqlite (bundled) WAL + BEGIN IMMEDIATE retry + migrations
    │       ├── vault/         # Markdown frontmatter, heading chunker, wikilinks, atomic writes
    │       ├── facts.rs       # remember / recall / forget + facts.jsonl durability + rebuild
    │       ├── code/          # tree-sitter extractors, incremental indexer, linker, CTE graph queries, watch
    │       ├── search/        # FTS5 sanitizer, identifier tokenizer, BM25 + RRF + graph/recency boosts
    │       └── embed/         # Embedder trait: None | HTTP OpenAI-compatible | SIMD cosine scan
    └── cli/                   # rbrain binary (~10-15 MB stripped)
        └── src/
            ├── main.rs        # clap CLI (--json support, 1:1 parity with MCP)
            └── mcp.rs         # stdio JSON-RPC 2.0 MCP server (16 compact tools)
```

### 2.2 On-Disk Storage Layout (Zero Repo Clutter)

All persistent state lives under one platform directory (`$XDG_DATA_HOME/raven-brain` on Linux, `%LOCALAPPDATA%\raven-brain` on Windows, overridable via `RAVEN_BRAIN_HOME`):
- `config.toml` — registered sources, optional `[embeddings]` config, search defaults.
- `brain.db` (+ `-wal`, `-shm`) — single SQLite database (`WAL`, `busy_timeout=5000`, `foreign_keys=ON`, `synchronous=NORMAL`, `temp_store=MEMORY`, `cache_size=-32000`).
- `vault/` — human-editable Markdown pages (`global/<slug>.md`, `<source>/<slug>.md`) with YAML frontmatter plus append-only `vault/facts.jsonl` mirroring structured fact mutations so `rbrain doctor --rebuild` can losslessly reconstruct `brain.db` if corrupted or deleted.
- Registered git repositories are read **read-only** in place; `raven-brain` never writes files inside indexed repos.

---

## 3. SQLite Schema (v1)

9 normalized tables + 2 FTS5 virtual tables (`PRAGMA user_version = 1`):

1. **`sources`**: `id`, `name` (UNIQUE), `kind` (`vault | repo`), `root_path`, `head_commit`, `last_indexed_at`, `config_json`.
2. **`files`**: `id`, `source_id`, `rel_path`, `blake3`, `mtime_ns`, `size_bytes`, `lang`, `indexed_at` — UNIQUE `(source_id, rel_path)`.
3. **`pages`**: `id`, `slug` (UNIQUE), `source_id`, `file_id`, `title`, `kind` (`note | decision | doc | entity`), `tags_json`, `frontmatter_json`, `summary`, `updated_at`.
4. **`chunks`** + **`chunks_fts` (FTS5)**: `id`, `page_id`, `file_id`, `source_id`, `heading_path`, `start_line`, `end_line`, `content`, `ident_tokens`, `token_count`, `blake3`.
5. **`facts`**: `id`, `source_id`, `page_id`, `subject`, `predicate`, `object`, `rationale`, `confidence`, `status` (`active | superseded | forgotten`), `created_at`, `updated_at`, `last_accessed_at`, `access_count`.
6. **`links`**: `id`, `src_page_id`, `dst_slug`, `dst_page_id`, `dst_symbol_id`, `kind` (`wiki | markdown | code_ref`), `context`.
7. **`symbols`** + **`symbols_fts` (FTS5)**: `id`, `file_id`, `source_id`, `name`, `qualified_name`, `kind` (`fn | method | class | struct | trait | interface | enum | type | const | mod`), `signature`, `doc_comment`, `ident_tokens`, `start_line`, `end_line`, `is_exported`.
8. **`symbol_edges`**: `id`, `source_id`, `caller_symbol_id`, `callee_name`, `callee_symbol_id`, `file_id`, `line`, `kind` (`call | import | implements | type_ref`), `confidence` (`exact | import | unique_export | name_match`).
9. **`embeddings`**: `target_kind` (`chunk | fact | symbol`), `target_id`, `source_id`, `model`, `dims`, `quant` (`f32 | i8`), `vector` BLOB, `scale` REAL, `created_at` — PRIMARY KEY `(target_kind, target_id, model)`.

---

## 4. Tree-sitter Code Intelligence & Incremental Indexing

### 4.1 Bundled Languages (v1)
- Statically linked `tree-sitter` grammars: TypeScript, TSX, JavaScript/JSX, Rust, Python, Go, Bash.
- Markdown parsing via `pulldown-cmark` (YAML frontmatter, heading hierarchy, fenced code blocks, `[[wikilinks]]`, `[md](links)`, backtick symbol mentions).
- Extensible `LanguageExtractor` registry with declarative `.scm` S-expression queries per language.

### 4.2 Two-Phase Indexing & Cross-File Linking
1. **Discovery:** `ignore` crate honors `.gitignore`/`.ignore` and skips `.git/`, `node_modules/`, `target/`, `dist/`, binaries, and files `> 1 MB`.
2. **Skip-if-unchanged:** Compare `(mtime_ns, size_bytes)` first; compute `blake3` only on modified files; skip parsing if content hash matches; prune deleted files cleanly.
3. **Parallel AST extraction (`rayon`, zero DB lock):** Parse changed files across worker threads into in-memory `ExtractedFile` structs (`symbols`, `edges`, `imports`, `doc chunks`).
4. **Batched SQLite write + import-aware resolution:** Commit batches in short `BEGIN IMMEDIATE` WAL transactions, then link `symbol_edges.callee_symbol_id` in priority order:
   1. Same-file lexical match (`exact`)
   2. Explicit import path/alias resolution (`import`)
   3. Unique exported symbol in the same repo (`unique_export`)
   4. Unresolved name fallback (`name_match` — explicitly tagged so agents distinguish heuristic links from resolved calls)

### 4.3 Code Graph Queries (Native Over MCP & CLI)
- `code_def` — symbol definitions, signatures, doc comments, file:line, plus linked vault decisions/facts.
- `code_refs` — incoming calls, imports, and type refs with enclosing caller and resolution confidence.
- `code_callers` / `code_callees` — bounded recursive CTE call trees (`depth 1..5`) with cycle guards.
- `code_flow` — bounded shortest call paths between two symbols (`max_depth=6`).
- `code_blast` — reverse impact analysis: affected callers, affected files, affected test files (`*.test.*`, `*.spec.*`, `tests/`), plus linked vault decisions/facts.

### 4.4 Daemonless Freshness & Optional Watch
- Debounced lazy freshness check (at most once per 5s per process) on `code_*` queries checks dirty files (`git status --porcelain` when inside a git repo) and incrementally re-indexes only dirty files before answering.
- Optional `rbrain watch` uses `notify` with `300ms` debounce for continuous updates while Raven Desktop or Vesper is running.

---

## 5. Knowledge Memory, Hybrid Search & Pluggable Embeddings

### 5.1 Vault & Structured Facts
- `put_page` validates slugs strictly (no `..` or path traversal), writes YAML frontmatter + Markdown atomically (`tmp + fsync + rename`), chunks by heading (~300–600 tokens, keeping fenced blocks intact), extracts links/code refs, and updates SQLite atomically.
- `remember` auto-supersedes any active fact matching `(source_id, subject, predicate)` with a different object (`status = 'superseded'`), appends to `vault/facts.jsonl`, and indexes cleanly.
- `forget` soft-marks facts as `forgotten` (appending a tombstone to `vault/facts.jsonl`) or deletes a vault page and cascades index rows.

### 5.2 Hybrid Search & Ranking
1. **Query preprocessing:** Parses inline filters (`source:`, `kind:`, `lang:`), splits identifiers (`camelCase` / `snake_case` / kebab-case), and sanitizes FTS5 syntax characters so paths and symbols never trigger SQLite syntax errors.
2. **Lexical + AST retrieval:** Weighted BM25 across `chunks_fts` and `symbols_fts`.
3. **Optional vector retrieval:** When configured and populated, embeds query via `Embedder` and runs in-process SIMD-friendly cosine scan over `embeddings` (`f32`/`i8`).
4. **RRF + bounded boosts:** Reciprocal Rank Fusion (`k = 60`) + link/symbol graph proximity (`+0..0.15`) + smooth 90-day recency decay (`+0..0.10`), excluding `superseded`/`forgotten` unless requested.
5. **Compact defaults:** `limit = 10`, `snippet_chars = 500` centered on match windows.

### 5.3 Pluggable `Embedder` (`[embeddings]` in `config.toml`)
- `none` (default): zero network, zero model files, `embeddings` table stays 0 bytes.
- `http`: OpenAI-compatible `/v1/embeddings` (Ollama, `pool-unify`, OpenAI/OpenRouter); API key read strictly from env var (`api_key_env`), never plaintext in `config.toml`.
- `local` (optional compile/runtime extension path): cache-downloaded quantized model without bloating the default binary.

---

## 6. MCP Surface, CLI, Integration & Verification

### 6.1 16 Focused MCP Tools (`rbrain mcp` over `stdio` JSON-RPC 2.0)
- **Memory & Vault (8):** `search`, `recall`, `remember`, `forget`, `get_page`, `put_page`, `list_pages`, `backlinks`
- **Code Intelligence (6):** `code_def`, `code_refs`, `code_callers`, `code_callees`, `code_flow`, `code_blast`
- **Index & Health (2):** `index_repo`, `status`

All retrieved text payloads carry explicit untrusted-data framing. Total `tools/list` JSON schema stays `< 12 KB`.

### 6.2 Packaging & Targets
- Targets: `x86_64-unknown-linux-gnu` and `x86_64-pc-windows-msvc` via `.github/workflows/release.yml` (`opt-level = 3`, `lto = "thin"`, `strip = true`, bundled SQLite, zero external DLLs).
- Consumed directly by Claude Code, Codex, Antigravity via `rbrain mcp`, and bundled into Raven Desktop / Vesper via a thin sidecar Cordis plugin.

### 6.3 Verification & Benchmark Gates
1. Unit tests covering FTS5 escaping, identifier tokenization, frontmatter/wikilinks, fact superseding, RRF + cosine accuracy, and path traversal guards.
2. Golden multi-file Tree-sitter fixture tests for all 6 languages (TS/TSX, JS, Rust, Python, Go, Bash) exercising all 6 `code_*` queries + cycle safety + confidence tags.
3. Multi-process WAL stress test (`0` `SQLITE_BUSY` failures) + `doctor --rebuild` round-trip verification.
4. Compiled binary MCP `stdio` pipe E2E test (`initialize` → `tools/list` `< 12 KB` → `tools/call` across all 16 tools → clean EOF exit).
5. Real-repo benchmark on `deepseek-harness-extensions` + `core`: binary `< 15 MB`, cold CLI `< 15 ms`, no-op incremental re-index `< 50 ms`, p95 query `< 50 ms`.
