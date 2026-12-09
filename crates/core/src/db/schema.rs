pub const SCHEMA_VERSION: i64 = 2;

pub const SCHEMA_V1_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS sources (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    name            TEXT NOT NULL UNIQUE,
    kind            TEXT NOT NULL CHECK (kind IN ('vault', 'repo')),
    root_path       TEXT NOT NULL,
    head_commit     TEXT NOT NULL DEFAULT '',
    last_indexed_at INTEGER NOT NULL DEFAULT 0,
    config_json     TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS files (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    source_id   INTEGER NOT NULL REFERENCES sources(id) ON DELETE CASCADE,
    rel_path    TEXT NOT NULL,
    blake3      TEXT NOT NULL,
    mtime_ns    INTEGER NOT NULL,
    size_bytes  INTEGER NOT NULL,
    lang        TEXT NOT NULL DEFAULT '',
    indexed_at  INTEGER NOT NULL,
    UNIQUE(source_id, rel_path)
);
CREATE INDEX IF NOT EXISTS idx_files_source ON files(source_id);
CREATE INDEX IF NOT EXISTS idx_files_rel_path ON files(rel_path);

CREATE TABLE IF NOT EXISTS pages (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    slug             TEXT NOT NULL UNIQUE,
    source_id        INTEGER NOT NULL REFERENCES sources(id) ON DELETE CASCADE,
    file_id          INTEGER REFERENCES files(id) ON DELETE CASCADE,
    title            TEXT NOT NULL,
    kind             TEXT NOT NULL DEFAULT 'note' CHECK (kind IN ('note', 'decision', 'doc', 'entity')),
    tags_json        TEXT NOT NULL DEFAULT '[]',
    frontmatter_json TEXT NOT NULL DEFAULT '{}',
    summary          TEXT NOT NULL DEFAULT '',
    updated_at       INTEGER NOT NULL,
    taint            TEXT NOT NULL DEFAULT 'user' CHECK (taint IN ('user', 'derived', 'external', 'untrusted')),
    pinned           INTEGER NOT NULL DEFAULT 0,
    last_accessed_at INTEGER NOT NULL DEFAULT 0,
    access_count     INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_pages_source ON pages(source_id);
CREATE INDEX IF NOT EXISTS idx_pages_kind ON pages(kind);
CREATE INDEX IF NOT EXISTS idx_pages_taint ON pages(taint);

CREATE TABLE IF NOT EXISTS chunks (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    page_id      INTEGER REFERENCES pages(id) ON DELETE CASCADE,
    file_id      INTEGER REFERENCES files(id) ON DELETE CASCADE,
    source_id    INTEGER NOT NULL REFERENCES sources(id) ON DELETE CASCADE,
    title        TEXT NOT NULL DEFAULT '',
    heading_path TEXT NOT NULL DEFAULT '',
    start_line   INTEGER NOT NULL DEFAULT 1,
    end_line     INTEGER NOT NULL DEFAULT 1,
    content      TEXT NOT NULL,
    ident_tokens TEXT NOT NULL DEFAULT '',
    token_count  INTEGER NOT NULL DEFAULT 0,
    blake3       TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_chunks_page ON chunks(page_id);
CREATE INDEX IF NOT EXISTS idx_chunks_file ON chunks(file_id);
CREATE INDEX IF NOT EXISTS idx_chunks_source ON chunks(source_id);

CREATE VIRTUAL TABLE IF NOT EXISTS chunks_fts USING fts5(
    title,
    heading_path,
    content,
    ident_tokens,
    content='chunks',
    content_rowid='id',
    tokenize='unicode61 remove_diacritics 2'
);

CREATE TRIGGER IF NOT EXISTS chunks_ai AFTER INSERT ON chunks BEGIN
    INSERT INTO chunks_fts(rowid, title, heading_path, content, ident_tokens)
    VALUES (new.id, new.title, new.heading_path, new.content, new.ident_tokens);
END;

CREATE TRIGGER IF NOT EXISTS chunks_ad AFTER DELETE ON chunks BEGIN
    INSERT INTO chunks_fts(chunks_fts, rowid, title, heading_path, content, ident_tokens)
    VALUES ('delete', old.id, old.title, old.heading_path, old.content, old.ident_tokens);
END;

CREATE TRIGGER IF NOT EXISTS chunks_au AFTER UPDATE ON chunks BEGIN
    INSERT INTO chunks_fts(chunks_fts, rowid, title, heading_path, content, ident_tokens)
    VALUES ('delete', old.id, old.title, old.heading_path, old.content, old.ident_tokens);
    INSERT INTO chunks_fts(rowid, title, heading_path, content, ident_tokens)
    VALUES (new.id, new.title, new.heading_path, new.content, new.ident_tokens);
END;

CREATE TABLE IF NOT EXISTS facts (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    source_id        INTEGER NOT NULL REFERENCES sources(id) ON DELETE CASCADE,
    page_id          INTEGER REFERENCES pages(id) ON DELETE SET NULL,
    subject          TEXT NOT NULL,
    predicate        TEXT NOT NULL,
    object           TEXT NOT NULL,
    rationale        TEXT NOT NULL DEFAULT '',
    confidence       REAL NOT NULL DEFAULT 1.0,
    status           TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'superseded', 'forgotten')),
    created_at       INTEGER NOT NULL,
    updated_at       INTEGER NOT NULL,
    last_accessed_at INTEGER NOT NULL,
    access_count     INTEGER NOT NULL DEFAULT 0,
    taint            TEXT NOT NULL DEFAULT 'user' CHECK (taint IN ('user', 'derived', 'external', 'untrusted')),
    pinned           INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_facts_lookup ON facts(source_id, subject, predicate, status);
CREATE INDEX IF NOT EXISTS idx_facts_status ON facts(status);
CREATE INDEX IF NOT EXISTS idx_facts_taint ON facts(taint);

CREATE TABLE IF NOT EXISTS symbols (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    file_id        INTEGER NOT NULL REFERENCES files(id) ON DELETE CASCADE,
    source_id      INTEGER NOT NULL REFERENCES sources(id) ON DELETE CASCADE,
    name           TEXT NOT NULL,
    qualified_name TEXT NOT NULL,
    kind           TEXT NOT NULL,
    signature      TEXT NOT NULL DEFAULT '',
    doc_comment    TEXT NOT NULL DEFAULT '',
    ident_tokens   TEXT NOT NULL DEFAULT '',
    start_line     INTEGER NOT NULL,
    end_line       INTEGER NOT NULL,
    is_exported    INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_symbols_source_name ON symbols(source_id, name);
CREATE INDEX IF NOT EXISTS idx_symbols_qualified ON symbols(source_id, qualified_name);
CREATE INDEX IF NOT EXISTS idx_symbols_name ON symbols(name);
CREATE INDEX IF NOT EXISTS idx_symbols_qname ON symbols(qualified_name);
CREATE INDEX IF NOT EXISTS idx_symbols_file ON symbols(file_id);

CREATE VIRTUAL TABLE IF NOT EXISTS symbols_fts USING fts5(
    name,
    qualified_name,
    signature,
    doc_comment,
    ident_tokens,
    content='symbols',
    content_rowid='id',
    tokenize='unicode61 remove_diacritics 2'
);

CREATE TRIGGER IF NOT EXISTS symbols_ai AFTER INSERT ON symbols BEGIN
    INSERT INTO symbols_fts(rowid, name, qualified_name, signature, doc_comment, ident_tokens)
    VALUES (new.id, new.name, new.qualified_name, new.signature, new.doc_comment, new.ident_tokens);
END;

CREATE TRIGGER IF NOT EXISTS symbols_ad AFTER DELETE ON symbols BEGIN
    INSERT INTO symbols_fts(symbols_fts, rowid, name, qualified_name, signature, doc_comment, ident_tokens)
    VALUES ('delete', old.id, old.name, old.qualified_name, old.signature, old.doc_comment, old.ident_tokens);
END;

CREATE TRIGGER IF NOT EXISTS symbols_au AFTER UPDATE ON symbols BEGIN
    INSERT INTO symbols_fts(symbols_fts, rowid, name, qualified_name, signature, doc_comment, ident_tokens)
    VALUES ('delete', old.id, old.name, old.qualified_name, old.signature, old.doc_comment, old.ident_tokens);
    INSERT INTO symbols_fts(rowid, name, qualified_name, signature, doc_comment, ident_tokens)
    VALUES (new.id, new.name, new.qualified_name, new.signature, new.doc_comment, new.ident_tokens);
END;

CREATE TABLE IF NOT EXISTS symbol_edges (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    source_id        INTEGER NOT NULL REFERENCES sources(id) ON DELETE CASCADE,
    caller_symbol_id INTEGER REFERENCES symbols(id) ON DELETE CASCADE,
    callee_name      TEXT NOT NULL,
    callee_symbol_id INTEGER REFERENCES symbols(id) ON DELETE SET NULL,
    file_id          INTEGER NOT NULL REFERENCES files(id) ON DELETE CASCADE,
    line             INTEGER NOT NULL,
    kind             TEXT NOT NULL CHECK (kind IN ('call', 'import', 'implements', 'type_ref')),
    confidence       TEXT NOT NULL DEFAULT 'name_match' CHECK (confidence IN ('exact', 'import', 'unique_export', 'name_match'))
);
CREATE INDEX IF NOT EXISTS idx_edges_caller ON symbol_edges(caller_symbol_id);
CREATE INDEX IF NOT EXISTS idx_edges_callee_id ON symbol_edges(callee_symbol_id);
CREATE INDEX IF NOT EXISTS idx_edges_callee_name ON symbol_edges(source_id, callee_name);
CREATE INDEX IF NOT EXISTS idx_edges_file ON symbol_edges(file_id);

CREATE TABLE IF NOT EXISTS links (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    src_page_id   INTEGER NOT NULL REFERENCES pages(id) ON DELETE CASCADE,
    dst_slug      TEXT,
    dst_page_id   INTEGER REFERENCES pages(id) ON DELETE SET NULL,
    dst_symbol    TEXT,
    dst_symbol_id INTEGER REFERENCES symbols(id) ON DELETE SET NULL,
    kind          TEXT NOT NULL CHECK (kind IN ('wiki', 'markdown', 'code_ref')),
    context       TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_links_src ON links(src_page_id);
CREATE INDEX IF NOT EXISTS idx_links_dst_slug ON links(dst_slug);
CREATE INDEX IF NOT EXISTS idx_links_dst_page ON links(dst_page_id);
CREATE INDEX IF NOT EXISTS idx_links_dst_symbol ON links(dst_symbol);
CREATE INDEX IF NOT EXISTS idx_links_dst_symbol_id ON links(dst_symbol_id);

CREATE TABLE IF NOT EXISTS embeddings (
    target_kind TEXT NOT NULL CHECK (target_kind IN ('chunk', 'fact', 'symbol')),
    target_id   INTEGER NOT NULL,
    source_id   INTEGER NOT NULL REFERENCES sources(id) ON DELETE CASCADE,
    model       TEXT NOT NULL,
    dims        INTEGER NOT NULL,
    quant       TEXT NOT NULL CHECK (quant IN ('f32', 'i8')),
    vector      BLOB NOT NULL,
    scale       REAL NOT NULL DEFAULT 1.0,
    content_hash TEXT NOT NULL DEFAULT '',
    created_at  INTEGER NOT NULL,
    PRIMARY KEY (target_kind, target_id, model)
);
CREATE INDEX IF NOT EXISTS idx_embeddings_model_source ON embeddings(model, source_id, target_kind);
"#;
