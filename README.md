# raven-brain (`rbrain`)

A small, fast, daemonless **Rust + SQLite** local knowledge vault and Tree-sitter AST code-intelligence engine. Ships as a single self-contained binary (`rbrain` / `rbrain.exe`) with zero external runtime dependencies, exposing a 16-tool `stdio` JSON-RPC 2.0 MCP server and a 1:1 CLI.

## Highlights

- **Zero infrastructure**: single SQLite WAL database (`brain.db`), human-editable Markdown vault (`vault/`), and append-only `vault/facts.jsonl` durability log. Indexed repositories are read strictly read-only in place.
- **AST code intelligence**: bundled Tree-sitter grammars for TypeScript, TSX, JavaScript/JSX, Rust, Python, Go, and Bash — supporting `code_def`, `code_refs`, `code_callers`, `code_callees`, `code_flow`, and `code_blast` with import-aware edge resolution and confidence tags.
- **Hybrid search & memory**: FTS5 BM25 with identifier splitting (`camelCase` / `snake_case`), inline filters (`source:`, `kind:`, `lang:`), structured facts with auto-superseding, wikilinks/backlinks, and optional OpenAI-compatible embeddings.
- **Compact MCP surface**: 16 focused tools over `stdio` JSON-RPC 2.0 (`2024-11-05` and `2025-03-26`), with total `tools/list` schema well under 12 KB and explicit untrusted-data framing.

## Install & Build

### Build from source

Requires Rust (2024 edition / stable toolchain). SQLite and all Tree-sitter grammars are statically bundled.

```bash
cargo build --release -p raven-brain-cli
# Binary at target/release/rbrain (or target/release/rbrain.exe on Windows)
```

Or install directly onto `PATH`:

```bash
cargo install --path crates/cli
```

### Prebuilt releases

Tagged releases (`v*`) publish stripped binaries and `SHA256SUMS` for:
- `x86_64-unknown-linux-gnu` (`.tar.gz`)
- `x86_64-pc-windows-msvc` (`.zip`, static CRT — no VC++ redistributable required)

### Data directory

All persistent state lives in one directory (no files are ever written inside indexed repositories):
- **Linux**: `$XDG_DATA_HOME/raven-brain` (default `~/.local/share/raven-brain`)
- **Windows**: `%LOCALAPPDATA%\raven-brain`
- **Override**: `--home <DIR>` flag or `RAVEN_BRAIN_HOME` environment variable

## MCP Client Configuration

`rbrain mcp` speaks strict line-delimited JSON-RPC 2.0 on `stdin`/`stdout` (all diagnostic logs go to `stderr`).

### Claude Code

```bash
claude mcp add raven-brain -- rbrain mcp
```

Or in `.mcp.json`:

```json
{
  "mcpServers": {
    "raven-brain": {
      "command": "rbrain",
      "args": ["mcp"]
    }
  }
}
```

### Codex (`~/.codex/config.toml`)

```toml
[mcp_servers.raven-brain]
command = "rbrain"
args = ["mcp"]
```

### Antigravity (`~/.gemini/config/mcp_config.json`)

```json
{
  "mcpServers": {
    "raven-brain": {
      "command": "rbrain",
      "args": ["mcp"]
    }
  }
}
```

Pass `--home /path/to/data` in `args` (or set `RAVEN_BRAIN_HOME` in `env`) to isolate per-project or custom data directories.

### Exposed MCP Tools (16)

- **Memory & Vault (8)**: `search`, `recall`, `remember`, `forget`, `get_page`, `put_page`, `list_pages`, `backlinks`
- **Code Intelligence (6)**: `code_def`, `code_refs`, `code_callers`, `code_callees`, `code_flow`, `code_blast`
- **Index & Health (2)**: `index_repo`, `status`

## CLI Usage

Every subcommand supports `--home <DIR>` and `--json` for scripting.

```bash
# Initialize data directory, brain.db (WAL), and config.toml
rbrain init

# Index a git repository or the local Markdown vault
rbrain index /path/to/repo --name my-repo
rbrain index --vault --full

# Hybrid search (with inline or flag filters)
rbrain search "sqlite wal busy retry" --limit 5
rbrain search "source:my-repo lang:rust parse_query" --json

# Structured facts (remember auto-supersedes conflicting active facts)
rbrain remember \
  --subject "brain.db" \
  --predicate "journal_mode" \
  --object "WAL" \
  --rationale "Supports concurrent multi-process CLI and MCP access" \
  --confidence 1.0
rbrain recall "brain.db journal"
rbrain forget --fact-id 1

# Markdown vault pages
rbrain page put arch/storage \
  --title "Storage Architecture" \
  --kind decision \
  --tag sqlite --tag wal \
  --body "Uses bundled SQLite in WAL mode referencing [[facts]] and \`Brain::open\`."
rbrain page get arch/storage
rbrain page list --kind decision
rbrain page backlinks arch/storage
rbrain page rm arch/storage

# AST code intelligence
rbrain code def Brain --source my-repo
rbrain code refs with_write_tx --source my-repo
rbrain code callers index_repo --depth 3
rbrain code callees run_stdio --depth 2
rbrain code flow main index_repo --max-depth 6
rbrain code blast src/db/mod.rs --depth 3

# Continuous file watcher, embeddings, health & disaster recovery
rbrain watch
rbrain embed --source my-repo
rbrain status
rbrain doctor
rbrain doctor --rebuild   # Rebuilds brain.db losslessly from vault/, facts.jsonl & registered repos
```

## Optional Embeddings (`config.toml`)

By default `provider = "none"` — zero network calls, zero model files, and zero bytes in the `embeddings` table. To enable hybrid vector + BM25 search via any OpenAI-compatible `/v1/embeddings` endpoint (Ollama, local gateway, or OpenAI), edit `<home>/config.toml`:

```toml
[embeddings]
provider = "http"
endpoint = "http://127.0.0.1:11434/v1/embeddings"
model = "nomic-embed-text"
api_key_env = "EMBEDDING_API_KEY"   # Env var name; never store plaintext keys in config.toml
batch_size = 32
timeout_secs = 30
quantize_i8 = false
```

Then populate embeddings with:

```bash
rbrain embed
```
