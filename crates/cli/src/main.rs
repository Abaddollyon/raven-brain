mod format;
mod mcp;

use clap::{ArgGroup, Parser, Subcommand, ValueEnum};
use format::InitReport;
use raven_brain_core::Brain;
use raven_brain_core::error::{BrainError, Result};
use raven_brain_core::types::*;
use serde::Serialize;
use std::fs;
use std::io::{self, Read};
use std::path::PathBuf;
use std::process::ExitCode;
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(
    name = "rbrain",
    version,
    about = "Local daemonless Rust + SQLite knowledge vault & AST code-intelligence engine"
)]
struct Cli {
    /// Override raven-brain data directory (or set RAVEN_BRAIN_HOME)
    #[arg(long, global = true, value_name = "DIR")]
    home: Option<PathBuf>,

    /// Output machine-readable JSON
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliPageKind {
    Note,
    Decision,
    Doc,
    Entity,
}

impl From<CliPageKind> for PageKind {
    fn from(k: CliPageKind) -> Self {
        match k {
            CliPageKind::Note => PageKind::Note,
            CliPageKind::Decision => PageKind::Decision,
            CliPageKind::Doc => PageKind::Doc,
            CliPageKind::Entity => PageKind::Entity,
        }
    }
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Initialize raven-brain home directory, SQLite WAL database, and config.toml
    Init,

    /// Run stdio JSON-RPC 2.0 MCP server (16 tools)
    Mcp,

    /// Index a repository or the Markdown vault
    Index {
        /// Path to repository to index (defaults to current directory unless --vault is set)
        path: Option<PathBuf>,

        /// Custom source name for the repository
        #[arg(long)]
        name: Option<String>,

        /// Index the local Markdown vault instead of a repository
        #[arg(long)]
        vault: bool,

        /// Force a full re-index instead of incremental updates
        #[arg(long)]
        full: bool,
    },

    /// Watch vault and/or registered repositories for changes
    Watch {
        /// Optional source names to watch (defaults to all sources)
        sources: Vec<String>,
    },

    /// Hybrid search across vault pages, facts, and code symbols
    Search {
        /// Search query (supports inline source:, kind:, lang: filters)
        query: String,

        /// Filter by source name
        #[arg(long)]
        source: Option<String>,

        /// Filter by item kind (chunk, symbol, fact, note, decision, doc, entity)
        #[arg(long)]
        kind: Option<String>,

        /// Filter by programming language
        #[arg(long)]
        lang: Option<String>,

        /// Maximum number of hits to return
        #[arg(long)]
        limit: Option<usize>,

        /// Maximum snippet length in characters
        #[arg(long)]
        snippet_chars: Option<usize>,

        /// Filter by security taint label (user|derived|external|untrusted)
        #[arg(long)]
        taint: Option<String>,

        /// Exclude untrusted memories from search hits
        #[arg(long)]
        exclude_untrusted: bool,

        /// Freshness decay half-life in days (0 disables decay)
        #[arg(long)]
        half_life_days: Option<f64>,
    },

    /// Recall structured facts and related context chunks for a topic
    Recall {
        /// Query or topic
        query: String,

        /// Filter by source name
        #[arg(long)]
        source: Option<String>,

        /// Include superseded facts in results
        #[arg(long)]
        include_superseded: bool,

        /// Maximum number of facts/chunks to return
        #[arg(long)]
        limit: Option<usize>,

        /// Filter by security taint label (user|derived|external|untrusted)
        #[arg(long)]
        taint: Option<String>,

        /// Exclude untrusted memories
        #[arg(long)]
        exclude_untrusted: bool,

        /// Freshness decay half-life in days (0 disables decay)
        #[arg(long)]
        half_life_days: Option<f64>,
    },

    /// Store a structured subject/predicate/object fact
    Remember {
        /// Fact subject
        #[arg(long)]
        subject: String,

        /// Fact predicate
        #[arg(long)]
        predicate: String,

        /// Fact object/value
        #[arg(long)]
        object: String,

        /// Rationale or supporting context
        #[arg(long)]
        rationale: Option<String>,

        /// Source name (defaults to vault)
        #[arg(long)]
        source: Option<String>,

        /// Linked vault page slug
        #[arg(long)]
        page: Option<String>,

        /// Confidence score in [0.0, 1.0]
        #[arg(long)]
        confidence: Option<f64>,

        /// Security taint label (user|derived|external|untrusted)
        #[arg(long)]
        taint: Option<String>,

        /// Pin fact so it never decays in ranking
        #[arg(long)]
        pinned: bool,

        /// Bypass admission filter
        #[arg(long)]
        force: bool,

        /// Admission mode override (off|warn|enforce)
        #[arg(long)]
        admission_mode: Option<String>,
    },

    /// Soft-forget a fact by ID and/or delete a vault page by slug
    #[command(group(
        ArgGroup::new("forget_target")
            .required(true)
            .multiple(true)
            .args(["fact_id", "slug"])
    ))]
    Forget {
        /// Fact ID to mark as forgotten
        #[arg(long)]
        fact_id: Option<i64>,

        /// Vault page slug to delete
        #[arg(long)]
        slug: Option<String>,
    },

    /// Manage Markdown vault pages
    Page {
        #[command(subcommand)]
        command: PageCommand,
    },

    /// AST-backed code intelligence queries
    Code {
        #[command(subcommand)]
        command: CodeCommand,
    },

    /// Generate embeddings for pending items (when [embeddings] is configured)
    Embed {
        /// Restrict embedding to one source
        #[arg(long)]
        source: Option<String>,

        /// Re-embed even if already embedded for the current model
        #[arg(long)]
        force: bool,
    },

    /// Show database, source, and index health statistics
    Status,

    /// Check database integrity and optionally rebuild from vault + repos
    Doctor {
        /// Wipe and rebuild brain.db from vault/, facts.jsonl, and registered repos
        #[arg(long)]
        rebuild: bool,
    },
}

#[derive(Debug, Subcommand)]
enum PageCommand {
    /// Read a vault page with links, backlinks, and linked facts
    Get {
        /// Page slug
        slug: String,
    },

    /// Create or update a vault page
    #[command(group(
        ArgGroup::new("page_body")
            .required(true)
            .args(["body", "file"])
    ))]
    Put {
        /// Page slug (e.g. arch/sqlite-wal)
        slug: String,

        /// Page title
        #[arg(long)]
        title: String,

        /// Inline Markdown body
        #[arg(long, conflicts_with = "file")]
        body: Option<String>,

        /// Read Markdown body from file path (use `-` for stdin)
        #[arg(long, conflicts_with = "body", value_name = "FILE")]
        file: Option<PathBuf>,

        /// Page kind
        #[arg(long, value_enum, default_value_t = CliPageKind::Note)]
        kind: CliPageKind,

        /// Page tags (repeatable: --tag a --tag b)
        #[arg(long = "tag")]
        tags: Vec<String>,

        /// Source name (defaults to vault)
        #[arg(long)]
        source: Option<String>,

        /// Optional short summary
        #[arg(long)]
        summary: Option<String>,

        /// Security taint label (user|derived|external|untrusted)
        #[arg(long)]
        taint: Option<String>,

        /// Pin page so it never decays in ranking
        #[arg(long)]
        pinned: bool,

        /// Bypass admission filter
        #[arg(long)]
        force: bool,

        /// Admission mode override (off|warn|enforce)
        #[arg(long)]
        admission_mode: Option<String>,
    },

    /// List vault pages
    List {
        /// Filter by source name
        #[arg(long)]
        source: Option<String>,

        /// Filter by page kind
        #[arg(long, value_enum)]
        kind: Option<CliPageKind>,

        /// Filter by tag
        #[arg(long)]
        tag: Option<String>,

        /// Filter by security taint label (user|derived|external|untrusted)
        #[arg(long)]
        taint: Option<String>,

        /// Exclude untrusted pages
        #[arg(long)]
        exclude_untrusted: bool,

        /// Maximum number of pages
        #[arg(long)]
        limit: Option<usize>,
    },

    /// Find vault pages and facts linking to a slug or symbol
    Backlinks {
        /// Target slug or symbol name
        target: String,
    },

    /// Delete a vault page by slug
    Rm {
        /// Page slug to remove
        slug: String,
    },
}

#[derive(Debug, Subcommand)]
enum CodeCommand {
    /// Find symbol definitions, signatures, docs, and linked context
    Def {
        /// Symbol name or qualified name
        symbol: String,

        /// Filter by repository source name
        #[arg(long)]
        source: Option<String>,

        /// Maximum number of definitions
        #[arg(long)]
        limit: Option<usize>,
    },

    /// Find incoming calls, imports, and type references to a symbol
    Refs {
        /// Symbol name or qualified name
        symbol: String,

        /// Filter by repository source name
        #[arg(long)]
        source: Option<String>,

        /// Maximum number of references
        #[arg(long)]
        limit: Option<usize>,
    },

    /// Traverse incoming caller graph for a symbol
    Callers {
        /// Symbol name or qualified name
        symbol: String,

        /// Maximum traversal depth (1-5)
        #[arg(long)]
        depth: Option<usize>,

        /// Filter by repository source name
        #[arg(long)]
        source: Option<String>,

        /// Maximum number of nodes
        #[arg(long)]
        limit: Option<usize>,
    },

    /// Traverse outgoing callee graph for a symbol
    Callees {
        /// Symbol name or qualified name
        symbol: String,

        /// Maximum traversal depth (1-5)
        #[arg(long)]
        depth: Option<usize>,

        /// Filter by repository source name
        #[arg(long)]
        source: Option<String>,

        /// Maximum number of nodes
        #[arg(long)]
        limit: Option<usize>,
    },

    /// Find shortest call paths between two symbols
    Flow {
        /// Origin symbol name
        from: String,

        /// Destination symbol name
        to: String,

        /// Maximum path depth
        #[arg(long)]
        max_depth: Option<usize>,

        /// Filter by repository source name
        #[arg(long)]
        source: Option<String>,
    },

    /// Reverse impact analysis for a symbol or relative file path
    Blast {
        /// Symbol name or relative file path
        target: String,

        /// Maximum reverse traversal depth
        #[arg(long)]
        depth: Option<usize>,

        /// Filter by repository source name
        #[arg(long)]
        source: Option<String>,
    },
}

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn"));
    let _ = tracing_subscriber::fmt()
        .with_writer(io::stderr)
        .with_env_filter(filter)
        .with_ansi(false)
        .try_init();
}

fn emit<T: Serialize>(json_mode: bool, value: &T, human: impl FnOnce(&T) -> String) -> Result<()> {
    if json_mode {
        println!("{}", serde_json::to_string_pretty(value)?);
    } else {
        println!("{}", human(value));
    }
    Ok(())
}

fn read_page_body(body: Option<String>, file: Option<PathBuf>) -> Result<String> {
    if let Some(inline) = body {
        return Ok(inline);
    }
    if let Some(path) = file {
        if path.as_os_str() == "-" {
            let mut buf = String::new();
            io::stdin().read_to_string(&mut buf)?;
            return Ok(buf);
        }
        return Ok(fs::read_to_string(path)?);
    }
    Err(BrainError::InvalidArgument(
        "either --body or --file must be provided".into(),
    ))
}

fn run(cli: Cli) -> Result<ExitCode> {
    let json_mode = cli.json;
    let home = cli.home;

    match cli.command {
        Command::Init => {
            let brain = Brain::init(home)?;
            let report = InitReport {
                home_dir: brain.home_dir().to_string_lossy().to_string(),
                vault_dir: brain.vault_dir().to_string_lossy().to_string(),
                db_path: brain.db_path().to_string_lossy().to_string(),
                config_path: brain
                    .home_dir()
                    .join("config.toml")
                    .to_string_lossy()
                    .to_string(),
            };
            emit(json_mode, &report, format::format_init)?;
            Ok(ExitCode::SUCCESS)
        }

        Command::Mcp => {
            let brain = Brain::open(home)?;
            mcp::run_stdio(&brain)?;
            Ok(ExitCode::SUCCESS)
        }

        Command::Index {
            path,
            name,
            vault,
            full,
        } => {
            let brain = Brain::open(home)?;
            let report = if vault {
                if path.is_some() {
                    return Err(BrainError::InvalidArgument(
                        "cannot combine --vault with a repository path".into(),
                    ));
                }
                brain.index_vault(full)?
            } else {
                let target_path = match path {
                    Some(p) => p,
                    None => std::env::current_dir()?,
                };
                brain.index_repo(IndexRepoParams {
                    path: target_path.to_string_lossy().to_string(),
                    name,
                    full,
                })?
            };
            emit(json_mode, &report, format::format_index_report)?;
            Ok(ExitCode::SUCCESS)
        }

        Command::Watch { sources } => {
            let brain = Brain::open(home)?;
            brain.watch(sources)?;
            Ok(ExitCode::SUCCESS)
        }

        Command::Search {
            query,
            source,
            kind,
            lang,
            limit,
            snippet_chars,
            taint,
            exclude_untrusted,
            half_life_days,
        } => {
            let brain = Brain::open(home)?;
            let res = brain.search(SearchParams {
                query,
                source,
                kind,
                lang,
                limit,
                snippet_chars,
                exclude_untrusted,
                taint: taint.as_deref().map(TaintLevel::parse),
                half_life_days,
            })?;
            emit(json_mode, &res, format::format_search)?;
            Ok(ExitCode::SUCCESS)
        }

        Command::Recall {
            query,
            source,
            include_superseded,
            limit,
            taint,
            exclude_untrusted,
            half_life_days,
        } => {
            let brain = Brain::open(home)?;
            let res = brain.recall(RecallParams {
                query,
                source,
                include_superseded,
                limit,
                exclude_untrusted,
                taint: taint.as_deref().map(TaintLevel::parse),
                half_life_days,
            })?;
            emit(json_mode, &res, format::format_recall)?;
            Ok(ExitCode::SUCCESS)
        }

        Command::Remember {
            subject,
            predicate,
            object,
            rationale,
            source,
            page,
            confidence,
            taint,
            pinned,
            force,
            admission_mode,
        } => {
            if let Some(c) = confidence
                && (!c.is_finite() || !(0.0..=1.0).contains(&c))
            {
                return Err(BrainError::InvalidArgument(
                    "--confidence must be between 0.0 and 1.0".into(),
                ));
            }
            let brain = Brain::open(home)?;
            let res = brain.remember(RememberParams {
                subject,
                predicate,
                object,
                rationale,
                source,
                page_slug: page,
                confidence,
                taint: taint.as_deref().map(TaintLevel::parse),
                pinned,
                force,
                admission_mode: admission_mode.as_deref().map(AdmissionMode::parse),
            })?;
            emit(json_mode, &res, format::format_remember)?;
            Ok(ExitCode::SUCCESS)
        }

        Command::Forget { fact_id, slug } => {
            let brain = Brain::open(home)?;
            let res = brain.forget(ForgetParams { fact_id, slug })?;
            emit(json_mode, &res, format::format_forget)?;
            Ok(ExitCode::SUCCESS)
        }

        Command::Page { command } => {
            let brain = Brain::open(home)?;
            match command {
                PageCommand::Get { slug } => {
                    let res = brain.get_page(&slug)?;
                    emit(json_mode, &res, format::format_page_detail)?;
                }
                PageCommand::Put {
                    slug,
                    title,
                    body,
                    file,
                    kind,
                    tags,
                    source,
                    summary,
                    taint,
                    pinned,
                    force,
                    admission_mode,
                } => {
                    let body = read_page_body(body, file)?;
                    let res = brain.put_page(PutPageParams {
                        slug,
                        title,
                        body,
                        kind: kind.into(),
                        tags,
                        source,
                        summary,
                        taint: taint.as_deref().map(TaintLevel::parse),
                        pinned,
                        force,
                        admission_mode: admission_mode.as_deref().map(AdmissionMode::parse),
                    })?;
                    emit(json_mode, &res, format::format_page_summary)?;
                }
                PageCommand::List {
                    source,
                    kind,
                    tag,
                    taint,
                    exclude_untrusted,
                    limit,
                } => {
                    let res = brain.list_pages(ListPagesParams {
                        source,
                        kind: kind.map(Into::into),
                        tag,
                        limit,
                        taint: taint.as_deref().map(TaintLevel::parse),
                        exclude_untrusted,
                    })?;
                    emit(json_mode, &res, |pages| format::format_page_list(pages))?;
                }
                PageCommand::Backlinks { target } => {
                    let res = brain.backlinks(&target)?;
                    emit(json_mode, &res, format::format_backlinks)?;
                }
                PageCommand::Rm { slug } => {
                    let res = brain.forget(ForgetParams {
                        fact_id: None,
                        slug: Some(slug),
                    })?;
                    emit(json_mode, &res, format::format_forget)?;
                }
            }
            Ok(ExitCode::SUCCESS)
        }

        Command::Code { command } => {
            let brain = Brain::open(home)?;
            match command {
                CodeCommand::Def {
                    symbol,
                    source,
                    limit,
                } => {
                    let res = brain.code_def(CodeSymbolParams {
                        symbol,
                        source,
                        limit,
                    })?;
                    emit(json_mode, &res, format::format_code_def)?;
                }
                CodeCommand::Refs {
                    symbol,
                    source,
                    limit,
                } => {
                    let res = brain.code_refs(CodeSymbolParams {
                        symbol,
                        source,
                        limit,
                    })?;
                    emit(json_mode, &res, format::format_code_refs)?;
                }
                CodeCommand::Callers {
                    symbol,
                    depth,
                    source,
                    limit,
                } => {
                    let res = brain.code_callers(CodeGraphParams {
                        symbol,
                        source,
                        depth,
                        limit,
                    })?;
                    emit(json_mode, &res, format::format_code_graph)?;
                }
                CodeCommand::Callees {
                    symbol,
                    depth,
                    source,
                    limit,
                } => {
                    let res = brain.code_callees(CodeGraphParams {
                        symbol,
                        source,
                        depth,
                        limit,
                    })?;
                    emit(json_mode, &res, format::format_code_graph)?;
                }
                CodeCommand::Flow {
                    from,
                    to,
                    max_depth,
                    source,
                } => {
                    let res = brain.code_flow(CodeFlowParams {
                        from,
                        to,
                        source,
                        max_depth,
                    })?;
                    emit(json_mode, &res, format::format_code_flow)?;
                }
                CodeCommand::Blast {
                    target,
                    depth,
                    source,
                } => {
                    let res = brain.code_blast(CodeBlastParams {
                        target,
                        source,
                        depth,
                    })?;
                    emit(json_mode, &res, format::format_code_blast)?;
                }
            }
            Ok(ExitCode::SUCCESS)
        }

        Command::Embed { source, force } => {
            let brain = Brain::open(home)?;
            let res = brain.embed(EmbedParams { source, force })?;
            emit(json_mode, &res, format::format_embed_report)?;
            Ok(ExitCode::SUCCESS)
        }

        Command::Status => {
            let brain = Brain::open(home)?;
            let res = brain.status()?;
            emit(json_mode, &res, format::format_status)?;
            Ok(ExitCode::SUCCESS)
        }

        Command::Doctor { rebuild } => {
            let brain = Brain::open(home)?;
            let res = brain.doctor(rebuild)?;
            let ok = res.integrity_ok;
            emit(json_mode, &res, format::format_doctor)?;
            Ok(if ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            })
        }
    }
}

fn main() -> ExitCode {
    init_tracing();
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}
