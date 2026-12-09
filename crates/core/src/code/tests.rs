use crate::Brain;
use crate::code::watch::watch_sources_until;
use crate::db::Db;
use crate::text::now_unix;
use crate::types::*;
use rusqlite::params;
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::TempDir;

fn write_fixture(root: &Path, rel: &str, content: &str) {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(full, content).unwrap();
}

fn open_test_brain() -> (TempDir, Brain) {
    let home = TempDir::new().unwrap();
    let brain = Brain::open(Some(home.path().to_path_buf())).unwrap();
    (home, brain)
}

#[test]
fn golden_typescript_and_tsx_multi_file() {
    let (_home, brain) = open_test_brain();
    let repo = TempDir::new().unwrap();

    write_fixture(
        repo.path(),
        "README.md",
        "# Auth Platform\n\nCore entry point is `verifySession` in `src/auth.ts`.\n\n## Security\n\nTokens are hashed with `hashSecret`.\n",
    );
    write_fixture(
        repo.path(),
        "docs/arch.md",
        "# Architecture\n\n```ts\nverifySession('tok');\n```\n\nCalls flow from `renderDashboard` through `AuthService`.\n",
    );
    write_fixture(
        repo.path(),
        "src/crypto.ts",
        r#"
export const HASH_ROUNDS = 12;

function normalizeInput(raw: string): string {
    return raw.trim();
}

/** Hash a secret token with salt. */
export function hashSecret(raw: string): string {
    const clean = normalizeInput(raw);
    return clean + HASH_ROUNDS;
}
"#,
    );
    write_fixture(
        repo.path(),
        "src/unique_util.ts",
        r#"
export function globalAuditLog(msg: string): void {
    void msg;
}
"#,
    );
    write_fixture(
        repo.path(),
        "src/ambig_a.ts",
        "export function formatPayload(x: string): string { return x; }\n",
    );
    write_fixture(
        repo.path(),
        "src/ambig_b.ts",
        "export function formatPayload(x: number): string { return String(x); }\n",
    );
    write_fixture(
        repo.path(),
        "src/auth.ts",
        r#"
import { hashSecret as hs } from './crypto';

export interface Validator {
    verifyToken(token: string): boolean;
}

/** Validates bearer tokens. */
export class AuthService implements Validator {
    verifyToken(token: string): boolean {
        const digest = hs(token);
        globalAuditLog(digest);
        formatPayload(digest);
        return this.checkExpiry(digest);
    }

    private checkExpiry(digest: string): boolean {
        return digest.length > 0;
    }
}

export function verifySession(token: string): boolean {
    const svc = new AuthService();
    return svc.verifyToken(token);
}
"#,
    );
    write_fixture(
        repo.path(),
        "src/ui/UserCard.tsx",
        r#"
import { verifySession } from '../auth';

export function Badge() {
    return <span>ok</span>;
}

export const UserCard = (token: string) => {
    verifySession(token);
    return <Badge />;
};

export function renderDashboard(token: string) {
    return <UserCard />;
}
"#,
    );
    write_fixture(
        repo.path(),
        "src/__tests__/auth.spec.ts",
        r#"
import { verifySession } from '../auth';

function testVerifySession() {
    verifySession('abc');
}
"#,
    );

    let report = brain
        .index_repo(IndexRepoParams {
            path: repo.path().to_string_lossy().to_string(),
            name: Some("ts-app".into()),
            full: false,
        })
        .unwrap();
    assert_eq!(report.source, "ts-app");
    assert!(report.files_indexed >= 9);
    assert!(report.symbols_indexed >= 12);
    assert!(report.edges_resolved >= 6);
    assert!(report.chunks_indexed >= 2, "repo docs should be chunked");

    // Verify repo docs landed in `pages` (`kind = 'doc'`) and `chunks_fts`
    {
        let conn = brain.db().connect().unwrap();
        let doc_pages: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM pages WHERE kind = 'doc'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(doc_pages, 2);
        let fts_hits: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM chunks_fts WHERE chunks_fts MATCH 'verifySession'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(fts_hits >= 1);
    }

    // 1. code_def: exact, qualified, and FTS5
    let def_hash = brain
        .code_def(CodeSymbolParams {
            symbol: "hashSecret".into(),
            source: Some("ts-app".into()),
            limit: None,
        })
        .unwrap();
    assert_eq!(def_hash.definitions.len(), 1);
    let hs = &def_hash.definitions[0];
    assert_eq!(hs.file_path, "src/crypto.ts");
    assert_eq!(hs.kind, "fn");
    assert!(hs.is_exported);
    assert!(hs.doc_comment.contains("Hash a secret token"));
    assert_eq!(hs.qualified_name, "src/crypto.ts::hashSecret");
    assert!(hs.start_line >= 8);

    let def_qual = brain
        .code_def(CodeSymbolParams {
            symbol: "AuthService::verifyToken".into(),
            source: Some("ts-app".into()),
            limit: None,
        })
        .unwrap();
    assert_eq!(def_qual.definitions.len(), 1);
    assert_eq!(def_qual.definitions[0].name, "verifyToken");
    assert_eq!(def_qual.definitions[0].kind, "method");

    let def_fts = brain
        .code_def(CodeSymbolParams {
            symbol: "hash secret".into(),
            source: Some("ts-app".into()),
            limit: None,
        })
        .unwrap();
    assert!(def_fts.definitions.iter().any(|d| d.name == "hashSecret"));

    // 2. code_refs: verify Exact, Import (via alias `hs`), UniqueExport, NameMatch, implements
    let refs_norm = brain
        .code_refs(CodeSymbolParams {
            symbol: "normalizeInput".into(),
            source: Some("ts-app".into()),
            limit: None,
        })
        .unwrap();
    assert!(refs_norm.references.iter().any(|r| {
        r.caller_name.as_deref() == Some("hashSecret") && r.confidence == EdgeConfidence::Exact
    }));

    let refs_hash = brain
        .code_refs(CodeSymbolParams {
            symbol: "hashSecret".into(),
            source: Some("ts-app".into()),
            limit: None,
        })
        .unwrap();
    assert!(refs_hash.references.iter().any(|r| {
        r.caller_name.as_deref() == Some("verifyToken")
            && r.edge_kind == "call"
            && r.confidence == EdgeConfidence::Import
            && r.resolved_symbol_id == Some(hs.id)
    }));

    let refs_unique = brain
        .code_refs(CodeSymbolParams {
            symbol: "globalAuditLog".into(),
            source: Some("ts-app".into()),
            limit: None,
        })
        .unwrap();
    assert!(refs_unique.references.iter().any(|r| {
        r.caller_name.as_deref() == Some("verifyToken")
            && r.confidence == EdgeConfidence::UniqueExport
            && r.resolved_symbol_id.is_some()
    }));

    let refs_ambig = brain
        .code_refs(CodeSymbolParams {
            symbol: "formatPayload".into(),
            source: Some("ts-app".into()),
            limit: None,
        })
        .unwrap();
    assert!(refs_ambig.references.iter().any(|r| {
        r.caller_name.as_deref() == Some("verifyToken")
            && r.confidence == EdgeConfidence::NameMatch
            && r.resolved_symbol_id.is_none()
    }));

    let refs_iface = brain
        .code_refs(CodeSymbolParams {
            symbol: "Validator".into(),
            source: Some("ts-app".into()),
            limit: None,
        })
        .unwrap();
    assert!(refs_iface.references.iter().any(|r| {
        r.caller_name.as_deref() == Some("AuthService") && r.edge_kind == "implements"
    }));

    // 3. code_callers (multi-hop through alias + JSX component render!)
    let callers = brain
        .code_callers(CodeGraphParams {
            symbol: "hashSecret".into(),
            source: Some("ts-app".into()),
            depth: Some(5),
            limit: None,
        })
        .unwrap();
    let caller_names: Vec<&str> = callers.nodes.iter().map(|n| n.name.as_str()).collect();
    assert!(caller_names.contains(&"verifyToken"), "got {caller_names:?}");
    assert!(caller_names.contains(&"verifySession"), "got {caller_names:?}");
    assert!(caller_names.contains(&"UserCard"), "got {caller_names:?}");
    assert!(
        caller_names.contains(&"renderDashboard"),
        "got {caller_names:?}"
    );
    assert!(
        caller_names.contains(&"testVerifySession"),
        "got {caller_names:?}"
    );

    // 4. code_callees
    let callees = brain
        .code_callees(CodeGraphParams {
            symbol: "renderDashboard".into(),
            source: Some("ts-app".into()),
            depth: Some(5),
            limit: None,
        })
        .unwrap();
    let callee_names: Vec<&str> = callees.nodes.iter().map(|n| n.name.as_str()).collect();
    assert!(callee_names.contains(&"UserCard"), "got {callee_names:?}");
    assert!(callee_names.contains(&"Badge"), "got {callee_names:?}");
    assert!(callee_names.contains(&"verifySession"), "got {callee_names:?}");
    assert!(callee_names.contains(&"verifyToken"), "got {callee_names:?}");
    assert!(callee_names.contains(&"hashSecret"), "got {callee_names:?}");

    // 5. code_flow
    let flow = brain
        .code_flow(CodeFlowParams {
            from: "renderDashboard".into(),
            to: "hashSecret".into(),
            source: Some("ts-app".into()),
            max_depth: Some(6),
        })
        .unwrap();
    assert!(!flow.paths.is_empty(), "expected flow path from renderDashboard to hashSecret");
    let step_names: Vec<&str> = flow.paths[0].iter().map(|s| s.name.as_str()).collect();
    assert_eq!(step_names.first().copied(), Some("renderDashboard"));
    assert_eq!(step_names.last().copied(), Some("hashSecret"));
    assert!(step_names.contains(&"UserCard"));
    assert!(step_names.contains(&"verifySession"));
    assert!(step_names.contains(&"verifyToken"));

    // 6. code_blast by symbol AND by relative file path
    let blast_sym = brain
        .code_blast(CodeBlastParams {
            target: "hashSecret".into(),
            source: Some("ts-app".into()),
            depth: Some(4),
        })
        .unwrap();
    assert_eq!(blast_sym.matched_symbols.len(), 1);
    assert!(blast_sym.impacted_files.contains(&"src/auth.ts".to_string()));
    assert!(
        blast_sym
            .impacted_files
            .contains(&"src/ui/UserCard.tsx".to_string())
    );
    assert!(
        blast_sym
            .impacted_tests
            .contains(&"src/__tests__/auth.spec.ts".to_string()),
        "impacted_tests={:?}",
        blast_sym.impacted_tests
    );

    let blast_file = brain
        .code_blast(CodeBlastParams {
            target: "src/crypto.ts".into(),
            source: Some("ts-app".into()),
            depth: Some(4),
        })
        .unwrap();
    assert!(blast_file.matched_symbols.iter().any(|s| s.name == "hashSecret"));
    assert!(
        blast_file
            .impacted_tests
            .contains(&"src/__tests__/auth.spec.ts".to_string())
    );
}

#[test]
fn golden_javascript_commonjs_and_esm() {
    let (_home, brain) = open_test_brain();
    let repo = TempDir::new().unwrap();

    write_fixture(
        repo.path(),
        "lib/config.js",
        r#"
// Load runtime configuration
function parseConfig(raw) {
    return sanitizeKeys(raw);
}
function sanitizeKeys(raw) {
    return raw;
}
module.exports = { parseConfig };
"#,
    );
    write_fixture(
        repo.path(),
        "lib/pipeline.mjs",
        r#"
const { parseConfig } = require('./config');

export function runPipeline(input) {
    const cfg = parseConfig(input);
    return finalizeStage(cfg);
}

function finalizeStage(cfg) {
    return cfg;
}
"#,
    );
    write_fixture(
        repo.path(),
        "tests/pipeline.test.js",
        r#"
import { runPipeline } from '../lib/pipeline.mjs';

function testRunPipeline() {
    runPipeline({});
}
"#,
    );

    brain
        .index_repo(IndexRepoParams {
            path: repo.path().to_string_lossy().to_string(),
            name: Some("js-app".into()),
            full: false,
        })
        .unwrap();

    let def = brain
        .code_def(CodeSymbolParams {
            symbol: "parseConfig".into(),
            source: Some("js-app".into()),
            limit: None,
        })
        .unwrap();
    assert_eq!(def.definitions.len(), 1);
    assert!(def.definitions[0].is_exported);
    assert!(def.definitions[0].doc_comment.contains("Load runtime configuration"));

    let refs = brain
        .code_refs(CodeSymbolParams {
            symbol: "parseConfig".into(),
            source: Some("js-app".into()),
            limit: None,
        })
        .unwrap();
    assert!(refs.references.iter().any(|r| {
        r.caller_name.as_deref() == Some("runPipeline") && r.confidence == EdgeConfidence::Import
    }));

    let flow = brain
        .code_flow(CodeFlowParams {
            from: "testRunPipeline".into(),
            to: "sanitizeKeys".into(),
            source: Some("js-app".into()),
            max_depth: Some(5),
        })
        .unwrap();
    assert_eq!(flow.paths.len(), 1);
    let names: Vec<&str> = flow.paths[0].iter().map(|s| s.name.as_str()).collect();
    assert_eq!(
        names,
        vec!["testRunPipeline", "runPipeline", "parseConfig", "sanitizeKeys"]
    );

    let blast = brain
        .code_blast(CodeBlastParams {
            target: "sanitizeKeys".into(),
            source: Some("js-app".into()),
            depth: Some(4),
        })
        .unwrap();
    assert!(
        blast
            .impacted_tests
            .contains(&"tests/pipeline.test.js".to_string())
    );
}

#[test]
fn golden_rust_multi_file() {
    let (_home, brain) = open_test_brain();
    let repo = TempDir::new().unwrap();

    write_fixture(
        repo.path(),
        "src/lib.rs",
        "pub mod db;\npub mod auth;\npub mod api;\n",
    );
    write_fixture(
        repo.path(),
        "src/db.rs",
        r#"
/// Connection pool handle.
pub struct Pool;

impl Pool {
    /// Query user row by ID.
    pub fn query_user(&self) {
        self.open_conn();
    }

    fn open_conn(&self) {}
}
"#,
    );
    write_fixture(
        repo.path(),
        "src/auth.rs",
        r#"
use crate::db::Pool;

pub trait Guard {
    fn allow(&self) -> bool;
}

pub struct TokenGuard;

impl Guard for TokenGuard {
    fn allow(&self) -> bool {
        check_claims()
    }
}

pub fn check_claims() -> bool {
    true
}

pub fn authenticate(pool: &Pool) {
    pool.query_user();
    check_claims();
}
"#,
    );
    write_fixture(
        repo.path(),
        "src/api.rs",
        r#"
use crate::auth::authenticate as auth_req;
use crate::db::Pool;

pub fn handle_login(pool: &Pool) {
    auth_req(pool);
}
"#,
    );
    write_fixture(
        repo.path(),
        "tests/login_test.rs",
        r#"
use crate::api::handle_login;
use crate::db::Pool;

fn test_login_flow() {
    let p = Pool;
    handle_login(&p);
}
"#,
    );

    brain
        .index_repo(IndexRepoParams {
            path: repo.path().to_string_lossy().to_string(),
            name: Some("rs-app".into()),
            full: false,
        })
        .unwrap();

    let def = brain
        .code_def(CodeSymbolParams {
            symbol: "Pool::query_user".into(),
            source: Some("rs-app".into()),
            limit: None,
        })
        .unwrap();
    assert_eq!(def.definitions.len(), 1);
    assert_eq!(def.definitions[0].kind, "method");
    assert!(def.definitions[0].is_exported);
    assert!(def.definitions[0].doc_comment.contains("Query user row"));

    let refs_auth = brain
        .code_refs(CodeSymbolParams {
            symbol: "authenticate".into(),
            source: Some("rs-app".into()),
            limit: None,
        })
        .unwrap();
    assert!(refs_auth.references.iter().any(|r| {
        r.caller_name.as_deref() == Some("handle_login") && r.confidence == EdgeConfidence::Import
    }));

    let refs_guard = brain
        .code_refs(CodeSymbolParams {
            symbol: "Guard".into(),
            source: Some("rs-app".into()),
            limit: None,
        })
        .unwrap();
    assert!(refs_guard.references.iter().any(|r| {
        r.caller_name.as_deref() == Some("TokenGuard") && r.edge_kind == "implements"
    }));

    let callers = brain
        .code_callers(CodeGraphParams {
            symbol: "open_conn".into(),
            source: Some("rs-app".into()),
            depth: Some(5),
            limit: None,
        })
        .unwrap();
    let names: Vec<&str> = callers.nodes.iter().map(|n| n.name.as_str()).collect();
    assert!(names.contains(&"query_user"), "got {names:?}");
    assert!(names.contains(&"authenticate"), "got {names:?}");
    assert!(names.contains(&"handle_login"), "got {names:?}");
    assert!(names.contains(&"test_login_flow"), "got {names:?}");

    let flow = brain
        .code_flow(CodeFlowParams {
            from: "handle_login".into(),
            to: "open_conn".into(),
            source: Some("rs-app".into()),
            max_depth: Some(5),
        })
        .unwrap();
    assert_eq!(flow.paths.len(), 1);
    let path_names: Vec<&str> = flow.paths[0].iter().map(|s| s.name.as_str()).collect();
    assert_eq!(
        path_names,
        vec!["handle_login", "authenticate", "query_user", "open_conn"]
    );

    let blast = brain
        .code_blast(CodeBlastParams {
            target: "src/db.rs".into(),
            source: Some("rs-app".into()),
            depth: Some(4),
        })
        .unwrap();
    assert!(
        blast
            .impacted_tests
            .contains(&"tests/login_test.rs".to_string())
    );
}

#[test]
fn golden_python_multi_file() {
    let (_home, brain) = open_test_brain();
    let repo = TempDir::new().unwrap();

    write_fixture(repo.path(), "pkg/__init__.py", "");
    write_fixture(
        repo.path(),
        "pkg/storage.py",
        r#"
class Store:
    """Durable record store."""

    def save_record(self, data: str) -> bool:
        """Persist encoded record."""
        payload = self._encode(data)
        return len(payload) > 0

    def _encode(self, data: str) -> str:
        return data.strip()
"#,
    );
    write_fixture(
        repo.path(),
        "pkg/service.py",
        r#"
from .storage import Store

def process_order(store: Store) -> bool:
    return store.save_record("order")

def create_checkout() -> bool:
    st = Store()
    return process_order(st)
"#,
    );
    write_fixture(
        repo.path(),
        "pkg/api.py",
        r#"
from pkg.service import create_checkout as run_checkout

def post_checkout() -> bool:
    return run_checkout()
"#,
    );
    write_fixture(
        repo.path(),
        "tests/test_checkout.py",
        r#"
from pkg.api import post_checkout

def test_post_checkout():
    assert post_checkout()
"#,
    );

    brain
        .index_repo(IndexRepoParams {
            path: repo.path().to_string_lossy().to_string(),
            name: Some("py-app".into()),
            full: false,
        })
        .unwrap();

    let def = brain
        .code_def(CodeSymbolParams {
            symbol: "save_record".into(),
            source: Some("py-app".into()),
            limit: None,
        })
        .unwrap();
    assert_eq!(def.definitions.len(), 1);
    assert!(def.definitions[0].doc_comment.contains("Persist encoded record"));
    assert_eq!(
        def.definitions[0].qualified_name,
        "pkg/storage.py::Store::save_record"
    );

    let refs = brain
        .code_refs(CodeSymbolParams {
            symbol: "create_checkout".into(),
            source: Some("py-app".into()),
            limit: None,
        })
        .unwrap();
    assert!(refs.references.iter().any(|r| {
        r.caller_name.as_deref() == Some("post_checkout") && r.confidence == EdgeConfidence::Import
    }));

    let flow = brain
        .code_flow(CodeFlowParams {
            from: "post_checkout".into(),
            to: "_encode".into(),
            source: Some("py-app".into()),
            max_depth: Some(6),
        })
        .unwrap();
    assert_eq!(flow.paths.len(), 1);
    let path_names: Vec<&str> = flow.paths[0].iter().map(|s| s.name.as_str()).collect();
    assert_eq!(
        path_names,
        vec![
            "post_checkout",
            "create_checkout",
            "process_order",
            "save_record",
            "_encode"
        ]
    );

    let blast = brain
        .code_blast(CodeBlastParams {
            target: "save_record".into(),
            source: Some("py-app".into()),
            depth: Some(4),
        })
        .unwrap();
    assert!(
        blast
            .impacted_tests
            .contains(&"tests/test_checkout.py".to_string())
    );
}

#[test]
fn golden_go_multi_file() {
    let (_home, brain) = open_test_brain();
    let repo = TempDir::new().unwrap();

    write_fixture(
        repo.path(),
        "internal/store/store.go",
        r#"
package store

// Store persists key-value records.
type Store struct{}

// Save writes and flushes a key.
func (s *Store) Save(key string) {
    ValidateKey(key)
    s.flush()
}

func (s *Store) flush() {}
"#,
    );
    write_fixture(
        repo.path(),
        "internal/store/helper.go",
        r#"
package store

func ValidateKey(key string) bool {
    return len(key) > 0
}
"#,
    );
    write_fixture(
        repo.path(),
        "internal/service/service.go",
        r#"
package service

import "example.com/demo/internal/store"

func HandleWrite(st *store.Store, key string) {
    st.Save(key)
}
"#,
    );
    write_fixture(
        repo.path(),
        "internal/service/service_test.go",
        r#"
package service

import "example.com/demo/internal/store"

func TestHandleWrite() {
    HandleWrite(&store.Store{}, "k")
}
"#,
    );
    write_fixture(
        repo.path(),
        "cmd/main.go",
        r#"
package main

import (
    svc "example.com/demo/internal/service"
    "example.com/demo/internal/store"
)

func main() {
    svc.HandleWrite(&store.Store{}, "boot")
}
"#,
    );

    brain
        .index_repo(IndexRepoParams {
            path: repo.path().to_string_lossy().to_string(),
            name: Some("go-app".into()),
            full: false,
        })
        .unwrap();

    let def = brain
        .code_def(CodeSymbolParams {
            symbol: "Store::Save".into(),
            source: Some("go-app".into()),
            limit: None,
        })
        .unwrap();
    assert_eq!(def.definitions.len(), 1);
    assert!(def.definitions[0].is_exported);
    assert!(def.definitions[0].doc_comment.contains("Save writes and flushes"));

    let def_flush = brain
        .code_def(CodeSymbolParams {
            symbol: "flush".into(),
            source: Some("go-app".into()),
            limit: None,
        })
        .unwrap();
    assert!(!def_flush.definitions[0].is_exported);

    let flow = brain
        .code_flow(CodeFlowParams {
            from: "main".into(),
            to: "flush".into(),
            source: Some("go-app".into()),
            max_depth: Some(5),
        })
        .unwrap();
    assert_eq!(flow.paths.len(), 1);
    let path_names: Vec<&str> = flow.paths[0].iter().map(|s| s.name.as_str()).collect();
    assert_eq!(path_names, vec!["main", "HandleWrite", "Save", "flush"]);

    let blast = brain
        .code_blast(CodeBlastParams {
            target: "flush".into(),
            source: Some("go-app".into()),
            depth: Some(4),
        })
        .unwrap();
    assert!(
        blast
            .impacted_tests
            .contains(&"internal/service/service_test.go".to_string()),
        "impacted_tests={:?}",
        blast.impacted_tests
    );
}

#[test]
fn golden_bash_multi_file() {
    let (_home, brain) = open_test_brain();
    let repo = TempDir::new().unwrap();

    write_fixture(
        repo.path(),
        "scripts/lib.sh",
        r#"#!/usr/bin/env bash
export DEPLOY_ENV="prod"

validate_vars() {
    echo "ok"
}

# Verify deployment preconditions.
check_env() {
    validate_vars
}
"#,
    );
    write_fixture(
        repo.path(),
        "scripts/deploy.sh",
        r#"#!/usr/bin/env bash
source ./lib.sh

deploy_release() {
    check_env
}

run_deploy_main() {
    deploy_release
}
"#,
    );
    write_fixture(
        repo.path(),
        "tests/deploy_test.sh",
        r#"#!/usr/bin/env bash
source ../scripts/deploy.sh

test_deploy_release() {
    deploy_release
}
"#,
    );

    brain
        .index_repo(IndexRepoParams {
            path: repo.path().to_string_lossy().to_string(),
            name: Some("bash-app".into()),
            full: false,
        })
        .unwrap();

    let def = brain
        .code_def(CodeSymbolParams {
            symbol: "check_env".into(),
            source: Some("bash-app".into()),
            limit: None,
        })
        .unwrap();
    assert_eq!(def.definitions.len(), 1);
    assert!(
        def.definitions[0]
            .doc_comment
            .contains("Verify deployment preconditions")
    );

    let refs = brain
        .code_refs(CodeSymbolParams {
            symbol: "check_env".into(),
            source: Some("bash-app".into()),
            limit: None,
        })
        .unwrap();
    assert!(refs.references.iter().any(|r| {
        r.caller_name.as_deref() == Some("deploy_release")
            && r.confidence == EdgeConfidence::Import
    }));

    let flow = brain
        .code_flow(CodeFlowParams {
            from: "run_deploy_main".into(),
            to: "validate_vars".into(),
            source: Some("bash-app".into()),
            max_depth: Some(5),
        })
        .unwrap();
    assert_eq!(flow.paths.len(), 1);
    let path_names: Vec<&str> = flow.paths[0].iter().map(|s| s.name.as_str()).collect();
    assert_eq!(
        path_names,
        vec!["run_deploy_main", "deploy_release", "check_env", "validate_vars"]
    );

    let blast = brain
        .code_blast(CodeBlastParams {
            target: "validate_vars".into(),
            source: Some("bash-app".into()),
            depth: Some(4),
        })
        .unwrap();
    assert!(
        blast
            .impacted_tests
            .contains(&"tests/deploy_test.sh".to_string())
    );
}

#[test]
fn cycle_guard_callers_callees_flow_and_blast() {
    let (_home, brain) = open_test_brain();
    let repo = TempDir::new().unwrap();

    write_fixture(
        repo.path(),
        "src/cycle.rs",
        r#"
pub fn alpha() {
    beta();
}
pub fn beta() {
    gamma();
}
pub fn gamma() {
    alpha();
}
pub fn self_rec(n: u32) -> u32 {
    if n == 0 { 0 } else { self_rec(n - 1) }
}
pub fn entry() {
    alpha();
    self_rec(3);
}
"#,
    );

    brain
        .index_repo(IndexRepoParams {
            path: repo.path().to_string_lossy().to_string(),
            name: Some("cycle-repo".into()),
            full: false,
        })
        .unwrap();

    // Depth clamping > 5 and cycle safety
    let callers = brain
        .code_callers(CodeGraphParams {
            symbol: "alpha".into(),
            source: Some("cycle-repo".into()),
            depth: Some(99),
            limit: None,
        })
        .unwrap();
    let caller_names: Vec<&str> = callers.nodes.iter().map(|n| n.name.as_str()).collect();
    assert!(caller_names.contains(&"gamma"));
    assert!(caller_names.contains(&"beta"));
    assert!(caller_names.contains(&"entry"));
    assert!(!caller_names.contains(&"alpha"), "root must not repeat in callers");

    let callees = brain
        .code_callees(CodeGraphParams {
            symbol: "alpha".into(),
            source: Some("cycle-repo".into()),
            depth: Some(99),
            limit: None,
        })
        .unwrap();
    let callee_names: Vec<&str> = callees.nodes.iter().map(|n| n.name.as_str()).collect();
    assert!(callee_names.contains(&"beta"));
    assert!(callee_names.contains(&"gamma"));
    assert!(!callee_names.contains(&"alpha"));

    let flow = brain
        .code_flow(CodeFlowParams {
            from: "entry".into(),
            to: "gamma".into(),
            source: Some("cycle-repo".into()),
            max_depth: Some(20), // clamped to 8
        })
        .unwrap();
    assert_eq!(flow.paths.len(), 1);
    let names: Vec<&str> = flow.paths[0].iter().map(|s| s.name.as_str()).collect();
    assert_eq!(names, vec!["entry", "alpha", "beta", "gamma"]);

    let blast = brain
        .code_blast(CodeBlastParams {
            target: "self_rec".into(),
            source: Some("cycle-repo".into()),
            depth: Some(10),
        })
        .unwrap();
    assert!(blast.impacted_callers.iter().any(|c| c.name == "entry"));
}

#[test]
fn syntax_broken_wip_file_tolerance() {
    let (_home, brain) = open_test_brain();
    let repo = TempDir::new().unwrap();

    write_fixture(
        repo.path(),
        "src/wip.ts",
        r#"
export function beforeBroken(x: number): number {
    return x + 1;
}

export function midBroken( {
    const a = ;;; @@@

export function afterBroken(): number {
    return beforeBroken(41);
}
"#,
    );
    write_fixture(
        repo.path(),
        "src/wip.rs",
        r#"
pub fn valid_top() -> i32 {
    1
}

pub fn half_typed(a: {
    let x = ;

pub fn valid_bottom() -> i32 {
    valid_top()
}
"#,
    );

    let report = brain
        .index_repo(IndexRepoParams {
            path: repo.path().to_string_lossy().to_string(),
            name: Some("wip".into()),
            full: false,
        })
        .unwrap();
    assert_eq!(report.files_indexed, 2);

    let before = brain
        .code_def(CodeSymbolParams {
            symbol: "beforeBroken".into(),
            source: Some("wip".into()),
            limit: None,
        })
        .unwrap();
    assert_eq!(before.definitions.len(), 1);

    let valid_top = brain
        .code_def(CodeSymbolParams {
            symbol: "valid_top".into(),
            source: Some("wip".into()),
            limit: None,
        })
        .unwrap();
    assert_eq!(valid_top.definitions.len(), 1);
}

#[test]
fn incremental_skip_ignore_binary_oversize_and_pruning() {
    let (_home, brain) = open_test_brain();
    let repo = TempDir::new().unwrap();

    write_fixture(repo.path(), ".gitignore", "ignored.ts\n");
    write_fixture(repo.path(), "ignored.ts", "export function shouldBeIgnored() {}\n");
    write_fixture(
        repo.path(),
        "node_modules/pkg/index.js",
        "export function inNodeModules() {}\n",
    );
    write_fixture(repo.path(), "src/a.ts", "export function alphaFn() { return 1; }\n");
    write_fixture(
        repo.path(),
        "src/b.ts",
        "import { alphaFn } from './a';\nexport function betaFn() { return alphaFn(); }\n",
    );
    write_fixture(repo.path(), "src/temp.ts", "export function toBeDeleted() {}\n");

    // Binary file with NUL bytes disguised as `.ts`
    fs::write(repo.path().join("src/binary.ts"), b"export function nope()\0\0\0\x01").unwrap();
    // Oversized file > 1 MB
    let big = format!("// {}\nexport function tooBig() {{}}\n", "a".repeat(1_100_000));
    fs::write(repo.path().join("src/huge.ts"), big).unwrap();

    let r1 = brain
        .index_repo(IndexRepoParams {
            path: repo.path().to_string_lossy().to_string(),
            name: Some("inc".into()),
            full: false,
        })
        .unwrap();
    assert_eq!(r1.files_indexed, 3, "only a.ts, b.ts, temp.ts should index");
    assert_eq!(r1.files_skipped_ignored_or_large, 2, "binary.ts + huge.ts skipped");

    // Verify ignored/node_modules/binary/huge are absent
    for absent in ["shouldBeIgnored", "inNodeModules", "nope", "tooBig"] {
        let d = brain
            .code_def(CodeSymbolParams {
                symbol: absent.into(),
                source: Some("inc".into()),
                limit: None,
            })
            .unwrap();
        assert!(d.definitions.is_empty(), "{absent} should not be indexed");
    }

    // Second run with no changes: Stage 1 skip (mtime + size)
    let r2 = brain
        .index_repo(IndexRepoParams {
            path: repo.path().to_string_lossy().to_string(),
            name: Some("inc".into()),
            full: false,
        })
        .unwrap();
    assert_eq!(r2.files_indexed, 0);
    assert_eq!(r2.files_skipped_unchanged, 3);

    // Modify `src/a.ts` (keep `alphaFn`, add `gammaFn`) and delete `src/temp.ts`
    thread::sleep(Duration::from_millis(20));
    write_fixture(
        repo.path(),
        "src/a.ts",
        "export function alphaFn() { return 2; }\nexport function gammaFn() { return 3; }\n",
    );
    fs::remove_file(repo.path().join("src/temp.ts")).unwrap();

    let r3 = brain
        .index_repo(IndexRepoParams {
            path: repo.path().to_string_lossy().to_string(),
            name: Some("inc".into()),
            full: false,
        })
        .unwrap();
    assert_eq!(r3.files_indexed, 1, "only modified a.ts re-parsed");
    assert_eq!(r3.files_skipped_unchanged, 1, "untouched b.ts skipped");
    assert_eq!(r3.files_removed, 1, "deleted temp.ts pruned");

    // Deleted symbol is gone
    let gone = brain
        .code_def(CodeSymbolParams {
            symbol: "toBeDeleted".into(),
            source: Some("inc".into()),
            limit: None,
        })
        .unwrap();
    assert!(gone.definitions.is_empty());

    // Untouched `b.ts` -> `alphaFn` link must STILL be resolved with `Import` confidence after `a.ts` got new symbol IDs!
    let callers = brain
        .code_callers(CodeGraphParams {
            symbol: "alphaFn".into(),
            source: Some("inc".into()),
            depth: Some(2),
            limit: None,
        })
        .unwrap();
    assert!(
        callers
            .nodes
            .iter()
            .any(|n| n.name == "betaFn" && n.confidence == EdgeConfidence::Import),
        "untouched caller must re-link cleanly after target file re-index: {:?}",
        callers.nodes
    );
}

#[test]
fn vault_links_backfill_and_linked_facts_in_def_and_blast() {
    let (_home, brain) = open_test_brain();
    let repo = TempDir::new().unwrap();

    write_fixture(
        repo.path(),
        "src/token.rs",
        "pub fn verify_token() -> bool { true }\n",
    );
    write_fixture(
        repo.path(),
        "src/handler.rs",
        "use crate::token::verify_token;\npub fn handle_req() -> bool { verify_token() }\n",
    );

    // Seed a vault page, an unresolved `code_ref` link to `verify_token`, an active fact, and a superseded fact BEFORE indexing the repo.
    let now = now_unix();
    brain
        .db()
        .with_write_tx(|tx| {
            let vault_id = Db::resolve_source_id(tx, crate::db::VAULT_SOURCE_NAME)?.unwrap();
            tx.execute(
                "INSERT INTO pages(slug, source_id, title, kind, summary, updated_at)
                 VALUES ('decisions/token-auth', ?1, 'Token Auth Decision', 'decision', 'Use verify_token everywhere', ?2)",
                params![vault_id, now],
            )?;
            let page_id = tx.last_insert_rowid();
            tx.execute(
                "INSERT INTO links(src_page_id, dst_slug, dst_page_id, dst_symbol, dst_symbol_id, kind, context)
                 VALUES (?1, NULL, NULL, 'verify_token', NULL, 'code_ref', 'All endpoints must call `verify_token`')",
                params![page_id],
            )?;
            tx.execute(
                "INSERT INTO facts(source_id, page_id, subject, predicate, object, rationale, confidence, status, created_at, updated_at, last_accessed_at)
                 VALUES (?1, ?2, 'verify_token', 'requires', 'constant-time signature check', 'Prevent timing side-channel', 0.95, 'active', ?3, ?3, ?3)",
                params![vault_id, page_id, now],
            )?;
            tx.execute(
                "INSERT INTO facts(source_id, page_id, subject, predicate, object, rationale, confidence, status, created_at, updated_at, last_accessed_at)
                 VALUES (?1, ?2, 'verify_token', 'requires', 'legacy md5 check', 'Old decision', 0.5, 'superseded', ?3, ?3, ?3)",
                params![vault_id, page_id, now],
            )?;
            Ok(())
        })
        .unwrap();

    brain
        .index_repo(IndexRepoParams {
            path: repo.path().to_string_lossy().to_string(),
            name: Some("vault-link-repo".into()),
            full: false,
        })
        .unwrap();

    // Verify `links.dst_symbol_id` was automatically backfilled!
    {
        let conn = brain.db().connect().unwrap();
        let linked_sym_id: Option<i64> = conn
            .query_row(
                "SELECT dst_symbol_id FROM links WHERE dst_symbol = 'verify_token'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(linked_sym_id.is_some(), "links.dst_symbol_id must be backfilled");
    }

    let def = brain
        .code_def(CodeSymbolParams {
            symbol: "verify_token".into(),
            source: Some("vault-link-repo".into()),
            limit: None,
        })
        .unwrap();
    assert!(
        def.linked_pages
            .iter()
            .any(|p| p.src_slug == "decisions/token-auth")
    );
    assert_eq!(def.linked_facts.len(), 1, "only active fact should be returned");
    assert_eq!(def.linked_facts[0].object, "constant-time signature check");

    let blast = brain
        .code_blast(CodeBlastParams {
            target: "verify_token".into(),
            source: Some("vault-link-repo".into()),
            depth: Some(3),
        })
        .unwrap();
    assert!(
        blast
            .linked_pages
            .iter()
            .any(|p| p.src_slug == "decisions/token-auth")
    );
    assert_eq!(blast.linked_facts.len(), 1);
}

#[test]
fn lazy_ensure_fresh_on_dirty_git_repo_and_debounce() {
    let (_home, brain) = open_test_brain();
    let repo = TempDir::new().unwrap();

    // Initialize a real git repository
    let run_git = |args: &[&str]| {
        let status = Command::new("git")
            .arg("-C")
            .arg(repo.path())
            .args(args)
            .env("GIT_AUTHOR_NAME", "Test")
            .env("GIT_AUTHOR_EMAIL", "test@example.com")
            .env("GIT_COMMITTER_NAME", "Test")
            .env("GIT_COMMITTER_EMAIL", "test@example.com")
            .status()
            .expect("git must be installed");
        assert!(status.success(), "git {args:?} failed");
    };

    run_git(&["init", "-q"]);
    write_fixture(repo.path(), "src/app.rs", "pub fn initial_fn() {}\n");
    write_fixture(repo.path(), "src/obsolete.rs", "pub fn old_fn() {}\n");
    run_git(&["add", "."]);
    run_git(&["commit", "-q", "-m", "initial"]);

    brain
        .index_repo(IndexRepoParams {
            path: repo.path().to_string_lossy().to_string(),
            name: Some("git-fresh".into()),
            full: false,
        })
        .unwrap();

    // Now make the working tree dirty WITHOUT calling `index_repo`:
    // 1) Modify tracked file, 2) Add untracked file, 3) Delete tracked file
    write_fixture(
        repo.path(),
        "src/app.rs",
        "use crate::added::fresh_helper;\npub fn initial_fn() { fresh_helper(); }\n",
    );
    write_fixture(
        repo.path(),
        "src/added.rs",
        "pub fn fresh_helper() {}\n",
    );
    fs::remove_file(repo.path().join("src/obsolete.rs")).unwrap();

    // Calling `brain.code_def` invokes `ensure_fresh` automatically!
    let def_fresh = brain
        .code_def(CodeSymbolParams {
            symbol: "fresh_helper".into(),
            source: Some("git-fresh".into()),
            limit: None,
        })
        .unwrap();
    assert_eq!(
        def_fresh.definitions.len(),
        1,
        "ensure_fresh should index new untracked file"
    );

    let def_old = brain
        .code_def(CodeSymbolParams {
            symbol: "old_fn".into(),
            source: Some("git-fresh".into()),
            limit: None,
        })
        .unwrap();
    assert!(
        def_old.definitions.is_empty(),
        "ensure_fresh should prune deleted file"
    );

    let callers = brain
        .code_callers(CodeGraphParams {
            symbol: "fresh_helper".into(),
            source: Some("git-fresh".into()),
            depth: Some(2),
            limit: None,
        })
        .unwrap();
    assert!(callers.nodes.iter().any(|n| n.name == "initial_fn"));

    // Verify debounce skips immediate re-check within 5s, and fresh debounce map picks up edit immediately
    write_fixture(
        repo.path(),
        "src/added.rs",
        "pub fn fresh_helper() {}\npub fn second_edit_fn() {}\n",
    );
    let debounced = brain
        .code_def(CodeSymbolParams {
            symbol: "second_edit_fn".into(),
            source: Some("git-fresh".into()),
            limit: None,
        })
        .unwrap();
    assert!(
        debounced.definitions.is_empty(),
        "5s debounce should skip immediate re-check"
    );

    // With an unprimed debounce map, `ensure_fresh` picks it up right away
    let fresh_map: Mutex<HashMap<i64, Instant>> = Mutex::new(HashMap::new());
    crate::code::ensure_fresh(brain.db(), Some("git-fresh"), &fresh_map).unwrap();
    let after_fresh = crate::code::code_def(
        brain.db(),
        CodeSymbolParams {
            symbol: "second_edit_fn".into(),
            source: Some("git-fresh".into()),
            limit: None,
        },
    )
    .unwrap();
    assert_eq!(after_fresh.definitions.len(), 1);
}

#[test]
fn notify_watcher_reindexes_changed_repo_file() {
    let (_home, brain) = open_test_brain();
    let repo = TempDir::new().unwrap();
    write_fixture(repo.path(), "src/watched.ts", "export function beforeWatch() {}\n");

    brain
        .index_repo(IndexRepoParams {
            path: repo.path().to_string_lossy().to_string(),
            name: Some("watched-repo".into()),
            full: false,
        })
        .unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let db_bg = brain.db().clone();
    let vault_bg = brain.vault_dir().to_path_buf();

    let handle = thread::spawn(move || {
        watch_sources_until(
            &db_bg,
            &vault_bg,
            vec!["watched-repo".to_string()],
            stop_bg,
        )
    });

    // Give watcher a brief moment to register inotify watches
    thread::sleep(Duration::from_millis(150));
    write_fixture(
        repo.path(),
        "src/watched.ts",
        "export function beforeWatch() {}\nexport function afterWatchEdit() {}\n",
    );

    let deadline = Instant::now() + Duration::from_secs(3);
    let mut found = false;
    while Instant::now() < deadline {
        let res = crate::code::code_def(
            brain.db(),
            CodeSymbolParams {
                symbol: "afterWatchEdit".into(),
                source: Some("watched-repo".into()),
                limit: None,
            },
        )
        .unwrap();
        if !res.definitions.is_empty() {
            found = true;
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }

    stop.store(true, Ordering::Relaxed);
    let watch_res = handle.join().unwrap();
    assert!(watch_res.is_ok(), "watcher exited with error: {watch_res:?}");
    assert!(found, "notify watcher should incrementally re-index edited file");
}

#[test]
fn diamond_shortest_paths_barrel_reexport_and_top_level_test_blast() {
    let (_home, brain) = open_test_brain();
    let repo = TempDir::new().unwrap();

    // Barrel re-export + diamond call graph + top-level Vitest/Jest call + AGENTS.md / CLAUDE.md
    write_fixture(repo.path(), "AGENTS.md", "# Agent Notes\n\nNever bypass `sinkFn`.\n");
    write_fixture(repo.path(), "CLAUDE.md", "# Claude Notes\n\nCheck `entryFn`.\n");
    write_fixture(
        repo.path(),
        "src/core/sink.ts",
        "export function sinkFn(x: number): number { return x * 2; }\n",
    );
    write_fixture(
        repo.path(),
        "src/core/index.ts",
        "export { sinkFn } from './sink';\n",
    );
    write_fixture(
        repo.path(),
        "src/branches.ts",
        r#"
import { sinkFn } from './core';

export function leftBranch(n: number): number {
    return sinkFn(n);
}

export function rightBranch(n: number): number {
    return sinkFn(n + 1);
}

export function entryFn(n: number): number {
    return leftBranch(n) + rightBranch(n);
}
"#,
    );
    // Top-level test call (no named enclosing function, only callback!)
    write_fixture(
        repo.path(),
        "src/branches.test.ts",
        r#"
import { entryFn } from './branches';
test('runs entry', () => {
    entryFn(10);
});
"#,
    );

    let report = brain
        .index_repo(IndexRepoParams {
            path: repo.path().to_string_lossy().to_string(),
            name: Some("diamond".into()),
            full: false,
        })
        .unwrap();
    assert!(report.chunks_indexed >= 2, "AGENTS.md and CLAUDE.md must be chunked");

    // Diamond flow: entryFn -> leftBranch -> sinkFn AND entryFn -> rightBranch -> sinkFn
    let flow = brain
        .code_flow(CodeFlowParams {
            from: "entryFn".into(),
            to: "sinkFn".into(),
            source: Some("diamond".into()),
            max_depth: Some(4),
        })
        .unwrap();
    assert_eq!(flow.paths.len(), 2, "expected both shortest paths in diamond: {:?}", flow.paths);
    let mids: Vec<&str> = flow.paths.iter().map(|p| p[1].name.as_str()).collect();
    assert!(mids.contains(&"leftBranch"));
    assert!(mids.contains(&"rightBranch"));
    // Verify barrel re-export resolved with Import confidence
    assert_eq!(flow.paths[0][2].confidence, Some(EdgeConfidence::Import));

    // Top-level Vitest/Jest test file is captured in `impacted_tests`!
    let blast = brain
        .code_blast(CodeBlastParams {
            target: "sinkFn".into(),
            source: Some("diamond".into()),
            depth: Some(4),
        })
        .unwrap();
    assert!(
        blast
            .impacted_tests
            .contains(&"src/branches.test.ts".to_string()),
        "top-level test file must be in impacted_tests: {:?}",
        blast.impacted_tests
    );

    // Stage 2 blake3 skip: rewrite identical content after sleeping to change mtime_ns
    thread::sleep(Duration::from_millis(25));
    write_fixture(
        repo.path(),
        "src/core/sink.ts",
        "export function sinkFn(x: number): number { return x * 2; }\n",
    );
    let r2 = brain
        .index_repo(IndexRepoParams {
            path: repo.path().to_string_lossy().to_string(),
            name: Some("diamond".into()),
            full: false,
        })
        .unwrap();
    assert_eq!(r2.files_indexed, 0, "identical content with new mtime must skip via blake3");
    assert!(r2.files_skipped_unchanged >= 5);
}

#[test]
fn rejects_reserved_and_invalid_repo_source_names() {
    let (_home, brain) = open_test_brain();
    let base = TempDir::new().unwrap();

    // Explicit reserved names (case-insensitive) and traversal/Windows reserved names
    let ok_dir = base.path().join("ok-repo");
    fs::create_dir_all(&ok_dir).unwrap();
    write_fixture(&ok_dir, "src/a.rs", "pub fn a() {}\n");

    for bad_name in ["vault", "VAULT", "global", "Global", "../evil", "CON", "foo."] {
        let err = brain
            .index_repo(IndexRepoParams {
                path: ok_dir.to_string_lossy().to_string(),
                name: Some(bad_name.into()),
                full: false,
            })
            .unwrap_err();
        assert!(
            err.to_string().contains("reserved") || err.to_string().contains("invalid source"),
            "unexpected error for `{bad_name}`: {err}"
        );
    }

    // Derived basename "vault" and "Global" must ALSO be rejected when `name: None`
    for dir_name in ["vault", "Global"] {
        let bad_dir = base.path().join(dir_name);
        fs::create_dir_all(&bad_dir).unwrap();
        write_fixture(&bad_dir, "src/x.rs", "pub fn x() {}\n");
        let err = brain
            .index_repo(IndexRepoParams {
                path: bad_dir.to_string_lossy().to_string(),
                name: None,
                full: false,
            })
            .unwrap_err();
        assert!(
            err.to_string().contains("reserved"),
            "expected reserved error for basename `{dir_name}`, got: {err}"
        );
    }
}

#[test]
fn stale_embeddings_cleaned_and_doc_page_id_preserved_across_edits() {
    let (_home, brain) = open_test_brain();
    let repo = TempDir::new().unwrap();

    write_fixture(
        repo.path(),
        "README.md",
        "# Docs\n\nPrimary entry: `verify_token`.\n",
    );
    write_fixture(
        repo.path(),
        "src/auth.rs",
        "pub fn verify_token() -> bool { true }\npub fn helper_fn() -> bool { true }\n",
    );
    write_fixture(
        repo.path(),
        "src/drop.rs",
        "pub fn drop_me() {}\n",
    );

    brain
        .index_repo(IndexRepoParams {
            path: repo.path().to_string_lossy().to_string(),
            name: Some("emb-repo".into()),
            full: false,
        })
        .unwrap();

    let (source_id, doc_page_id, doc_slug, old_chunk_id, auth_sym_id, drop_sym_id) = {
        let conn = brain.db().connect().unwrap();
        let source_id = Db::resolve_source_id(&conn, "emb-repo").unwrap().unwrap();
        let (doc_page_id, doc_slug): (i64, String) = conn
            .query_row(
                "SELECT id, slug FROM pages WHERE source_id = ?1 AND kind = 'doc'",
                params![source_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        let old_chunk_id: i64 = conn
            .query_row(
                "SELECT id FROM chunks WHERE page_id = ?1 LIMIT 1",
                params![doc_page_id],
                |r| r.get(0),
            )
            .unwrap();
        let auth_sym_id: i64 = conn
            .query_row(
                "SELECT id FROM symbols WHERE name = 'verify_token'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let drop_sym_id: i64 = conn
            .query_row(
                "SELECT id FROM symbols WHERE name = 'drop_me'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        (
            source_id,
            doc_page_id,
            doc_slug,
            old_chunk_id,
            auth_sym_id,
            drop_sym_id,
        )
    };

    // Seed synthetic embeddings for chunk + both symbols, a fact linked to doc_page_id,
    // and an unresolved incoming wiki link targeting `doc_slug`.
    let now = now_unix();
    let vec_blob = vec![0u8; 16];
    brain
        .db()
        .with_write_tx(|tx| {
            tx.execute(
                "INSERT INTO embeddings(target_kind, target_id, source_id, model, dims, quant, vector, scale, content_hash, created_at)
                 VALUES ('chunk', ?1, ?2, 'test-m', 4, 'f32', ?3, 1.0, 'h1', ?4)",
                params![old_chunk_id, source_id, vec_blob, now],
            )?;
            tx.execute(
                "INSERT INTO embeddings(target_kind, target_id, source_id, model, dims, quant, vector, scale, content_hash, created_at)
                 VALUES ('symbol', ?1, ?2, 'test-m', 4, 'f32', ?3, 1.0, 'h2', ?4)",
                params![auth_sym_id, source_id, vec_blob, now],
            )?;
            tx.execute(
                "INSERT INTO embeddings(target_kind, target_id, source_id, model, dims, quant, vector, scale, content_hash, created_at)
                 VALUES ('symbol', ?1, ?2, 'test-m', 4, 'f32', ?3, 1.0, 'h3', ?4)",
                params![drop_sym_id, source_id, vec_blob, now],
            )?;
            tx.execute(
                "INSERT INTO facts(source_id, page_id, subject, predicate, object, rationale, confidence, status, created_at, updated_at, last_accessed_at)
                 VALUES (?1, ?2, 'readme', 'describes', 'auth flow', 'pinned', 1.0, 'active', ?3, ?3, ?3)",
                params![source_id, doc_page_id, now],
            )?;
            let vault_id = Db::resolve_source_id(tx, crate::db::VAULT_SOURCE_NAME)?.unwrap();
            tx.execute(
                "INSERT INTO pages(slug, source_id, title, kind, summary, updated_at)
                 VALUES ('notes/ref-doc', ?1, 'Ref Doc', 'note', '', ?2)",
                params![vault_id, now],
            )?;
            let note_id = tx.last_insert_rowid();
            tx.execute(
                "INSERT INTO links(src_page_id, dst_slug, dst_page_id, dst_symbol, dst_symbol_id, kind, context)
                 VALUES (?1, ?2, NULL, NULL, NULL, 'wiki', 'See README')",
                params![note_id, doc_slug],
            )?;
            Ok(())
        })
        .unwrap();

    // 1. Doc-only edit: preserves `pages.id`, keeps `facts.page_id`, deletes stale chunk embedding,
    // backfills incoming `links.dst_page_id`, and backfills new `code_ref` (`helper_fn`).
    thread::sleep(Duration::from_millis(20));
    write_fixture(
        repo.path(),
        "README.md",
        "# Docs Updated\n\nNow also calls `helper_fn`.\n",
    );
    brain
        .index_repo(IndexRepoParams {
            path: repo.path().to_string_lossy().to_string(),
            name: Some("emb-repo".into()),
            full: false,
        })
        .unwrap();

    {
        let conn = brain.db().connect().unwrap();
        let new_page_id: i64 = conn
            .query_row(
                "SELECT id FROM pages WHERE slug = ?1",
                params![doc_slug],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(new_page_id, doc_page_id, "doc page ID must be preserved across edits");

        let fact_page_id: Option<i64> = conn
            .query_row(
                "SELECT page_id FROM facts WHERE subject = 'readme'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(fact_page_id, Some(doc_page_id), "fact page_id must remain attached");

        let stale_chunk_emb: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM embeddings WHERE target_kind = 'chunk' AND target_id = ?1",
                params![old_chunk_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(stale_chunk_emb, 0, "stale chunk embedding must be deleted");

        let backfilled_dst_page: Option<i64> = conn
            .query_row(
                "SELECT dst_page_id FROM links WHERE dst_slug = ?1",
                params![doc_slug],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(backfilled_dst_page, Some(doc_page_id), "links.dst_page_id must be backfilled");

        let helper_link_sym: Option<i64> = conn
            .query_row(
                "SELECT dst_symbol_id FROM links WHERE src_page_id = ?1 AND dst_symbol = 'helper_fn'",
                params![doc_page_id],
                |r| r.get(0),
            )
            .unwrap();
        assert!(helper_link_sym.is_some(), "doc-only edit must backfill links.dst_symbol_id");
    }

    // 2. Update `src/auth.rs` and delete `src/drop.rs` -> both stale symbol embeddings must be deleted!
    thread::sleep(Duration::from_millis(20));
    write_fixture(
        repo.path(),
        "src/auth.rs",
        "pub fn verify_token() -> bool { false }\npub fn helper_fn() -> bool { true }\n",
    );
    fs::remove_file(repo.path().join("src/drop.rs")).unwrap();

    brain
        .index_repo(IndexRepoParams {
            path: repo.path().to_string_lossy().to_string(),
            name: Some("emb-repo".into()),
            full: false,
        })
        .unwrap();

    {
        let conn = brain.db().connect().unwrap();
        let remaining_sym_embs: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM embeddings WHERE target_kind = 'symbol'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            remaining_sym_embs, 0,
            "stale symbol embeddings must be removed on file update and deletion"
        );
    }
}

#[test]
fn repo_doc_slug_sanitization_collision_safety_and_code_ref_filter() {
    use crate::code::extract::{is_likely_code_ref, make_repo_doc_slug};
    use crate::text::normalize_slug;

    let s_dash = make_repo_doc_slug("my-repo", "docs/foo-bar.md");
    let s_space = make_repo_doc_slug("my-repo", "docs/foo bar.md");
    assert_ne!(s_dash, s_space, "normalized non-slug chars must get a hash suffix to avoid collisions");
    assert!(normalize_slug(&s_dash).is_ok());
    assert!(normalize_slug(&s_space).is_ok());

    for tricky in [
        "docs/.hidden./a..b.md",
        "docs/CON.md",
        "docs/aux/NUL.MD",
        "docs/trailing..md",
        "docs/weird!@#$%^&().md",
    ] {
        let slug = make_repo_doc_slug("my-repo", tricky);
        assert!(
            normalize_slug(&slug).is_ok(),
            "slug `{slug}` from `{tricky}` must pass normalize_slug"
        );
    }

    let long_a = format!("docs/{}/guide_a.md", "segment-long-name/".repeat(12));
    let long_b = format!("docs/{}/guide_b.md", "segment-long-name/".repeat(12));
    let slug_a = make_repo_doc_slug("my-repo", &long_a);
    let slug_b = make_repo_doc_slug("my-repo", &long_b);
    assert!(slug_a.len() <= 160);
    assert!(slug_b.len() <= 160);
    assert_ne!(slug_a, slug_b, "truncated long paths must remain distinct via hash suffix");
    assert!(normalize_slug(&slug_a).is_ok());
    assert!(normalize_slug(&slug_b).is_ok());

    // Common filenames must be excluded from `is_likely_code_ref`
    for filename in [
        "README.md",
        "Cargo.toml",
        "package.json",
        "AuthService.ts",
        "config.yaml",
        "schema.sql",
    ] {
        assert!(
            !is_likely_code_ref(filename),
            "filename `{filename}` should not be treated as a code_ref"
        );
    }
    for sym in ["verify_token", "AuthService::verify", "AuthService.verify", "handleAuth"] {
        assert!(is_likely_code_ref(sym), "symbol `{sym}` should be recognized as code_ref");
    }
}

#[test]
fn duplicate_call_sites_bfs_and_dense_diamond_flow_cap() {
    let (_home, brain) = open_test_brain();
    let repo = TempDir::new().unwrap();

    // 1. One hot caller invokes `target_fn` 40 times + 5 distinct callers + outer caller
    let mut dup_src = String::from("pub fn target_fn() {}\n");
    dup_src.push_str("pub fn hot_caller() {\n");
    for _ in 0..40 {
        dup_src.push_str("    target_fn();\n");
    }
    dup_src.push_str("}\n");
    dup_src.push_str("pub fn outer_caller() { hot_caller(); }\n");
    for i in 0..5 {
        dup_src.push_str(&format!("pub fn caller_{i}() {{ target_fn(); }}\n"));
    }
    write_fixture(repo.path(), "src/dups.rs", &dup_src);

    // 2. Dense 5-layer diamond graph (4 nodes per layer -> 4^4 = 256 shortest paths)
    let mut dense = String::from("pub fn flow_start() {\n");
    for j in 0..4 {
        dense.push_str(&format!("    l1_{j}();\n"));
    }
    dense.push_str("}\n");
    for layer in 1..=4 {
        for i in 0..4 {
            dense.push_str(&format!("pub fn l{layer}_{i}() {{\n"));
            if layer < 4 {
                for j in 0..4 {
                    dense.push_str(&format!("    l{}_{j}();\n", layer + 1));
                }
            } else {
                dense.push_str("    flow_end();\n");
            }
            dense.push_str("}\n");
        }
    }
    dense.push_str("pub fn flow_end() {}\n");
    write_fixture(repo.path(), "src/dense.rs", &dense);

    brain
        .index_repo(IndexRepoParams {
            path: repo.path().to_string_lossy().to_string(),
            name: Some("graph-stress".into()),
            full: false,
        })
        .unwrap();

    let callers = brain
        .code_callers(CodeGraphParams {
            symbol: "target_fn".into(),
            source: Some("graph-stress".into()),
            depth: Some(3),
            limit: None,
        })
        .unwrap();
    let names: Vec<&str> = callers.nodes.iter().map(|n| n.name.as_str()).collect();
    assert_eq!(names.len(), 7, "expected hot_caller + 5 callers + outer_caller, got {names:?}");
    assert!(names.contains(&"outer_caller"));

    let flow = brain
        .code_flow(CodeFlowParams {
            from: "flow_start".into(),
            to: "flow_end".into(),
            source: Some("graph-stress".into()),
            max_depth: Some(8),
        })
        .unwrap();
    assert_eq!(flow.paths.len(), 5, "bounded at max 5 shortest paths");
    for p in &flow.paths {
        assert_eq!(p.len(), 6);
        assert_eq!(p.first().unwrap().name, "flow_start");
        assert_eq!(p.last().unwrap().name, "flow_end");
    }
}

#[test]
fn like_escaping_dotted_symbols_fact_isolation_fts_cap_and_empty_impl() {
    use crate::code::query::build_safe_fts5_query;

    let (_home, brain) = open_test_brain();
    let repo_a = TempDir::new().unwrap();
    let repo_b = TempDir::new().unwrap();

    write_fixture(
        repo_a.path(),
        "src/auth.rs",
        r#"
pub struct AuthService;
impl AuthService {
    pub fn verify(&self) -> bool { true }
}
pub fn foo_bar() {}
pub fn fooXbar() {}

pub mod outer_mod {
    impl {}
    pub fn inside_outer() {}
}
"#,
    );
    write_fixture(repo_b.path(), "src/other.rs", "pub fn foo_bar() {}\n");

    // Seed vault page with dotted `AuthService.verify`, facts across vault / repo-b / fooXbar
    let now = now_unix();
    brain
        .index_repo(IndexRepoParams {
            path: repo_a.path().to_string_lossy().to_string(),
            name: Some("repo-a".into()),
            full: false,
        })
        .unwrap();
    brain
        .index_repo(IndexRepoParams {
            path: repo_b.path().to_string_lossy().to_string(),
            name: Some("repo-b".into()),
            full: false,
        })
        .unwrap();

    brain
        .db()
        .with_write_tx(|tx| {
            let vault_id = Db::resolve_source_id(tx, crate::db::VAULT_SOURCE_NAME)?.unwrap();
            let repo_b_id = Db::resolve_source_id(tx, "repo-b")?.unwrap();
            tx.execute(
                "INSERT INTO pages(slug, source_id, title, kind, summary, updated_at)
                 VALUES ('notes/dotted', ?1, 'Dotted Ref', 'note', '', ?2)",
                params![vault_id, now],
            )?;
            let pid = tx.last_insert_rowid();
            tx.execute(
                "INSERT INTO links(src_page_id, dst_slug, dst_page_id, dst_symbol, dst_symbol_id, kind, context)
                 VALUES (?1, NULL, NULL, 'AuthService.verify', NULL, 'code_ref', 'calls AuthService.verify')",
                params![pid],
            )?;
            // Global vault fact about `foo_bar` -> SHOULD appear for `repo-a`
            tx.execute(
                "INSERT INTO facts(source_id, page_id, subject, predicate, object, rationale, confidence, status, created_at, updated_at, last_accessed_at)
                 VALUES (?1, NULL, 'foo_bar', 'note', 'global vault rule', '', 0.9, 'active', ?2, ?2, ?2)",
                params![vault_id, now],
            )?;
            // Vault fact about `fooXbar` -> must NOT match `foo_bar` (LIKE `_` must be escaped!)
            tx.execute(
                "INSERT INTO facts(source_id, page_id, subject, predicate, object, rationale, confidence, status, created_at, updated_at, last_accessed_at)
                 VALUES (?1, NULL, 'fooXbar', 'note', 'wildcard decoy', '', 0.9, 'active', ?2, ?2, ?2)",
                params![vault_id, now],
            )?;
            // Fact scoped to `repo-b` (and another placeholder vault-kind source `other-proj`) -> must NOT leak into `repo-a`!
            tx.execute(
                "INSERT INTO facts(source_id, page_id, subject, predicate, object, rationale, confidence, status, created_at, updated_at, last_accessed_at)
                 VALUES (?1, NULL, 'foo_bar', 'note', 'repo-b private fact', '', 0.9, 'active', ?2, ?2, ?2)",
                params![repo_b_id, now],
            )?;
            let placeholder_id =
                Db::ensure_named_source(tx, "other-proj", SourceKind::Vault, "/tmp/other")?;
            tx.execute(
                "INSERT INTO facts(source_id, page_id, subject, predicate, object, rationale, confidence, status, created_at, updated_at, last_accessed_at)
                 VALUES (?1, NULL, 'foo_bar', 'note', 'other-proj leaked fact', '', 0.9, 'active', ?2, ?2, ?2)",
                params![placeholder_id, now],
            )?;
            Ok(())
        })
        .unwrap();

    // Backfill dotted `AuthService.verify` link
    let repo_a_id = {
        let conn = brain.db().connect().unwrap();
        Db::resolve_source_id(&conn, "repo-a").unwrap().unwrap()
    };
    crate::code::indexer::backfill_link_symbols(brain.db(), repo_a_id).unwrap();

    // Dotted `code_def("AuthService.verify")` resolves cleanly & includes the linked vault page!
    let dotted_def = brain
        .code_def(CodeSymbolParams {
            symbol: "AuthService.verify".into(),
            source: Some("repo-a".into()),
            limit: None,
        })
        .unwrap();
    assert_eq!(dotted_def.definitions.len(), 1);
    assert_eq!(
        dotted_def.definitions[0].qualified_name,
        "src/auth.rs::AuthService::verify"
    );
    assert!(
        dotted_def
            .linked_pages
            .iter()
            .any(|p| p.src_slug == "notes/dotted")
    );

    // Empty `impl {}` inside `mod outer_mod` did NOT pop `outer_mod` from `container_stack`!
    let inner = brain
        .code_def(CodeSymbolParams {
            symbol: "inside_outer".into(),
            source: Some("repo-a".into()),
            limit: None,
        })
        .unwrap();
    assert_eq!(
        inner.definitions[0].qualified_name,
        "src/auth.rs::outer_mod::inside_outer"
    );

    // `code_def("foo_bar", source: "repo-a")`: ONLY global `vault` fact for `foo_bar`,
    // NO wildcard `fooXbar` match, NO `repo-b` or `other-proj` leakage!
    let fb = brain
        .code_def(CodeSymbolParams {
            symbol: "foo_bar".into(),
            source: Some("repo-a".into()),
            limit: None,
        })
        .unwrap();
    let fact_objs: Vec<&str> = fb.linked_facts.iter().map(|f| f.object.as_str()).collect();
    assert_eq!(fact_objs, vec!["global vault rule"]);

    // FTS5 token cap at 24 tokens
    let many_words = (0..50).map(|i| format!("tok{i}")).collect::<Vec<_>>().join(" ");
    let fts_q = build_safe_fts5_query(&many_words).unwrap();
    assert_eq!(fts_q.split(" AND ").count(), 24);
}

#[test]
fn ensure_fresh_tracks_committed_head_changes_and_survives_missing_repo() {
    let (_home, brain) = open_test_brain();
    let repo = TempDir::new().unwrap();

    let run_git = |args: &[&str]| {
        let status = Command::new("git")
            .arg("-C")
            .arg(repo.path())
            .args(args)
            .env("GIT_AUTHOR_NAME", "Test")
            .env("GIT_AUTHOR_EMAIL", "test@example.com")
            .env("GIT_COMMITTER_NAME", "Test")
            .env("GIT_COMMITTER_EMAIL", "test@example.com")
            .status()
            .expect("git must be installed");
        assert!(status.success(), "git {args:?} failed");
    };

    run_git(&["init", "-q"]);
    write_fixture(repo.path(), "src/lib.rs", "pub fn v1_fn() {}\n");
    run_git(&["add", "."]);
    run_git(&["commit", "-q", "-m", "v1"]);

    brain
        .index_repo(IndexRepoParams {
            path: repo.path().to_string_lossy().to_string(),
            name: Some("head-track".into()),
            full: false,
        })
        .unwrap();

    // Make an empty commit -> HEAD changes without dirty files!
    run_git(&["commit", "-q", "--allow-empty", "-m", "empty"]);
    let fresh_map: Mutex<HashMap<i64, Instant>> = Mutex::new(HashMap::new());
    crate::code::ensure_fresh(brain.db(), Some("head-track"), &fresh_map).unwrap();

    let expected_head = crate::code::indexer::git_head_commit(repo.path()).unwrap();
    let stored_head: String = {
        let conn = brain.db().connect().unwrap();
        conn.query_row(
            "SELECT head_commit FROM sources WHERE name = 'head-track'",
            [],
            |r| r.get(0),
        )
        .unwrap()
    };
    assert_eq!(stored_head, expected_head, "head_commit must update on empty commit too");

    // Make a real committed edit -> ensure_fresh catches it via git diff between HEADs
    thread::sleep(Duration::from_millis(20));
    write_fixture(
        repo.path(),
        "src/lib.rs",
        "pub fn v1_fn() {}\npub fn v2_committed_fn() {}\n",
    );
    run_git(&["add", "."]);
    run_git(&["commit", "-q", "-m", "v2"]);

    let fresh_map2: Mutex<HashMap<i64, Instant>> = Mutex::new(HashMap::new());
    crate::code::ensure_fresh(brain.db(), Some("head-track"), &fresh_map2).unwrap();
    let def = crate::code::code_def(
        brain.db(),
        CodeSymbolParams {
            symbol: "v2_committed_fn".into(),
            source: Some("head-track".into()),
            limit: None,
        },
    )
    .unwrap();
    assert_eq!(def.definitions.len(), 1);

    // Dropping the repo directory must NOT make `code_def` fail during `ensure_fresh`
    drop(repo);
    let fresh_map3: Mutex<HashMap<i64, Instant>> = Mutex::new(HashMap::new());
    crate::code::ensure_fresh(brain.db(), Some("head-track"), &fresh_map3).unwrap();
    let def_still = crate::code::code_def(
        brain.db(),
        CodeSymbolParams {
            symbol: "v2_committed_fn".into(),
            source: Some("head-track".into()),
            limit: None,
        },
    )
    .unwrap();
    assert_eq!(def_still.definitions.len(), 1);
}
