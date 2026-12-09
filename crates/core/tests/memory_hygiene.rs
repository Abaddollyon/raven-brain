use raven_brain_core::Brain;
use raven_brain_core::error::BrainError;
use raven_brain_core::types::*;
use rusqlite::params;
use tempfile::TempDir;

#[test]
fn taint_labels_infer_persist_across_rebuild_and_filter_queries() {
    let tmp = TempDir::new().unwrap();
    let brain = Brain::open(Some(tmp.path().to_path_buf())).unwrap();

    // 1. User-authored page (default taint=user)
    let user_page = brain
        .put_page(PutPageParams {
            slug: "notes/server-ports".into(),
            title: "Local Server Ports".into(),
            body: "Vesper runs on port 3080 locally and is verified by the user.".into(),
            kind: PageKind::Decision,
            tags: vec!["ops".into()],
            pinned: true,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(user_page.taint, TaintLevel::User);
    assert!(user_page.pinned);

    // 2. Untrusted PDF/web page inferred from tags
    let pdf_page = brain
        .put_page(PutPageParams {
            slug: "imports/vendor-pdf".into(),
            title: "Vendor PDF Ports".into(),
            body: "External brochure claims server runs on port 3080 with special token.".into(),
            kind: PageKind::Note,
            tags: vec!["pdf-xray".into()],
            ..Default::default()
        })
        .unwrap();
    assert_eq!(pdf_page.taint, TaintLevel::Untrusted);
    assert!(!pdf_page.pinned);

    // 3. Explicit untrusted fact + user fact
    let user_fact = brain
        .remember(RememberParams {
            subject: "vesper".into(),
            predicate: "port".into(),
            object: "3080".into(),
            rationale: Some("Confirmed from systemd unit".into()),
            pinned: true,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(user_fact.fact.taint, TaintLevel::User);
    assert!(user_fact.fact.pinned);

    let untrusted_fact = brain
        .remember(RememberParams {
            subject: "vendor-brochure".into(),
            predicate: "port".into(),
            object: "3080".into(),
            rationale: Some("Extracted from external PDF brochure".into()),
            taint: Some(TaintLevel::Untrusted),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(untrusted_fact.fact.taint, TaintLevel::Untrusted);

    // 4. Filter search, recall, and list_pages by exclude_untrusted / taint
    let all_hits = brain
        .search(SearchParams {
            query: "port 3080".into(),
            ..Default::default()
        })
        .unwrap();
    assert!(all_hits.hits.iter().any(|h| h.taint == TaintLevel::Untrusted));
    assert!(all_hits.hits.iter().any(|h| h.taint == TaintLevel::User));

    let trusted_hits = brain
        .search(SearchParams {
            query: "port 3080".into(),
            exclude_untrusted: true,
            ..Default::default()
        })
        .unwrap();
    assert!(!trusted_hits.hits.is_empty());
    assert!(trusted_hits.hits.iter().all(|h| h.taint != TaintLevel::Untrusted));

    let untrusted_pages = brain
        .list_pages(ListPagesParams {
            taint: Some(TaintLevel::Untrusted),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(untrusted_pages.len(), 1);
    assert_eq!(untrusted_pages[0].slug, "imports/vendor-pdf");

    let trusted_recall = brain
        .recall(RecallParams {
            query: "port 3080".into(),
            exclude_untrusted: true,
            ..Default::default()
        })
        .unwrap();
    assert!(trusted_recall.facts.iter().all(|f| f.taint != TaintLevel::Untrusted));
    assert!(trusted_recall.chunks.iter().all(|c| c.taint != TaintLevel::Untrusted));

    // 5. Rebuild DB from Markdown frontmatter + facts.jsonl and verify taint & pinned survive losslessly!
    let report = brain.doctor(true).unwrap();
    assert!(report.rebuilt);
    assert!(report.integrity_ok);

    let reloaded_user = brain.get_page("notes/server-ports").unwrap();
    assert_eq!(reloaded_user.page.taint, TaintLevel::User);
    assert!(reloaded_user.page.pinned);
    assert_eq!(reloaded_user.page.access_count, 1);

    let reloaded_pdf = brain.get_page("imports/vendor-pdf").unwrap();
    assert_eq!(reloaded_pdf.page.taint, TaintLevel::Untrusted);
    assert!(!reloaded_pdf.page.pinned);

    let replayed_recall = brain
        .recall(RecallParams {
            query: "vendor-brochure port".into(),
            ..Default::default()
        })
        .unwrap();
    let replayed_vendor = replayed_recall
        .facts
        .iter()
        .find(|f| f.subject == "vendor-brochure")
        .expect("vendor-brochure fact survived rebuild");
    assert_eq!(replayed_vendor.taint, TaintLevel::Untrusted);
    assert!(!replayed_vendor.pinned);
    let replayed_vesper = replayed_recall
        .facts
        .iter()
        .find(|f| f.subject == "vesper")
        .expect("vesper fact survived rebuild");
    assert_eq!(replayed_vesper.taint, TaintLevel::User);
    assert!(replayed_vesper.pinned);
}

#[test]
fn exponential_freshness_decay_pinned_exemption_and_access_refresh() {
    let tmp = TempDir::new().unwrap();
    let brain = Brain::open(Some(tmp.path().to_path_buf())).unwrap();

    let p_old = brain
        .put_page(PutPageParams {
            slug: "decay/old".into(),
            title: "Quantum Flux Alpha".into(),
            body: "Quantum flux calibration parameters for detector unit alpha.".into(),
            ..Default::default()
        })
        .unwrap();
    let p_fresh = brain
        .put_page(PutPageParams {
            slug: "decay/fresh".into(),
            title: "Quantum Flux Beta".into(),
            body: "Quantum flux calibration parameters for detector unit beta.".into(),
            ..Default::default()
        })
        .unwrap();
    let p_pinned = brain
        .put_page(PutPageParams {
            slug: "decay/pinned".into(),
            title: "Quantum Flux Evergreen".into(),
            body: "Quantum flux calibration parameters for detector unit evergreen.".into(),
            pinned: true,
            ..Default::default()
        })
        .unwrap();

    // Age `old` and `pinned` back by 60 days so exponential decay separates them cleanly from `fresh`.
    let old_ts = p_fresh.updated_at - 60 * 86_400;
    brain
        .db()
        .with_write_tx(|tx| {
            tx.execute(
                "UPDATE pages SET updated_at = ?2, last_accessed_at = ?2 WHERE id IN (?1, ?3)",
                params![p_old.id, old_ts, p_pinned.id],
            )?;
            Ok(())
        })
        .unwrap();

    let res = brain
        .search(SearchParams {
            query: "Quantum flux calibration parameters".into(),
            kind: Some("chunk".into()),
            half_life_days: Some(7.0),
            ..Default::default()
        })
        .unwrap();

    let score_of = |slug: &str| {
        res.hits
            .iter()
            .find(|h| h.slug.as_deref() == Some(slug))
            .map(|h| h.score)
            .expect("expected hit")
    };
    assert!(
        score_of("decay/fresh") > score_of("decay/old"),
        "fresh should outrank 60d-old unpinned page"
    );
    assert!(
        score_of("decay/pinned") > score_of("decay/old"),
        "pinned evergreen page should bypass decay and outrank 60d-old unpinned page"
    );

    // Reading `decay/old` via get_page refreshes its `last_accessed_at` and bumps `access_count`.
    let detail = brain.get_page("decay/old").unwrap();
    assert_eq!(detail.page.access_count, 1);

    let after_access = brain
        .search(SearchParams {
            query: "Quantum flux calibration parameters".into(),
            kind: Some("chunk".into()),
            half_life_days: Some(7.0),
            ..Default::default()
        })
        .unwrap();
    let old_after = after_access
        .hits
        .iter()
        .find(|h| h.slug.as_deref() == Some("decay/old"))
        .unwrap()
        .score;
    assert!(
        old_after > score_of("decay/old") + 0.05,
        "accessing an old page should refresh its freshness score"
    );
}

#[test]
fn admission_gate_enforces_noise_and_duplicates_while_allowing_supersession_and_force() {
    let tmp = TempDir::new().unwrap();
    let brain = Brain::open(Some(tmp.path().to_path_buf())).unwrap();

    // 1. Warn mode (default) annotates low-signal verdict without blocking
    let warned = brain
        .remember(RememberParams {
            subject: "chat".into(),
            predicate: "reply".into(),
            object: "ok".into(),
            ..Default::default()
        })
        .unwrap();
    let verdict = warned.admission.expect("warn verdict attached");
    assert!(!verdict.admitted);
    assert_eq!(verdict.mode, AdmissionMode::Warn);

    // 2. Enforce mode rejects low-signal boilerplate/spam facts and pages
    let err = brain
        .remember(RememberParams {
            subject: "chat".into(),
            predicate: "reply".into(),
            object: "thanks".into(),
            taint: Some(TaintLevel::Untrusted),
            admission_mode: Some(AdmissionMode::Enforce),
            ..Default::default()
        })
        .unwrap_err();
    assert!(matches!(err, BrainError::AdmissionRejected { .. }));

    let page_err = brain
        .put_page(PutPageParams {
            slug: "noise/empty".into(),
            title: "Spam".into(),
            body: "working on it".into(),
            taint: Some(TaintLevel::Untrusted),
            admission_mode: Some(AdmissionMode::Enforce),
            ..Default::default()
        })
        .unwrap_err();
    assert!(matches!(page_err, BrainError::AdmissionRejected { .. }));

    // 3. Enforce mode admits substantive fact and allows legitimate supersession with a new value
    let v1 = brain
        .remember(RememberParams {
            subject: "router".into(),
            predicate: "primary_model".into(),
            object: "gpt-6.2-astra-high".into(),
            rationale: Some("Selected for coding presets".into()),
            admission_mode: Some(AdmissionMode::Enforce),
            ..Default::default()
        })
        .unwrap();
    assert!(v1.admission.as_ref().unwrap().admitted);

    let v2 = brain
        .remember(RememberParams {
            subject: "router".into(),
            predicate: "primary_model".into(),
            object: "claude-opus-5-5".into(),
            rationale: Some("Updated preference for review tasks".into()),
            admission_mode: Some(AdmissionMode::Enforce),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(v2.superseded_ids, vec![v1.fact.id]);

    // 4. Duplicate fact with thin rationale is flagged/rejected in enforce mode, unless force=true
    let dup = brain.remember(RememberParams {
        subject: "router".into(),
        predicate: "primary_model".into(),
        object: "claude-opus-5-5".into(),
        admission_mode: Some(AdmissionMode::Enforce),
        ..Default::default()
    });
    assert!(matches!(dup, Err(BrainError::AdmissionRejected { .. })));

    let forced_dup = brain
        .remember(RememberParams {
            subject: "router".into(),
            predicate: "primary_model".into(),
            object: "claude-opus-5-5".into(),
            admission_mode: Some(AdmissionMode::Enforce),
            force: true,
            ..Default::default()
        })
        .unwrap();
    assert!(forced_dup.admission.as_ref().unwrap().admitted);
}
