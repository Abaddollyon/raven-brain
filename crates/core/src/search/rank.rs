use std::collections::HashMap;
use std::hash::Hash;

/// Reciprocal Rank Fusion smoothing constant (`k = 60`).
pub const RRF_K: f64 = 60.0;

/// Maximum bounded boost from graph link/symbol proximity.
pub const MAX_GRAPH_BOOST: f64 = 0.15;

/// Maximum bounded boost from smooth 90-day recency decay.
pub const MAX_RECENCY_BOOST: f64 = 0.10;

/// Recency decay half-window constant (90 days).
pub const RECENCY_TAU_DAYS: f64 = 90.0;

/// Decision page priority boost.
pub const DECISION_BOOST: f64 = 0.08;

/// Active fact priority boost (scaled by confidence in `[0.0, 1.0]`).
pub const ACTIVE_FACT_BOOST: f64 = 0.05;

/// Exported code symbol priority boost.
pub const EXPORTED_SYMBOL_BOOST: f64 = 0.03;

/// Compute raw Reciprocal Rank Fusion score across one or two ranked lists (`k = 60`).
/// Ranks are 1-based (`1` = best).
pub fn rrf_score(lex_rank: Option<usize>, vec_rank: Option<usize>) -> f64 {
    let mut sum = 0.0;
    if let Some(r) = lex_rank {
        sum += 1.0 / (RRF_K + r.max(1) as f64);
    }
    if let Some(r) = vec_rank {
        sum += 1.0 / (RRF_K + r.max(1) as f64);
    }
    sum
}

/// Normalize RRF score into `(0.0, 1.0]` so bounded Stage 3 boosts (`+0..0.15`, `+0..0.10`)
/// are properly calibrated relative to retrieval rank in both lexical and hybrid modes.
pub fn normalized_rrf(lex_rank: Option<usize>, vec_rank: Option<usize>, hybrid: bool) -> f64 {
    let raw = rrf_score(lex_rank, vec_rank);
    let max_possible = if hybrid {
        2.0 / (RRF_K + 1.0)
    } else {
        1.0 / (RRF_K + 1.0)
    };
    (raw / max_possible).clamp(0.0, 1.0)
}

/// Fuse two ranked lists of keys using Reciprocal Rank Fusion (`k = 60`).
/// Returns `(key, raw_rrf_score)` sorted descending by score.
pub fn rrf_fuse<K: Eq + Hash + Clone>(lexical: &[K], vector: &[K]) -> Vec<(K, f64)> {
    let mut scores: HashMap<K, f64> = HashMap::new();
    for (idx, key) in lexical.iter().enumerate() {
        let contrib = 1.0 / (RRF_K + (idx + 1) as f64);
        *scores.entry(key.clone()).or_insert(0.0) += contrib;
    }
    for (idx, key) in vector.iter().enumerate() {
        let contrib = 1.0 / (RRF_K + (idx + 1) as f64);
        *scores.entry(key.clone()).or_insert(0.0) += contrib;
    }
    let mut out: Vec<(K, f64)> = scores.into_iter().collect();
    out.sort_by(|a, b| b.1.total_cmp(&a.1));
    out
}

/// Bounded graph proximity boost in `[0.0, 0.15]` using smooth saturation `0.15 * d / (d + 4.0)`.
pub fn graph_proximity_boost(weighted_degree: f64) -> f64 {
    if weighted_degree <= 0.0 || !weighted_degree.is_finite() {
        return 0.0;
    }
    (MAX_GRAPH_BOOST * (weighted_degree / (weighted_degree + 4.0))).clamp(0.0, MAX_GRAPH_BOOST)
}

/// Smooth 90-day exponential recency decay boost in `[0.0, 0.10]`.
pub fn recency_boost(updated_at: i64, now: i64) -> f64 {
    if updated_at <= 0 {
        return 0.0;
    }
    let age_secs = (now - updated_at).max(0) as f64;
    let age_days = age_secs / 86_400.0;
    (MAX_RECENCY_BOOST * (-age_days / RECENCY_TAU_DAYS).exp()).clamp(0.0, MAX_RECENCY_BOOST)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rrf_fusion_prioritizes_items_ranked_high_in_both_lists() {
        let lex = vec!["doc_a", "doc_b", "doc_c"];
        let vec_list = vec!["doc_b", "doc_d", "doc_a"];
        let fused = rrf_fuse(&lex, &vec_list);

        // doc_b is rank 2 + rank 1 => 1/62 + 1/61
        // doc_a is rank 1 + rank 3 => 1/61 + 1/63
        assert_eq!(fused[0].0, "doc_b");
        assert_eq!(fused[1].0, "doc_a");
        assert!((fused[0].1 - (1.0 / 62.0 + 1.0 / 61.0)).abs() < 1e-12);
        assert!((fused[1].1 - (1.0 / 61.0 + 1.0 / 63.0)).abs() < 1e-12);
    }

    #[test]
    fn boosts_stay_strictly_within_spec_bounds() {
        assert_eq!(graph_proximity_boost(0.0), 0.0);
        assert!(graph_proximity_boost(1.0) > 0.0);
        assert!(graph_proximity_boost(10_000.0) <= MAX_GRAPH_BOOST);

        let now = 1_800_000_000_i64;
        assert!((recency_boost(now, now) - MAX_RECENCY_BOOST).abs() < 1e-12);
        let at_90d = recency_boost(now - 90 * 86_400, now);
        assert!((at_90d - MAX_RECENCY_BOOST / std::f64::consts::E).abs() < 1e-9);
        assert!(recency_boost(now - 1000 * 86_400, now) >= 0.0);
        assert_eq!(recency_boost(0, now), 0.0);
    }
}
