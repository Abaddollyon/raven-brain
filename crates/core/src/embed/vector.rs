/// Encode an `f32` slice into little-endian raw bytes for SQLite BLOB storage.
pub fn encode_f32_le(vec: &[f32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(vec.len() * 4);
    for &v in vec {
        out.extend_from_slice(&v.to_le_bytes());
    }
    out
}

/// Decode a little-endian `f32` BLOB back into `Vec<f32>`.
pub fn decode_f32_le(blob: &[u8]) -> Option<Vec<f32>> {
    let (chunks, rem) = blob.as_chunks::<4>();
    if !rem.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(chunks.len());
    for &chunk in chunks {
        out.push(f32::from_le_bytes(chunk));
    }
    Some(out)
}

/// Symmetric per-vector `i8` quantization (`v ≈ scale * q`, `q ∈ [-127, 127]`).
/// Returns `(raw_bytes, scale)`.
pub fn encode_i8_quantized(vec: &[f32]) -> (Vec<u8>, f64) {
    let max_abs = vec
        .iter()
        .copied()
        .filter(|v| v.is_finite())
        .fold(0.0_f32, |acc, v| acc.max(v.abs()));
    if max_abs == 0.0 {
        return (vec![0u8; vec.len()], 1.0);
    }
    let scale = (max_abs as f64) / 127.0;
    let inv_scale = 1.0 / scale;
    let mut out = Vec::with_capacity(vec.len());
    for &v in vec {
        let q = if v.is_finite() {
            ((v as f64) * inv_scale).round().clamp(-127.0, 127.0) as i8
        } else {
            0i8
        };
        out.push(q as u8);
    }
    (out, scale)
}

/// Dequantize an `i8` BLOB using `scale`.
pub fn decode_i8_quantized(blob: &[u8], scale: f64) -> Vec<f32> {
    blob.iter()
        .map(|&b| ((b as i8) as f64 * scale) as f32)
        .collect()
}

/// Compute L2 norm of an `f32` vector with 8-wide unrolling for auto-vectorization.
pub fn l2_norm(v: &[f32]) -> f32 {
    let mut acc = [0.0_f32; 8];
    let (chunks, rem) = v.as_chunks::<8>();
    for c in chunks {
        acc[0] += c[0] * c[0];
        acc[1] += c[1] * c[1];
        acc[2] += c[2] * c[2];
        acc[3] += c[3] * c[3];
        acc[4] += c[4] * c[4];
        acc[5] += c[5] * c[5];
        acc[6] += c[6] * c[6];
        acc[7] += c[7] * c[7];
    }
    let mut sum = (acc[0] + acc[1]) + (acc[2] + acc[3]) + (acc[4] + acc[5]) + (acc[6] + acc[7]);
    for &x in rem {
        sum += x * x;
    }
    sum.sqrt()
}

/// SIMD-friendly 8-wide unrolled cosine similarity `dot(a, b) / (||a|| * ||b||)`.
pub fn cosine_f32(a: &[f32], b: &[f32]) -> f32 {
    if a.len() != b.len() || a.is_empty() {
        return 0.0;
    }
    let mut dot = [0.0_f32; 8];
    let mut na = [0.0_f32; 8];
    let mut nb = [0.0_f32; 8];

    let (chunks_a, rem_a) = a.as_chunks::<8>();
    let (chunks_b, rem_b) = b.as_chunks::<8>();

    for (ca, cb) in chunks_a.iter().zip(chunks_b.iter()) {
        for i in 0..8 {
            let va = ca[i];
            let vb = cb[i];
            dot[i] += va * vb;
            na[i] += va * va;
            nb[i] += vb * vb;
        }
    }

    let mut dot_sum =
        (dot[0] + dot[1]) + (dot[2] + dot[3]) + (dot[4] + dot[5]) + (dot[6] + dot[7]);
    let mut na_sum = (na[0] + na[1]) + (na[2] + na[3]) + (na[4] + na[5]) + (na[6] + na[7]);
    let mut nb_sum = (nb[0] + nb[1]) + (nb[2] + nb[3]) + (nb[4] + nb[5]) + (nb[6] + nb[7]);

    for (&va, &vb) in rem_a.iter().zip(rem_b.iter()) {
        dot_sum += va * vb;
        na_sum += va * va;
        nb_sum += vb * vb;
    }

    let denom = na_sum.sqrt() * nb_sum.sqrt();
    if denom == 0.0 || !denom.is_finite() {
        0.0
    } else {
        (dot_sum / denom).clamp(-1.0, 1.0)
    }
}

/// Zero-allocation cosine similarity between a query vector (with precomputed `query_norm`)
/// and a raw little-endian `f32` BLOB.
pub fn cosine_f32_with_blob_f32(query: &[f32], query_norm: f32, blob: &[u8]) -> f32 {
    if query.is_empty() || query_norm == 0.0 || blob.len() != query.len() * 4 {
        return 0.0;
    }

    let mut dot = [0.0_f32; 8];
    let mut nb = [0.0_f32; 8];

    let (q_chunks, q_rem) = query.as_chunks::<8>();
    let (b_chunks, b_rem) = blob.as_chunks::<32>();

    for (qc, bc) in q_chunks.iter().zip(b_chunks.iter()) {
        for i in 0..8 {
            let off = i * 4;
            let vb = f32::from_le_bytes([bc[off], bc[off + 1], bc[off + 2], bc[off + 3]]);
            dot[i] += qc[i] * vb;
            nb[i] += vb * vb;
        }
    }

    let mut dot_sum =
        (dot[0] + dot[1]) + (dot[2] + dot[3]) + (dot[4] + dot[5]) + (dot[6] + dot[7]);
    let mut nb_sum = (nb[0] + nb[1]) + (nb[2] + nb[3]) + (nb[4] + nb[5]) + (nb[6] + nb[7]);

    let (b_rem_f32, _) = b_rem.as_chunks::<4>();
    for (&vq, &bc) in q_rem.iter().zip(b_rem_f32.iter()) {
        let vb = f32::from_le_bytes(bc);
        dot_sum += vq * vb;
        nb_sum += vb * vb;
    }

    let denom = query_norm * nb_sum.sqrt();
    if denom == 0.0 || !denom.is_finite() {
        0.0
    } else {
        (dot_sum / denom).clamp(-1.0, 1.0)
    }
}

/// Zero-allocation cosine similarity between a query vector (with precomputed `query_norm`)
/// and a symmetrically quantized `i8` BLOB (scale cancels out in cosine similarity).
pub fn cosine_f32_with_blob_i8(query: &[f32], query_norm: f32, blob: &[u8]) -> f32 {
    if query.is_empty() || query_norm == 0.0 || blob.len() != query.len() {
        return 0.0;
    }

    let mut dot = [0.0_f32; 8];
    let mut nb = [0.0_f32; 8];

    let (q_chunks, q_rem) = query.as_chunks::<8>();
    let (b_chunks, b_rem) = blob.as_chunks::<8>();

    for (qc, bc) in q_chunks.iter().zip(b_chunks.iter()) {
        for i in 0..8 {
            let vb = (bc[i] as i8) as f32;
            dot[i] += qc[i] * vb;
            nb[i] += vb * vb;
        }
    }

    let mut dot_sum =
        (dot[0] + dot[1]) + (dot[2] + dot[3]) + (dot[4] + dot[5]) + (dot[6] + dot[7]);
    let mut nb_sum = (nb[0] + nb[1]) + (nb[2] + nb[3]) + (nb[4] + nb[5]) + (nb[6] + nb[7]);

    for (&vq, &b) in q_rem.iter().zip(b_rem.iter()) {
        let vb = (b as i8) as f32;
        dot_sum += vq * vb;
        nb_sum += vb * vb;
    }

    let denom = query_norm * nb_sum.sqrt();
    if denom == 0.0 || !denom.is_finite() {
        0.0
    } else {
        (dot_sum / denom).clamp(-1.0, 1.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cosine_f64_reference(a: &[f32], b: &[f32]) -> f64 {
        let mut dot = 0.0_f64;
        let mut na = 0.0_f64;
        let mut nb = 0.0_f64;
        for (&x, &y) in a.iter().zip(b.iter()) {
            let xf = x as f64;
            let yf = y as f64;
            dot += xf * yf;
            na += xf * xf;
            nb += yf * yf;
        }
        dot / (na.sqrt() * nb.sqrt())
    }

    #[test]
    fn f32_and_i8_cosine_match_f64_reference_accurately() {
        // Non-multiple-of-8 length (389 dims) exercises both unrolled 8-wide and remainder loops.
        let a: Vec<f32> = (0..389)
            .map(|i| ((i as f32 * 0.13).sin()) + 0.25 * ((i as f32 * 0.07).cos()))
            .collect();
        let b: Vec<f32> = (0..389)
            .map(|i| ((i as f32 * 0.13 + 0.4).sin()) - 0.15 * ((i as f32 * 0.05).cos()))
            .collect();

        let ref_cos = cosine_f64_reference(&a, &b);

        let fast_cos = cosine_f32(&a, &b) as f64;
        assert!(
            (fast_cos - ref_cos).abs() < 1e-5,
            "f32 cosine drift: fast={fast_cos}, ref={ref_cos}"
        );

        let norm_a = l2_norm(&a);
        let blob_f32 = encode_f32_le(&b);
        assert_eq!(decode_f32_le(&blob_f32).unwrap(), b);
        let blob_f32_cos = cosine_f32_with_blob_f32(&a, norm_a, &blob_f32) as f64;
        assert!(
            (blob_f32_cos - ref_cos).abs() < 1e-5,
            "blob f32 cosine drift: got={blob_f32_cos}, ref={ref_cos}"
        );

        let (blob_i8, scale) = encode_i8_quantized(&b);
        let decoded_i8 = decode_i8_quantized(&blob_i8, scale);
        assert_eq!(decoded_i8.len(), b.len());
        let blob_i8_cos = cosine_f32_with_blob_i8(&a, norm_a, &blob_i8) as f64;
        assert!(
            (blob_i8_cos - ref_cos).abs() < 5e-3,
            "blob i8 cosine drift too high: got={blob_i8_cos}, ref={ref_cos}"
        );
    }

    #[test]
    fn handles_zero_and_mismatched_vectors_gracefully() {
        assert_eq!(cosine_f32(&[], &[]), 0.0);
        assert_eq!(cosine_f32(&[1.0, 0.0], &[1.0]), 0.0);
        assert_eq!(cosine_f32(&[0.0, 0.0], &[1.0, 2.0]), 0.0);
        let (q_zero, scale) = encode_i8_quantized(&[0.0, 0.0, 0.0]);
        assert_eq!(scale, 1.0);
        assert_eq!(
            cosine_f32_with_blob_i8(&[1.0, 2.0, 3.0], l2_norm(&[1.0, 2.0, 3.0]), &q_zero),
            0.0
        );
    }
}
