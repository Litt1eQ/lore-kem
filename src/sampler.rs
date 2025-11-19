use alloc::vec::Vec;
use alloc::vec;
use hybrid_array::typenum::Unsigned;
use crate::params::{N, ParameterSet, LoreParams, SYMBYTES};
use crate::crypto::prf;
use crate::poly::{PolyCrtVec, PolySparse};

pub fn sample_fixed_weight<P: ParameterSet>(
    r_crt_vec: &mut PolyCrtVec<P>,
    r_sparse_vec: &mut Vec<PolySparse<P>>,
    seed: &[u8; SYMBYTES],
    nonce: u8
) {
    let k = P::K::USIZE;
    let buf_size = k * P::HWT_TOTAL * 2 + 128;
    let mut buf = vec![0u8; buf_size];
    let mut positions = vec![0u16; k * N];

    prf(&mut buf, seed, nonce);
    let mut buf_pos = 0;

    for i in 0..k {
        for j in 0..N {
            r_crt_vec.vec[i].q_poly.coeffs[j] = 0;
            r_crt_vec.vec[i].t_poly.coeffs[j] = 0;
        }
        r_sparse_vec[i].n_coeffs = 0;
    }

    for j in 0..(k * N) {
        positions[j] = j as u16;
    }
    let mut current_len = (k * N) as u16;

    let hwt_counts = [P::HWT_P1, P::HWT_M1, P::HWT_P2, P::HWT_M2];
    let hwt_values = [1i16, -1, 2, -2];

    for type_idx in 0..4 {
        let total_count = hwt_counts[type_idx] * k;
        let value = hwt_values[type_idx];

        for _ in 0..total_count {
            let mut rand_val: u16;
            let mut m: u32;
            let choice_idx: u16;

            loop {
                if buf_pos + 2 > buf_size {
                    return;
                }
                rand_val = (buf[buf_pos] as u16) | ((buf[buf_pos + 1] as u16) << 8);
                buf_pos += 2;
                m = (rand_val as u32) * (current_len as u32);
                if (m as u16) >= current_len {
                    break;
                }
            }

            choice_idx = (m >> 16) as u16;

            let global_pos = positions[choice_idx as usize];

            positions[choice_idx as usize] = positions[current_len as usize - 1];
            current_len -= 1;

            let poly_idx = (global_pos >> 8) as usize;
            let local_pos = (global_pos & 0xFF) as usize;

            r_crt_vec.vec[poly_idx].q_poly.coeffs[local_pos] = value;
            r_crt_vec.vec[poly_idx].t_poly.coeffs[local_pos] = value;

            let n = r_sparse_vec[poly_idx].n_coeffs;
            r_sparse_vec[poly_idx].pos[n] = local_pos as u8;
            r_sparse_vec[poly_idx].val[n] = value as i8;
            r_sparse_vec[poly_idx].n_coeffs += 1;
        }
    }
}
