extern crate alloc;
use alloc::vec;
use alloc::vec::Vec;
use hybrid_array::typenum::Unsigned;

use crate::params::{N, Q, ParameterSet, LoreParams, SYMBYTES};
use crate::poly::*;
use crate::polyvec::*;
use crate::sampler::sample_fixed_weight;
use crate::reduce::{poly_reduce, montgomery_reduce, barrett_reduce};

pub fn pack_t_bits<P: ParameterSet>(r: &mut [u8], t_indices: &[u8; N]) {
    if P::R_BITS == 0 {
        return;
    }

    let len = (N * P::R_BITS + 7) / 8;
    for i in 0..len {
        r[i] = 0;
    }
    for i in 0..N {
        for j in 0..P::R_BITS {
            if ((t_indices[i] >> j) & 1) != 0 {
                r[(i * P::R_BITS + j) / 8] |= 1 << ((i * P::R_BITS + j) % 8);
            }
        }
    }
}

pub fn unpack_t_bits<P: ParameterSet>(t_indices: &mut [u8; N], r: &[u8]) {
    if P::R_BITS == 0 {
        return;
    }

    for i in 0..N {
        t_indices[i] = 0;
    }
    for i in 0..N {
        for j in 0..P::R_BITS {
            if ((r[(i * P::R_BITS + j) / 8] >> ((i * P::R_BITS + j) % 8)) & 1) != 0 {
               t_indices[i] |= 1 << j;
            }
        }
    }
}

pub fn pack_pk_ntt<P: ParameterSet>(r: &mut [u8], seed_a: &[u8; SYMBYTES], b_ntt: &PolyCrtVec<P>) {
    let k = P::K::USIZE;
    r[0..SYMBYTES].copy_from_slice(seed_a);
    let mut main_ptr = SYMBYTES;

    let mut overflow_buf_all = vec![0u8; k * N / 8 + 2];
    let mut total_overflow_bits = 0;

    for i in 0..k {
        let mut temp_overflow_buf = vec![0u8; N / 8 + 2];
        let mut main_buf = [0u8; N];
        let bits_written = lore_poly_pack_q_split(&mut main_buf, &mut temp_overflow_buf, &b_ntt.vec[i].q_poly);

        for k_bit in 0..bits_written {
            if ((temp_overflow_buf[k_bit / 8] >> (k_bit % 8)) & 1) != 0 {
                let final_bit_pos = total_overflow_bits + k_bit;
                overflow_buf_all[final_bit_pos / 8] |= 1 << (final_bit_pos % 8);
            }
        }
        total_overflow_bits += bits_written;
        r[main_ptr..main_ptr + N].copy_from_slice(&main_buf);
        main_ptr += N;
    }

    let overflow_byte_len = (total_overflow_bits + 7) / 8;
    r[main_ptr..main_ptr + overflow_byte_len].copy_from_slice(&overflow_buf_all[0..overflow_byte_len]);

    if P::R_BITS > 0 {
        let t_ptr = main_ptr + overflow_byte_len;
        let t_poly_len = (N * P::R_BITS + 7) / 8;
        for i in 0..k {
            let mut p_t_indices = [0u8; N];
            for j in 0..N {
                p_t_indices[j] = find_closest_r_idx::<P>(b_ntt.vec[i].t_poly.coeffs[j]) as u8;
            }
            pack_t_bits::<P>(&mut r[t_ptr + i * t_poly_len..t_ptr + (i + 1) * t_poly_len], &p_t_indices);
        }
    }
}

pub fn unpack_pk_ntt<P: ParameterSet>(b_ntt: &mut PolyCrtVec<P>, seed_a: &mut [u8; SYMBYTES], pk: &[u8]) {
    let k = P::K::USIZE;
    seed_a.copy_from_slice(&pk[0..SYMBYTES]);
    let ptr = SYMBYTES;

    let main_data_len = k * N;
    let mut total_overflow_bits = 0;
    for i in 0..main_data_len {
        if pk[ptr + i] == 0xFF {
            total_overflow_bits += 1;
        }
    }

    let main_ptr = ptr;
    let overflow_ptr = ptr + main_data_len;

    let mut overflow_bit_pos = 0;

    for i in 0..k {
        let mut main_buf = [0u8; N];
        main_buf.copy_from_slice(&pk[main_ptr + i * N..main_ptr + (i + 1) * N]);
        lore_poly_unpack_q_split(&mut b_ntt.vec[i].q_poly, &main_buf, &pk[overflow_ptr..], &mut overflow_bit_pos);
    }

    if P::R_BITS > 0 {
        let overflow_byte_len = (total_overflow_bits + 7) / 8;
        let t_ptr = overflow_ptr + overflow_byte_len;
        let t_poly_len = (N * P::R_BITS + 7) / 8;
        for i in 0..k {
            let mut p_t_indices = [0u8; N];
            unpack_t_bits::<P>(&mut p_t_indices, &pk[t_ptr + i * t_poly_len..t_ptr + (i + 1) * t_poly_len]);
            for j in 0..N {
                b_ntt.vec[i].t_poly.coeffs[j] = (3 * p_t_indices[j] as i16 + 1) as i16;
            }
        }
    } else {
        for i in 0..k {
            for j in 0..N {
                b_ntt.vec[i].t_poly.coeffs[j] = 1;
            }
        }
    }
}

pub fn pack_sk<P: ParameterSet>(r: &mut [u8], s_t_sparse: &Vec<PolySparse<P>>, s_crt_ntt: &PolyCrtVec<P>) {
    let k = P::K::USIZE;
    let mut ptr = 0;

    for i in 0..k {
        r[ptr..ptr + 2].copy_from_slice(&(s_t_sparse[i].n_coeffs as i16).to_le_bytes());
        ptr += 2;
    }

    for i in 0..k {
        let n = s_t_sparse[i].n_coeffs;
        r[ptr..ptr + n].copy_from_slice(&s_t_sparse[i].pos[0..n]);
        ptr += n;
        r[ptr..ptr + n].copy_from_slice(unsafe {
            core::slice::from_raw_parts(s_t_sparse[i].val.as_ptr() as *const u8, n)
        });
        ptr += n;
    }

    for i in 0..k {
        unsafe {
            let bytes = core::slice::from_raw_parts(s_crt_ntt.vec[i].q_poly.coeffs.as_ptr() as *const u8, P::POLY_BYTES);
            r[ptr..ptr + P::POLY_BYTES].copy_from_slice(bytes);
        }
        ptr += P::POLY_BYTES;
    }
}

pub fn unpack_sk<P: ParameterSet>(s_t_sparse: &mut Vec<PolySparse<P>>, s_crt_ntt: &mut PolyCrtVec<P>, sk: &[u8]) {
    let k = P::K::USIZE;
    let mut ptr = 0;

    let mut n_coeffs_array = vec![0usize; k];
    for i in 0..k {
        let n_bytes = [sk[ptr], sk[ptr + 1]];
        n_coeffs_array[i] = i16::from_le_bytes(n_bytes) as usize;
        ptr += 2;
    }

    for i in 0..k {
        let n = n_coeffs_array[i];
        s_t_sparse[i].n_coeffs = n;
        s_t_sparse[i].pos[0..n].copy_from_slice(&sk[ptr..ptr + n]);
        ptr += n;
        unsafe {
            let val_bytes = core::slice::from_raw_parts(sk[ptr..ptr + n].as_ptr(), n);
            core::ptr::copy_nonoverlapping(val_bytes.as_ptr(), s_t_sparse[i].val.as_mut_ptr() as *mut u8, n);
        }
        ptr += n;
    }

    for i in 0..k {
        unsafe {
            let coeffs_bytes = core::slice::from_raw_parts(sk[ptr..ptr + P::POLY_BYTES].as_ptr() as *const i16, N);
            s_crt_ntt.vec[i].q_poly.coeffs.copy_from_slice(coeffs_bytes);
        }
        ptr += P::POLY_BYTES;
    }
}

pub fn pack_ciphertext_ntt<P: ParameterSet>(r: &mut [u8], u_crt: &PolyCrtVec<P>, v_crt: &PolyCrt<P>) {
    let k = P::K::USIZE;
    let mut ptr = 0;

    let mut overflow_buf_all = vec![0u8; (k + 1) * N / 8 + 2];
    let mut total_overflow_bits = 0;

    for i in 0..=k {
        let mut temp_overflow_buf = vec![0u8; N / 8 + 2];
        let mut main_buf = [0u8; N];

        let poly_ref = if i < k {
            &u_crt.vec[i].q_poly
        } else {
            &v_crt.q_poly
        };

        let bits_written = lore_poly_pack_q_split(&mut main_buf, &mut temp_overflow_buf, poly_ref);

        for k_bit in 0..bits_written {
            if ((temp_overflow_buf[k_bit / 8] >> (k_bit % 8)) & 1) != 0 {
                let final_bit_pos = total_overflow_bits + k_bit;
                overflow_buf_all[final_bit_pos / 8] |= 1 << (final_bit_pos % 8);
            }
        }
        total_overflow_bits += bits_written;
        r[ptr..ptr + N].copy_from_slice(&main_buf);
        ptr += N;
    }

    let overflow_byte_len = (total_overflow_bits + 7) / 8;
    r[ptr..ptr + overflow_byte_len].copy_from_slice(&overflow_buf_all[0..overflow_byte_len]);

    if P::R_BITS > 0 {
        let t_ptr = ptr + overflow_byte_len;
        let t_poly_len = (N * P::R_BITS + 7) / 8;
        for i in 0..k {
            let mut p_t_indices = [0u8; N];
            for j in 0..N {
                p_t_indices[j] = find_closest_r_idx::<P>(u_crt.vec[i].t_poly.coeffs[j]) as u8;
            }
            pack_t_bits::<P>(&mut r[t_ptr + i * t_poly_len..t_ptr + (i + 1) * t_poly_len], &p_t_indices);
        }
    }
}

pub fn unpack_ciphertext_ntt<P: ParameterSet>(u_crt: &mut PolyCrtVec<P>, v_crt: &mut PolyCrt<P>, ct: &[u8]) {
    let k = P::K::USIZE;
    let ptr = 0;

    let main_data_len = (k + 1) * N;
    let mut total_overflow_bits = 0;
    for i in 0..main_data_len {
        if ct[ptr + i] == 0xFF {
            total_overflow_bits += 1;
        }
    }

    let main_ptr = ptr;
    let overflow_ptr = ptr + main_data_len;

    let mut overflow_bit_pos = 0;

    for i in 0..k {
        let mut main_buf = [0u8; N];
        main_buf.copy_from_slice(&ct[main_ptr + i * N..main_ptr + (i + 1) * N]);
        lore_poly_unpack_q_split(&mut u_crt.vec[i].q_poly, &main_buf, &ct[overflow_ptr..], &mut overflow_bit_pos);
    }

    let mut main_buf_v = [0u8; N];
    main_buf_v.copy_from_slice(&ct[main_ptr + k * N..main_ptr + (k + 1) * N]);
    lore_poly_unpack_q_split(&mut v_crt.q_poly, &main_buf_v, &ct[overflow_ptr..], &mut overflow_bit_pos);

    let r0 = ((P::T - 1) / 2) as i16;

    if P::R_BITS > 0 {
        let overflow_byte_len = (total_overflow_bits + 7) / 8;
        let t_ptr = overflow_ptr + overflow_byte_len;
        let t_poly_len = (N * P::R_BITS + 7) / 8;
        for i in 0..k {
            let mut p_t_indices = [0u8; N];
            unpack_t_bits::<P>(&mut p_t_indices, &ct[t_ptr + i * t_poly_len..t_ptr + (i + 1) * t_poly_len]);
            for j in 0..N {
                u_crt.vec[i].t_poly.coeffs[j] = (3 * p_t_indices[j] as i16 + 1) as i16;
            }
        }
    } else {
        for i in 0..k {
            for j in 0..N {
                u_crt.vec[i].t_poly.coeffs[j] = r0;
            }
        }
    }

    for j in 0..N {
        v_crt.t_poly.coeffs[j] = r0;
    }

    poly_reduce(&mut v_crt.q_poly);
}

pub fn indcpa_keypair_derand<P: ParameterSet>(
    pk: &mut [u8],
    sk: &mut [u8],
    coins: &[u8; SYMBYTES]
) {
    use sha3::{Shake256, digest::{Update, ExtendableOutput, XofReader}};

    let k = P::K::USIZE;
    let t = P::T;

    let mut buf = [0u8; 2 * SYMBYTES];
    let mut hasher = Shake256::default();
    hasher.update(coins);
    let mut reader = hasher.finalize_xof();
    reader.read(&mut buf);

    let mut seed_a = [0u8; SYMBYTES];
    seed_a.copy_from_slice(&buf[0..SYMBYTES]);
    let mut noiseseed = [0u8; SYMBYTES];
    noiseseed.copy_from_slice(&buf[SYMBYTES..2 * SYMBYTES]);

    let mut a_matrix: Vec<PolyCrtVec<P>> = Vec::with_capacity(k);
    for _ in 0..k {
        a_matrix.push(PolyCrtVec::default());
    }
    gen_matrix_ntt(&mut a_matrix, &seed_a, false);

    let mut s_crt = PolyCrtVec::<P>::default();
    let mut s_t_sparse: Vec<PolySparse<P>> = Vec::with_capacity(k);
    for _ in 0..k {
        s_t_sparse.push(PolySparse::default());
    }
    sample_fixed_weight(&mut s_crt, &mut s_t_sparse, &noiseseed, 0);

    poly_crt_vec_ntt(&mut s_crt);

    let mut b_final = PolyCrtVec::<P>::default();
    for i in 0..k {
        poly_crt_vec_pointwise_acc_montgomery_sparse(
            &mut b_final.vec[i],
            &a_matrix[i],
            &s_crt,
            &s_t_sparse
        );
    }

    for i in 0..k {
        let mut delta_q_std = Poly::<P>::default();
        let t_poly_orig = b_final.vec[i].t_poly.clone();

        for j in 0..N {
            let x_t = t_poly_orig.coeffs[j];
            let r_idx = find_closest_r_idx::<P>(x_t);
            let r_val = (3 * r_idx + 1) as i16;
            let mut delta_val = r_val - x_t;
            while delta_val > t / 2 {
                delta_val -= t;
            }
            while delta_val <= -t / 2 {
                delta_val += t;
            }
            delta_q_std.coeffs[j] = delta_val;
        }

        poly_ntt(&mut delta_q_std);
        for j in 0..N {
            b_final.vec[i].q_poly.coeffs[j] += delta_q_std.coeffs[j];
        }

        for j in 0..N {
            let r_idx = find_closest_r_idx::<P>(t_poly_orig.coeffs[j]);
            b_final.vec[i].t_poly.coeffs[j] = (3 * r_idx + 1) as i16;
        }
    }

    pack_pk_ntt(pk, &seed_a, &b_final);
    pack_sk(sk, &s_t_sparse, &s_crt);
}

pub fn indcpa_enc<P: ParameterSet>(
    ct: &mut [u8],
    msg: &[u8; SYMBYTES],
    pk: &[u8],
    coins: &[u8; SYMBYTES]
) {
    let k = P::K::USIZE;
    let t_val = P::T as u16;

    let mut seed_a = [0u8; SYMBYTES];
    let mut b_ntt = PolyCrtVec::<P>::default();
    unpack_pk_ntt(&mut b_ntt, &mut seed_a, pk);

    let mut a_matrix: Vec<PolyCrtVec<P>> = Vec::with_capacity(k);
    for _ in 0..k {
        a_matrix.push(PolyCrtVec::default());
    }
    gen_matrix_ntt(&mut a_matrix, &seed_a, true);

    let mut r_crt = PolyCrtVec::<P>::default();
    let mut r_t_sparse: Vec<PolySparse<P>> = Vec::with_capacity(k);
    for _ in 0..k {
        r_t_sparse.push(PolySparse::default());
    }
    sample_fixed_weight(&mut r_crt, &mut r_t_sparse, coins, 0);

    poly_crt_vec_ntt(&mut r_crt);

    let mut u_crt = PolyCrtVec::<P>::default();
    for i in 0..k {
        poly_crt_vec_pointwise_acc_montgomery_sparse(
            &mut u_crt.vec[i],
            &a_matrix[i],
            &r_crt,
            &r_t_sparse
        );
    }

    let t = P::T;
    for i in 0..k {
        let mut delta_q_std = Poly::<P>::default();
        let t_poly_orig = u_crt.vec[i].t_poly.clone();

        for j in 0..N {
            let x_t = t_poly_orig.coeffs[j];
            let r_idx = find_closest_r_idx::<P>(x_t);
            let r_val = (3 * r_idx + 1) as i16;
            let mut delta_val = r_val - x_t;
            while delta_val > t / 2 {
                delta_val -= t;
            }
            while delta_val <= -t / 2 {
                delta_val += t;
            }
            delta_q_std.coeffs[j] = delta_val;
        }

        poly_ntt(&mut delta_q_std);
        for j in 0..N {
            u_crt.vec[i].q_poly.coeffs[j] += delta_q_std.coeffs[j];
        }

        for j in 0..N {
            let r_idx = find_closest_r_idx::<P>(t_poly_orig.coeffs[j]);
            u_crt.vec[i].t_poly.coeffs[j] = (3 * r_idx + 1) as i16;
        }
    }

    let mut v_crt = PolyCrt::<P>::default();
    poly_crt_vec_pointwise_acc_montgomery_sparse(&mut v_crt, &b_ntt, &r_crt, &r_t_sparse);

    poly_invntt_tomont(&mut v_crt.q_poly);
    for i in 0..N {
        v_crt.q_poly.coeffs[i] = montgomery_reduce(v_crt.q_poly.coeffs[i] as i64);
    }

    let mut e_pp = Poly::<P>::default();
    poly_getnoise_uniform(&mut e_pp, t_val, coins, k as u8);
    for i in 0..N {
        v_crt.q_poly.coeffs[i] = barrett_reduce(v_crt.q_poly.coeffs[i] + e_pp.coeffs[i]);
        let mut t_coeff = ((v_crt.t_poly.coeffs[i] + e_pp.coeffs[i]) % t) as i16;
        if t_coeff > t / 2 {
            t_coeff -= t;
        }
        if t_coeff < -(t / 2) {
            t_coeff += t;
        }
        v_crt.t_poly.coeffs[i] = t_coeff;
    }

    let mut msg_poly = Poly::<P>::default();
    poly_encode_msg(&mut msg_poly, msg);
    poly_add_scaled_msg(&mut v_crt, &msg_poly);

    let mut v_final = PolyCrt::<P>::default();
    let r0 = ((t - 1) / 2) as i16;
    for i in 0..N {
        let x_q = v_crt.q_poly.coeffs[i];
        let x_t = v_crt.t_poly.coeffs[i];
        let mut delta = r0 - x_t;
        while delta > t / 2 {
            delta -= t;
        }
        while delta <= -t / 2 {
            delta += t;
        }
        v_final.q_poly.coeffs[i] = ((x_q + delta + Q as i16) % Q as i16) as i16;
    }
    v_final.t_poly = v_crt.t_poly;

    pack_ciphertext_ntt(ct, &u_crt, &v_final);
}

pub fn indcpa_dec<P: ParameterSet>(
    msg: &mut [u8; SYMBYTES],
    ct: &[u8],
    sk: &[u8]
) {
    let k = P::K::USIZE;

    let mut u_crt = PolyCrtVec::<P>::default();
    let mut v_crt = PolyCrt::<P>::default();
    unpack_ciphertext_ntt(&mut u_crt, &mut v_crt, ct);

    let mut s_t_sparse: Vec<PolySparse<P>> = Vec::with_capacity(k);
    for _ in 0..k {
        s_t_sparse.push(PolySparse::default());
    }
    let mut s_crt_ntt = PolyCrtVec::<P>::default();
    unpack_sk(&mut s_t_sparse, &mut s_crt_ntt, sk);

    let mut s_dot_u = PolyCrt::<P>::default();
    poly_crt_vec_pointwise_acc_montgomery_sparse(
        &mut s_dot_u,
        &u_crt,
        &s_crt_ntt,
        &s_t_sparse
    );

    poly_invntt_tomont(&mut s_dot_u.q_poly);
    for i in 0..N {
        s_dot_u.q_poly.coeffs[i] = montgomery_reduce(s_dot_u.q_poly.coeffs[i] as i32 as i64);
    }

    let mut r_crt = PolyCrt::<P>::default();
    poly_crt_sub(&mut r_crt, &v_crt, &s_dot_u);

    poly_decode_msg_crt(msg, &r_crt);
}
