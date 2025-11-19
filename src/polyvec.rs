use alloc::vec::Vec;
use hybrid_array::typenum::Unsigned;
use crate::params::{N, ParameterSet, SYMBYTES};
use crate::poly::*;
use crate::crypto::XofState;

const SHAKE128_RATE: usize = 168;

pub fn poly_crt_vec_ntt<P: ParameterSet>(v: &mut PolyCrtVec<P>) {
    for i in 0..P::K::USIZE {
        poly_ntt(&mut v.vec[i].q_poly);
    }
}

pub fn poly_crt_vec_pointwise_acc_montgomery_sparse<P: ParameterSet>(
    r: &mut PolyCrt<P>,
    a_row_dense: &PolyCrtVec<P>,
    b_crt_with_ntt_q: &PolyCrtVec<P>,
    b_t_poly_sparse_vec: &Vec<PolySparse<P>>
) {
    let mut t_q_only = PolyCrt::default();
    let k = P::K::USIZE;
    let t_val = P::T;

    poly_pointwise_montgomery(&mut r.q_poly, &a_row_dense.vec[0].q_poly, &b_crt_with_ntt_q.vec[0].q_poly);
    for i in 1..k {
        poly_pointwise_montgomery(&mut t_q_only.q_poly, &a_row_dense.vec[i].q_poly, &b_crt_with_ntt_q.vec[i].q_poly);
        for j in 0..N {
            r.q_poly.coeffs[j] += t_q_only.q_poly.coeffs[j];
        }
    }

    if P::T == 3 {
        poly_sparse_mul_modt(&mut r.t_poly, &a_row_dense.vec[0].t_poly, &b_t_poly_sparse_vec[0]);
        for i in 1..k {
            let mut t_temp_prod = Poly::default();
            poly_sparse_mul_modt(&mut t_temp_prod, &a_row_dense.vec[i].t_poly, &b_t_poly_sparse_vec[i]);
            for j in 0..N {
                let mut sum = r.t_poly.coeffs[j] + t_temp_prod.coeffs[j];
                sum %= t_val;
                if sum > t_val / 2 {
                    sum -= t_val;
                }
                while sum < -(t_val / 2) {
                    sum += t_val;
                }
                r.t_poly.coeffs[j] = sum;
            }
        }
    } else {
        let mut b_t_dense_temp = Poly::default();

        poly_from_sparse(&mut b_t_dense_temp, &b_t_poly_sparse_vec[0]);
        poly_mul_modt(&mut r.t_poly, &a_row_dense.vec[0].t_poly, &b_t_dense_temp);

        for i in 1..k {
            let mut t_temp_prod_local = Poly::default();
            poly_from_sparse(&mut b_t_dense_temp, &b_t_poly_sparse_vec[i]);
            poly_mul_modt(&mut t_temp_prod_local, &a_row_dense.vec[i].t_poly, &b_t_dense_temp);
            for j in 0..N {
                let mut sum = r.t_poly.coeffs[j] + t_temp_prod_local.coeffs[j];
                sum %= t_val;
                if sum > t_val / 2 {
                    sum -= t_val;
                }
                while sum < -(t_val / 2) {
                    sum += t_val;
                }
                r.t_poly.coeffs[j] = sum;
            }
        }
    }
}

pub fn gen_matrix_ntt<P: ParameterSet>(a: &mut Vec<PolyCrtVec<P>>, seed: &[u8; SYMBYTES], transposed: bool) {
    const NBLOCKS: usize = 5;
    let mut buf = [0u8; NBLOCKS * SHAKE128_RATE];
    let k = P::K::USIZE;

    for i in 0..k {
        for j in 0..k {
            let mut state = if transposed {
                XofState::new(seed, j as u8, i as u8)
            } else {
                XofState::new(seed, i as u8, j as u8)
            };

            state.squeeze_blocks(&mut buf);

            let mut ctr_q = rej_uniform_q::<P>(&mut a[i].vec[j].q_poly.coeffs, N, &buf, NBLOCKS * SHAKE128_RATE);
            while ctr_q < N {
                state.squeeze_blocks(&mut buf[0..SHAKE128_RATE]);
                ctr_q += rej_uniform_q::<P>(&mut a[i].vec[j].q_poly.coeffs[ctr_q..], N - ctr_q, &buf[0..SHAKE128_RATE], SHAKE128_RATE);
            }

            let mut ctr_t = rej_uniform_t::<P>(&mut a[i].vec[j].t_poly.coeffs, N, &buf, NBLOCKS * SHAKE128_RATE);
            while ctr_t < N {
                state.squeeze_blocks(&mut buf[0..SHAKE128_RATE]);
                ctr_t += rej_uniform_t::<P>(&mut a[i].vec[j].t_poly.coeffs[ctr_t..], N - ctr_t, &buf[0..SHAKE128_RATE], SHAKE128_RATE);
            }
        }
    }
}
