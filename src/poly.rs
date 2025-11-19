use core::marker::PhantomData;
use alloc::vec::Vec;
use alloc::vec;
use hybrid_array::typenum::Unsigned;

use crate::params::{N, Q, ParameterSet, LoreParams, SYMBYTES};
use crate::reduce::{barrett_reduce, poly_reduce, mod_t_sparse, mod_t_u8_noise};
use crate::ntt::{ntt, invntt_tomont, basemul, ZETAS};
use crate::crypto::prf;
use crate::toomcook::poly_mul_acc;

#[derive(Clone, Copy, Debug)]
pub struct Poly<P: ParameterSet> {
    pub coeffs: [i16; N],
    _phantom: PhantomData<P>,
}

impl<P: ParameterSet> Default for Poly<P> {
    fn default() -> Self {
        Self {
            coeffs: [0; N],
            _phantom: PhantomData,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct PolyCrt<P: ParameterSet> {
    pub q_poly: Poly<P>,
    pub t_poly: Poly<P>,
}

impl<P: ParameterSet> Default for PolyCrt<P> {
    fn default() -> Self {
        Self {
            q_poly: Poly::default(),
            t_poly: Poly::default(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct PolyCrtVec<P: ParameterSet> {
    pub vec: Vec<PolyCrt<P>>,
}

impl<P: ParameterSet> Default for PolyCrtVec<P> {
    fn default() -> Self {
        let mut vec = Vec::with_capacity(P::K::USIZE);
        for _ in 0..P::K::USIZE {
            vec.push(PolyCrt::default());
        }
        Self { vec }
    }
}

#[derive(Clone, Debug)]
pub struct PolySparse<P: ParameterSet> {
    pub pos: Vec<u8>,
    pub val: Vec<i8>,
    pub n_coeffs: usize,
    _phantom: PhantomData<P>,
}

impl<P: ParameterSet> Default for PolySparse<P> {
    fn default() -> Self {
        let capacity = P::K::USIZE * P::HWT_TOTAL;
        Self {
            pos: vec![0; capacity],
            val: vec![0; capacity],
            n_coeffs: 0,
            _phantom: PhantomData,
        }
    }
}

pub fn poly_from_sparse<P: ParameterSet>(r: &mut Poly<P>, s: &PolySparse<P>) {
    r.coeffs = [0; N];
    for i in 0..s.n_coeffs {
        r.coeffs[s.pos[i] as usize] = s.val[i] as i16;
    }
}

pub fn poly_sparse_mul_modt<P: ParameterSet>(r: &mut Poly<P>, a_dense: &Poly<P>, b_sparse: &PolySparse<P>) {
    let mut c_tmp = [0i32; 2 * N];

    for i in 0..b_sparse.n_coeffs {
        let degree = b_sparse.pos[i] as usize;
        let value = b_sparse.val[i] as i32;

        for j in 0..N {
            c_tmp[degree + j] += a_dense.coeffs[j] as i32 * value;
        }
    }

    for j in 0..N {
        let final_val = c_tmp[j] - c_tmp[N + j];
        r.coeffs[j] = mod_t_sparse::<P>(final_val);
    }
}

pub fn poly_crt_sub<P: ParameterSet>(r: &mut PolyCrt<P>, a: &PolyCrt<P>, b: &PolyCrt<P>) {
    let t = P::T;
    for i in 0..N {
        r.q_poly.coeffs[i] = barrett_reduce(a.q_poly.coeffs[i] - b.q_poly.coeffs[i]);

        let mut t_coeff = ((a.t_poly.coeffs[i] - b.t_poly.coeffs[i]) % t) as i16;
        if t_coeff > t / 2 {
            t_coeff -= t;
        }
        if t_coeff < -(t / 2) {
            t_coeff += t;
        }
        r.t_poly.coeffs[i] = t_coeff;
    }
}

pub fn poly_getnoise_uniform<P: ParameterSet>(r: &mut Poly<P>, t: u16, seed: &[u8; SYMBYTES], nonce: u8) {
    let mut buf = [0u8; N * 2];
    prf(&mut buf, seed, nonce);

    let mut ctr = 0;
    let mut buf_pos = 0;

    let limit = ((0x100 / t) * t) as u16;

    while ctr < N {
        if buf_pos >= buf.len() {
            break;
        }

        let val = buf[buf_pos];
        buf_pos += 1;

        if (val as u16) < limit {
            r.coeffs[ctr] = mod_t_u8_noise::<P>(val);
            ctr += 1;
        }
    }
}

pub fn poly_ntt<P: ParameterSet>(r: &mut Poly<P>) {
    ntt(&mut r.coeffs);
    poly_reduce(r);
}

pub fn poly_invntt_tomont<P: ParameterSet>(r: &mut Poly<P>) {
    invntt_tomont(&mut r.coeffs);
}

pub fn poly_pointwise_montgomery<P: ParameterSet>(r: &mut Poly<P>, a: &Poly<P>, b: &Poly<P>) {
    for i in 0..(N / 4) {
        let mut temp = [0i16; 2];
        basemul(&mut temp, &[a.coeffs[4 * i], a.coeffs[4 * i + 1]], &[b.coeffs[4 * i], b.coeffs[4 * i + 1]], ZETAS[64 + i]);
        r.coeffs[4 * i] = temp[0];
        r.coeffs[4 * i + 1] = temp[1];

        basemul(&mut temp, &[a.coeffs[4 * i + 2], a.coeffs[4 * i + 3]], &[b.coeffs[4 * i + 2], b.coeffs[4 * i + 3]], -ZETAS[64 + i]);
        r.coeffs[4 * i + 2] = temp[0];
        r.coeffs[4 * i + 3] = temp[1];
    }
}

pub fn find_closest_r_idx<P: ParameterSet>(x_t: i16) -> i16 {
    let t = P::T;

    if P::R_BITS == 0 {
        return 0;
    }

    let mut centered_x_t = x_t;
    while centered_x_t > t / 2 {
        centered_x_t -= t;
    }
    while centered_x_t < -(t / 2) {
        centered_x_t += t;
    }

    match t {
        7 => {
            const LUT_MOD7: [i16; 7] = [1, 1, 0, 0, 0, 0, 1];
            LUT_MOD7[(centered_x_t + 3) as usize]
        }
        13 => {
            const LUT_MOD13: [i16; 13] = [2, 2, 3, 3, 0, 0, 0, 0, 0, 1, 1, 2, 2];
            LUT_MOD13[(centered_x_t + 6) as usize]
        }
        _ => 0,
    }
}

fn q_inv_t<P: ParameterSet>() -> i16 {
    match P::T {
        3 => 2,
        7 => 3,
        13 => 4,
        _ => unreachable!("Unsupported T value"),
    }
}

pub fn poly_decode_msg_crt<P: ParameterSet>(msg: &mut [u8; SYMBYTES], r_crt: &PolyCrt<P>) {
    let t = P::T;
    let tq = (t as i32) * (Q as i32);
    let tq_half = tq / 2;
    let tq_quarter = tq / 4;
    let q_inv_t_val = q_inv_t::<P>();

    for b in msg.iter_mut() {
        *b = 0;
    }

    for i in 0..N {
        let a_q = r_crt.q_poly.coeffs[i];
        let a_t = r_crt.t_poly.coeffs[i];

        let a_q_std = if a_q < 0 { a_q as i32 + Q as i32 } else { a_q as i32 };
        let a_t_std = if a_t < 0 { a_t as i32 + t as i32 } else { a_t as i32 };

        let mut h = a_t_std - a_q_std;
        h = h * q_inv_t_val as i32;
        h = (h % t as i32 + t as i32) % t as i32;

        let mut val = a_q_std + Q as i32 * h;

        if val > tq_half {
            val -= tq;
        }

        if val.abs() > tq_quarter {
            msg[i / 8] |= 1 << (i % 8);
        }
    }
}

pub fn poly_encode_msg<P: ParameterSet>(r: &mut Poly<P>, msg: &[u8; SYMBYTES]) {
    let t = P::T;
    let val = ((t as i32) * (Q as i32) - 1) / 2;

    for i in 0..(N / 8) {
        for j in 0..8 {
            let mask = 1 << j;
            if (msg[i] & mask) != 0 {
                r.coeffs[8 * i + j] = val as i16;
            } else {
                r.coeffs[8 * i + j] = 0;
            }
        }
    }
}

pub fn poly_add_scaled_msg<P: ParameterSet>(r: &mut PolyCrt<P>, msg_poly: &Poly<P>) {
    let t = P::T;
    for i in 0..N {
        r.q_poly.coeffs[i] = barrett_reduce(r.q_poly.coeffs[i] + msg_poly.coeffs[i]);

        let t_msg_coeff = msg_poly.coeffs[i] % t;
        let t_sum = r.t_poly.coeffs[i] as i32 + t_msg_coeff as i32;
        r.t_poly.coeffs[i] = mod_t_sparse::<P>(t_sum);
    }
}

pub fn rej_uniform_q<P: ParameterSet>(r: &mut [i16], len: usize, buf: &[u8], buflen: usize) -> usize {
    let mut ctr = 0;
    let mut pos = 0;

    while ctr < len && pos + 2 <= buflen {
        let val = (buf[pos] as u16) | ((buf[pos + 1] as u16) << 8);
        pos += 2;

        if val < 65535 {
            r[ctr] = barrett_reduce(val as i16);
            ctr += 1;
        }
    }
    ctr
}

pub fn rej_uniform_t<P: ParameterSet>(r: &mut [i16], len: usize, buf: &[u8], buflen: usize) -> usize {
    let t = P::T;
    let mut ctr = 0;
    let mut pos = 0;
    let t_limit = ((0x100 / t) * t) as u16;

    while ctr < len && pos < buflen {
        if (buf[pos] as u16) < t_limit {
            let mut t_coeff = (buf[pos] % t as u8) as i16;
            if t_coeff > t / 2 {
                t_coeff -= t;
            }
            r[ctr] = t_coeff;
            ctr += 1;
        }
        pos += 1;
    }
    ctr
}

pub fn poly_mul_modt<P: ParameterSet>(r: &mut Poly<P>, a: &Poly<P>, b: &Poly<P>) {
    let mut res_full = [0i16; N];
    poly_mul_acc(&a.coeffs, &b.coeffs, &mut res_full);

    for i in 0..N {
        let final_val = res_full[i] as i32;
        r.coeffs[i] = mod_t_sparse::<P>(final_val);
    }
}

pub fn lore_poly_pack_q_split<P: ParameterSet>(main_buf: &mut [u8; N], overflow_buf: &mut [u8], p: &Poly<P>) -> usize {
    let mut total_overflow_bits = 0;

    for j in 0..N {
        let mut coeff = p.coeffs[j];
        if coeff < 0 || coeff >= Q as i16 {
            coeff = barrett_reduce(coeff);
            if coeff < 0 {
                coeff += Q as i16;
            }
        }

        if coeff < 255 {
            main_buf[j] = coeff as u8;
        } else {
            main_buf[j] = 0xFF;

            if (total_overflow_bits % 8) == 0 {
                overflow_buf[total_overflow_bits / 8] = 0;
            }

            if coeff == 256 {
                overflow_buf[total_overflow_bits / 8] |= 1 << (total_overflow_bits % 8);
            }
            total_overflow_bits += 1;
        }
    }
    total_overflow_bits
}

pub fn lore_poly_unpack_q_split<P: ParameterSet>(p: &mut Poly<P>, main_buf: &[u8; N], overflow_buf: &[u8], overflow_bit_pos: &mut usize) {
    for j in 0..N {
        let byte = main_buf[j];
        if byte == 0xFF {
            let bit = (overflow_buf[*overflow_bit_pos / 8] >> (*overflow_bit_pos % 8)) & 1;
            *overflow_bit_pos += 1;
            p.coeffs[j] = 255 + (bit as i16);
        } else {
            p.coeffs[j] = byte as i16;
        }
    }
}
