use crate::params::{Q, ParameterSet};
use crate::poly::Poly;

pub fn montgomery_reduce(a: i64) -> i16 {
    let v = (a * (-255)) as i16;
    let t = (v as i64 * Q as i64) as i32;
    let t = ((a - t as i64) >> 16) as i32;
    t as i16
}

pub fn barrett_reduce(a: i16) -> i16 {
    let mut t = a;
    t = (t & 0xFF) - (t >> 8);
    t = (t & 0xFF) - (t >> 8);
    t
}

pub fn poly_reduce<P: ParameterSet>(r: &mut Poly<P>) {
    for i in (0..256).step_by(4) {
        r.coeffs[i] = barrett_reduce(r.coeffs[i]);
        r.coeffs[i + 1] = barrett_reduce(r.coeffs[i + 1]);
        r.coeffs[i + 2] = barrett_reduce(r.coeffs[i + 2]);
        r.coeffs[i + 3] = barrett_reduce(r.coeffs[i + 3]);
    }
}

include!("lut_mod3.rs");
include!("lut_mod7.rs");

pub fn mod_t_sparse<P: ParameterSet>(val: i32) -> i16 {
    let t = P::T;

    match t {
        3 => {
            let idx = ((val % 3 + 3) % 3) as usize;
            LUT_MOD3_SPARSE[idx]
        }
        7 => {
            let idx = ((val % 7 + 7) % 7) as usize;
            LUT_MOD7_SPARSE[idx]
        }
        13 => {
            const M: i64 = 2643056797;
            let q = ((val as i64 * M) >> 35) as i32;
            let mut reduced_val = val - q * 13;
            if reduced_val >= 13 {
                reduced_val -= 13;
            }
            if reduced_val < 0 {
                reduced_val += 13;
            }
            if reduced_val > 6 {
                reduced_val -= 13;
            }
            reduced_val as i16
        }
        _ => unreachable!("Unsupported T value"),
    }
}

pub fn mod_t_u8_noise<P: ParameterSet>(val: u8) -> i16 {
    let t = P::T;

    match t {
        3 => {
            let idx = (val % 3) as usize;
            LUT_MOD3_NOISE[idx]
        }
        7 => {
            let idx = (val % 7) as usize;
            LUT_MOD7_NOISE[idx]
        }
        13 => {
            let bound = ((t - 1) / 2) as i16;
            ((val % t as u8) as i16) - bound
        }
        _ => unreachable!("Unsupported T value"),
    }
}
