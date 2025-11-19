use crate::params::N;

const KARATSUBA_N: usize = 64;
const N_SB: usize = N >> 2;
const N_SB_RES: usize = 2 * N_SB - 1;

fn overflowing_mul(x: i16, y: i16) -> i16 {
    ((x as i32) * (y as i32)) as i16
}

fn karatsuba_simple(a_1: &[i16], b_1: &[i16], result_final: &mut [i16]) {
    let mut d01 = [0i16; KARATSUBA_N / 2 - 1];
    let mut d0123 = [0i16; KARATSUBA_N / 2 - 1];
    let mut d23 = [0i16; KARATSUBA_N / 2 - 1];
    let mut result_d01 = [0i16; KARATSUBA_N - 1];

    for i in 0..(KARATSUBA_N / 4) {
        let acc1 = a_1[i];
        let acc2 = a_1[i + KARATSUBA_N / 4];
        let acc3 = a_1[i + 2 * KARATSUBA_N / 4];
        let acc4 = a_1[i + 3 * KARATSUBA_N / 4];

        for j in 0..(KARATSUBA_N / 4) {
            let acc5 = b_1[j];
            let acc6 = b_1[j + KARATSUBA_N / 4];
            result_final[i + j] = result_final[i + j].wrapping_add(overflowing_mul(acc1, acc5));
            result_final[i + j + 2 * KARATSUBA_N / 4] = result_final[i + j + 2 * KARATSUBA_N / 4].wrapping_add(overflowing_mul(acc2, acc6));
            let acc7 = acc5.wrapping_add(acc6);
            let acc8 = acc1.wrapping_add(acc2);
            d01[i + j] = d01[i + j].wrapping_add(overflowing_mul(acc7, acc8));

            let acc7 = b_1[j + 2 * KARATSUBA_N / 4];
            let acc8 = b_1[j + 3 * KARATSUBA_N / 4];
            result_final[i + j + 4 * KARATSUBA_N / 4] = result_final[i + j + 4 * KARATSUBA_N / 4].wrapping_add(overflowing_mul(acc7, acc3));
            result_final[i + j + 6 * KARATSUBA_N / 4] = result_final[i + j + 6 * KARATSUBA_N / 4].wrapping_add(overflowing_mul(acc8, acc4));
            let acc9 = acc3.wrapping_add(acc4);
            let acc10 = acc7.wrapping_add(acc8);
            d23[i + j] = d23[i + j].wrapping_add(overflowing_mul(acc9, acc10));

            let acc5 = acc5.wrapping_add(acc7);
            let acc7 = acc1.wrapping_add(acc3);
            result_d01[i + j] = result_d01[i + j].wrapping_add(overflowing_mul(acc5, acc7));
            let acc6 = acc6.wrapping_add(acc8);
            let acc8 = acc2.wrapping_add(acc4);
            result_d01[i + j + 2 * KARATSUBA_N / 4] = result_d01[i + j + 2 * KARATSUBA_N / 4].wrapping_add(overflowing_mul(acc6, acc8));
            let acc5 = acc5.wrapping_add(acc6);
            let acc7 = acc7.wrapping_add(acc8);
            d0123[i + j] = d0123[i + j].wrapping_add(overflowing_mul(acc5, acc7));
        }
    }

    for i in 0..(KARATSUBA_N / 2 - 1) {
        d0123[i] = d0123[i].wrapping_sub(result_d01[i].wrapping_add(result_d01[i + 2 * KARATSUBA_N / 4]));
        d01[i] = d01[i].wrapping_sub(result_final[i].wrapping_add(result_final[i + 2 * KARATSUBA_N / 4]));
        d23[i] = d23[i].wrapping_sub(result_final[i + 4 * KARATSUBA_N / 4].wrapping_add(result_final[i + 6 * KARATSUBA_N / 4]));
    }

    for i in 0..(KARATSUBA_N / 2 - 1) {
        result_d01[i + KARATSUBA_N / 4] = result_d01[i + KARATSUBA_N / 4].wrapping_add(d0123[i]);
        result_final[i + KARATSUBA_N / 4] = result_final[i + KARATSUBA_N / 4].wrapping_add(d01[i]);
        result_final[i + 5 * KARATSUBA_N / 4] = result_final[i + 5 * KARATSUBA_N / 4].wrapping_add(d23[i]);
    }

    for i in 0..(KARATSUBA_N - 1) {
       result_d01[i] = result_d01[i].wrapping_sub(result_final[i].wrapping_add(result_final[i + KARATSUBA_N]));
    }

    for i in 0..(KARATSUBA_N - 1) {
        result_final[i + KARATSUBA_N / 2] = result_final[i + KARATSUBA_N / 2].wrapping_add(result_d01[i]);
    }
}

fn toom_cook_4way(a1: &[i16], b1: &[i16], result: &mut [i16]) {
    let inv3: i16 = -21845;
    let inv9: i16 = -29127;
    let inv15: i16 = -4369;

    let mut aw1 = [0i16; N_SB];
    let mut aw2 = [0i16; N_SB];
    let mut aw3 = [0i16; N_SB];
    let mut aw4 = [0i16; N_SB];
    let mut aw5 = [0i16; N_SB];
    let mut aw6 = [0i16; N_SB];
    let mut aw7 = [0i16; N_SB];

    let mut bw1 = [0i16; N_SB];
    let mut bw2 = [0i16; N_SB];
    let mut bw3 = [0i16; N_SB];
    let mut bw4 = [0i16; N_SB];
    let mut bw5 = [0i16; N_SB];
    let mut bw6 = [0i16; N_SB];
    let mut bw7 = [0i16; N_SB];

    let mut w1 = [0i16; N_SB_RES];
    let mut w2 = [0i16; N_SB_RES];
    let mut w3 = [0i16; N_SB_RES];
    let mut w4 = [0i16; N_SB_RES];
    let mut w5 = [0i16; N_SB_RES];
    let mut w6 = [0i16; N_SB_RES];
    let mut w7 = [0i16; N_SB_RES];

    let a0 = &a1[0..N_SB];
    let a1_slice = &a1[N_SB..2*N_SB];
    let a2 = &a1[2*N_SB..3*N_SB];
    let a3 = &a1[3*N_SB..4*N_SB];

    let b0 = &b1[0..N_SB];
    let b1_slice = &b1[N_SB..2*N_SB];
    let b2 = &b1[2*N_SB..3*N_SB];
    let b3 = &b1[3*N_SB..4*N_SB];

    for j in 0..N_SB {
        let r0 = a0[j];
        let r1 = a1_slice[j];
        let r2 = a2[j];
        let r3 = a3[j];
        let r4 = r0.wrapping_add(r2);
        let r5 = r1.wrapping_add(r3);
        let r6 = r4.wrapping_add(r5);
        let r7 = r4.wrapping_sub(r5);
        aw3[j] = r6;
        aw4[j] = r7;
        let r4 = (((r0 << 2).wrapping_add(r2)) << 1) as i16;
        let r5 = ((r1 << 2).wrapping_add(r3)) as i16;
        let r6 = r4.wrapping_add(r5);
        let r7 = r4.wrapping_sub(r5);
        aw5[j] = r6;
        aw6[j] = r7;
        let r4 = ((r3 << 3).wrapping_add(r2 << 2).wrapping_add(r1 << 1).wrapping_add(r0)) as i16;
        aw2[j] = r4;
        aw7[j] = r0;
        aw1[j] = r3;
    }

    for j in 0..N_SB {
        let r0 = b0[j];
        let r1 = b1_slice[j];
        let r2 = b2[j];
        let r3 = b3[j];
        let r4 = r0.wrapping_add(r2);
        let r5 = r1.wrapping_add(r3);
        let r6 = r4.wrapping_add(r5);
        let r7 = r4.wrapping_sub(r5);
        bw3[j] = r6;
        bw4[j] = r7;
        let r4 = (((r0 << 2).wrapping_add(r2)) << 1) as i16;
        let r5 = ((r1 << 2).wrapping_add(r3)) as i16;
        let r6 = r4.wrapping_add(r5);
        let r7 = r4.wrapping_sub(r5);
        bw5[j] = r6;
        bw6[j] = r7;
       let r4 = ((r3 << 3).wrapping_add(r2 << 2).wrapping_add(r1 << 1).wrapping_add(r0)) as i16;
        bw2[j] = r4;
        bw7[j] = r0;
        bw1[j] = r3;
    }

    karatsuba_simple(&aw1, &bw1, &mut w1);
    karatsuba_simple(&aw2, &bw2, &mut w2);
    karatsuba_simple(&aw3, &bw3, &mut w3);
    karatsuba_simple(&aw4, &bw4, &mut w4);
    karatsuba_simple(&aw5, &bw5, &mut w5);
    karatsuba_simple(&aw6, &bw6, &mut w6);
    karatsuba_simple(&aw7, &bw7, &mut w7);

    for i in 0..N_SB_RES {
        let r0 = w1[i];
        let r1 = w2[i];
        let r2 = w3[i];
        let r3 = w4[i];
        let r4 = w5[i];
        let r5 = w6[i];
        let r6 = w7[i];

        let r1 = r1.wrapping_add(r4);
        let r5 = r5.wrapping_sub(r4);
        let r3 = ((r3.wrapping_sub(r2)) >> 1) as i16;
        let r4 = r4.wrapping_sub(r0);
        let r4 = r4.wrapping_sub((r6 << 6) as i16);
        let r4 = ((r4 << 1) as i16).wrapping_add(r5);
        let r2 = r2.wrapping_add(r3);
        let r1 = r1.wrapping_sub(((r2 << 6) as i16).wrapping_add(r2));
        let r2 = r2.wrapping_sub(r6);
        let r2 = r2.wrapping_sub(r0);
        let r1 = r1.wrapping_add((45 * r2) as i16);
        let r4 = ((((r4.wrapping_sub((r2 << 3) as i16)) as i64 * inv3 as i64) >> 3) as i32) as i16;
        let r5 = r5.wrapping_add(r1);
        let r1 = ((((r1.wrapping_add((r3 << 4) as i16)) as i64 * inv9 as i64) >> 1) as i32) as i16;
        let r3 = (-(r3.wrapping_add(r1))) as i16;
        let r5 = ((((30 * r1 as i32 - r5 as i32) as i64 * inv15 as i64) >> 2) as i32) as i16;
        let r2 = r2.wrapping_sub(r4);
        let r1 = r1.wrapping_sub(r5);

        result[i] = result[i].wrapping_add(r6);
        result[i + 64] = result[i + 64].wrapping_add(r5);
        result[i + 128] = result[i + 128].wrapping_add(r4);
        result[i + 192] = result[i + 192].wrapping_add(r3);
        result[i + 256] = result[i + 256].wrapping_add(r2);
        result[i + 320] = result[i + 320].wrapping_add(r1);
        result[i + 384] = result[i + 384].wrapping_add(r0);
    }
}

pub fn poly_mul_acc(a: &[i16; N], b: &[i16; N], res: &mut [i16; N]) {
    let mut c = [0i16; 2 * N];
    toom_cook_4way(a, b, &mut c);
    for i in 0..N {
        res[i] = res[i].wrapping_add(c[i].wrapping_sub(c[i + N]));
    }
}
