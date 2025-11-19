pub fn verify(a: &[u8], b: &[u8], len: usize) -> i32 {
    let mut r: u8 = 0;
    for i in 0..len {
        r |= a[i] ^ b[i];
    }
    ((r as u64).wrapping_neg() >> 63) as i32
}

pub fn cmov(r: &mut [u8], x: &[u8], len: usize, mut b: u8) {
    b = b.wrapping_neg();
    for i in 0..len {
        r[i] ^= b & (r[i] ^ x[i]);
    }
}
