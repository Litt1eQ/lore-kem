use sha3::{Shake256, digest::{Update, ExtendableOutput, XofReader}};

pub struct Shake256Drbg {
    #[allow(dead_code)]
    key: [u8; 32],
    v: [u8; 16],
}

impl Shake256Drbg {
    pub fn new(seed: &[u8; 48]) -> Self {
        let mut key = [0u8; 32];
        let mut v = [0u8; 16];

        let mut hasher = Shake256::default();
        hasher.update(seed);
        let mut reader = hasher.finalize_xof();
        reader.read(&mut key);

        let mut hasher = Shake256::default();
        hasher.update(seed);
        let mut reader = hasher.finalize_xof();
        reader.read(&mut v);

        Self { key, v }
    }

    fn increment_v(&mut self) {
        for i in (0..16).rev() {
            if self.v[i] == 0xff {
                self.v[i] = 0x00;
            } else {
                self.v[i] += 1;
                break;
            }
        }
    }

    pub fn generate(&mut self, output: &mut [u8]) {
        let mut offset = 0;

        while offset < output.len() {
            self.increment_v();

            let mut hasher = Shake256::default();
            hasher.update(&self.v);
            let mut reader = hasher.finalize_xof();

            let mut block = [0u8; 16];
            reader.read(&mut block);

            let to_copy = (output.len() - offset).min(16);
            output[offset..offset + to_copy].copy_from_slice(&block[..to_copy]);
            offset += to_copy;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_drbg_basic() {
        let seed = [0x42u8; 48];
        let mut drbg = Shake256Drbg::new(&seed);

        let mut output1 = [0u8; 32];
        let mut output2 = [0u8; 32];

        drbg.generate(&mut output1);
        drbg.generate(&mut output2);

        assert_ne!(output1, output2);

        let mut drbg2 = Shake256Drbg::new(&seed);
        let mut output3 = [0u8; 32];
        drbg2.generate(&mut output3);
        assert_eq!(output1, output3);
    }

    #[test]
    fn test_drbg_increment_v() {
        let mut drbg = Shake256Drbg::new(&[0u8; 48]);

        drbg.v = [0; 16];
        drbg.v[15] = 5;
        drbg.increment_v();
        assert_eq!(drbg.v[15], 6);

        drbg.v = [0; 16];
        drbg.v[15] = 0xff;
        drbg.increment_v();
        assert_eq!(drbg.v[15], 0);
        assert_eq!(drbg.v[14], 1);

        drbg.v = [0; 16];
        drbg.v[15] = 0xff;
        drbg.v[14] = 0xff;
        drbg.increment_v();
        assert_eq!(drbg.v[15], 0);
        assert_eq!(drbg.v[14], 0);
        assert_eq!(drbg.v[13], 1);
    }
}
