//! Quai's Kaspa MuHash3072 accumulator. Inputs are already consensus-encoded
//! UTXO/coinbase-lockup hashes; byte order and domain keys match go-muhash v0.0.4.
use blake2::{
    digest::{consts::U32, Mac},
    Blake2bMac,
};
use chacha20::{
    cipher::{KeyIvInit, StreamCipher},
    ChaCha20,
};
use num_bigint::BigUint;
use quai_primitives::Hash;
use std::sync::{Arc, LazyLock, OnceLock};
fn prime() -> &'static BigUint {
    static P: LazyLock<BigUint> =
        LazyLock::new(|| (BigUint::from(1u8) << 3072usize) - BigUint::from(1_103_717u32));
    &P
}
fn keyed(key: &[u8], input: &[u8]) -> Hash {
    // The keys are the constants b"MuHashElement" and b"MuHashFinalize";
    // BLAKE2b refuses only keys longer than 64 bytes.
    let Ok(mut m) = <Blake2bMac<U32> as Mac>::new_from_slice(key) else {
        return [0u8; 32];
    };
    m.update(input);
    m.finalize().into_bytes().into()
}
fn element(data: &[u8]) -> BigUint {
    let key = keyed(b"MuHashElement", data);
    let nonce = [0; 12];
    let mut stream = ChaCha20::new((&key).into(), (&nonce).into());
    let mut bytes = [0; 384];
    stream.apply_keystream(&mut bytes);
    BigUint::from_bytes_le(&bytes) % prime()
}
/// Only removals change the denominator. Share a single inverse across
/// repeated parent/child root checks, adds and immutable fork snapshots.
/// A replacement divisor always starts with a fresh cache.
#[derive(Debug)]
struct Divisor {
    value: BigUint,
    inverse: OnceLock<BigUint>,
}
impl Divisor {
    fn new(value: BigUint) -> Arc<Self> {
        Arc::new(Self {
            value,
            inverse: OnceLock::new(),
        })
    }
    fn inverse(&self) -> &BigUint {
        self.inverse.get_or_init(|| {
            // Like go-muhash v0.0.4 Divide, invert public field elements
            // directly. Preserve the original exponentiation for zero.
            let p = prime();
            self.value
                .modinv(p)
                .unwrap_or_else(|| self.value.modpow(&(p - 2u8), p))
        })
    }
}
impl PartialEq for Divisor {
    fn eq(&self, rhs: &Self) -> bool {
        self.value == rhs.value
    }
}
impl Eq for Divisor {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MuHash {
    numerator: BigUint,
    denominator: Arc<Divisor>,
}
impl Default for MuHash {
    fn default() -> Self {
        Self {
            numerator: BigUint::from(1u8),
            denominator: Divisor::new(BigUint::from(1u8)),
        }
    }
}
impl MuHash {
    pub fn add(&mut self, data: &[u8]) {
        self.numerator = (&self.numerator * element(data)) % prime();
    }
    pub fn remove(&mut self, data: &[u8]) {
        self.denominator = Divisor::new((&self.denominator.value * element(data)) % prime());
    }
    pub fn combine(&mut self, other: &Self) {
        self.numerator = (&self.numerator * &other.numerator) % prime();
        if other.denominator.value != BigUint::from(1u8) {
            self.denominator =
                Divisor::new((&self.denominator.value * &other.denominator.value) % prime());
        }
    }
    pub fn serialize(&self) -> [u8; 384] {
        let bytes = if self.denominator.value == BigUint::from(1u8) {
            self.numerator.to_bytes_le()
        } else {
            ((&self.numerator * self.denominator.inverse()) % prime()).to_bytes_le()
        };
        let mut out = [0; 384];
        out[..bytes.len()].copy_from_slice(&bytes);
        out
    }
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() != 384 {
            return Err("MuHash encoding must contain 384 bytes".into());
        }
        let value = BigUint::from_bytes_le(bytes);
        if &value >= prime() {
            return Err("MuHash field overflow".into());
        }
        Ok(Self {
            numerator: value,
            denominator: Divisor::new(BigUint::from(1u8)),
        })
    }
    pub fn hash(&self) -> Hash {
        keyed(b"MuHashFinalize", &self.serialize())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn original(m: &MuHash) -> [u8; 384] {
        let p = (BigUint::from(1u8) << 3072usize) - BigUint::from(1_103_717u32);
        let inverse = m.denominator.value.modpow(&(&p - 2u8), &p);
        let bytes = ((&m.numerator * inverse) % p).to_bytes_le();
        let mut expected = [0; 384];
        expected[..bytes.len()].copy_from_slice(&bytes);
        expected
    }
    #[test]
    fn inverse_and_cache_preserve_the_original_field_encoding() {
        let mut m = MuHash::default();
        for n in 0u64..32 {
            m.add(&n.to_le_bytes());
            m.remove(&n.wrapping_mul(7).to_be_bytes());
            let untouched = m.clone();
            assert!(m.denominator.inverse.get().is_none());
            let expected = original(&m);
            assert_eq!(m.serialize(), expected);
            assert_eq!(untouched.hash(), keyed(b"MuHashFinalize", &expected));
            assert!(untouched.denominator.inverse.get().is_some());
            m.add(b"new output");
            assert!(Arc::ptr_eq(&m.denominator, &untouched.denominator));
            assert_eq!(m.serialize(), original(&m));
            if n % 4 == 0 {
                m.combine(&untouched);
                assert!(!Arc::ptr_eq(&m.denominator, &untouched.denominator));
                assert_eq!(m.serialize(), original(&m));
            }
            assert_eq!(untouched.serialize(), expected);
        }
        for d in [BigUint::ZERO, BigUint::from(1u8), prime() - 1u8] {
            m.denominator = Divisor::new(d.clone());
            let mut cold = m.clone();
            cold.denominator = Divisor::new(d);
            assert_eq!(m.serialize(), original(&m));
            assert_eq!(cold, m);
        }
    }
    #[test]
    fn removal_and_combination_match_go_muhash_v0_0_4() {
        let mut left = MuHash::default();
        left.add(b"quai");
        left.remove(b"qi");
        assert_eq!(
            quai_primitives::encode_hex(&left.hash()),
            "0xbf13dfcb2b9eb7e985ee5c7c96a01def567a5e075c0709ad1e3f6024ce3e2425"
        );
        let mut right = left.clone();
        right.remove(b"spent");
        left.add(b"unspent");
        left.combine(&right);
        assert_eq!(
            quai_primitives::encode_hex(&left.hash()),
            "0x3bc22e02a46697359b22a84c2d47e92ef8ab4d7712650f35e9b1f861dfbeda74"
        );
    }
    #[test]
    fn empty_accumulator_matches_the_go_genesis_commitment() {
        assert_eq!(
            quai_primitives::encode_hex(&MuHash::default().hash()),
            "0x544eb3142c000f0ad2c76ac41f4222abbababed830eeafee4b6dc56b52d5cac0"
        );
    }
    #[test]
    fn removing_a_spent_element_and_reordering_preserve_commitments() {
        let mut a = MuHash::default();
        a.add(b"first");
        a.add(b"second");
        a.remove(b"first");
        let mut b = MuHash::default();
        b.add(b"second");
        assert_eq!(a.serialize(), b.serialize());
        let bytes = a.serialize();
        assert_eq!(MuHash::from_bytes(&bytes).unwrap().hash(), b.hash());
    }
}
