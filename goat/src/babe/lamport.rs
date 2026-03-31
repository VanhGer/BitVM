use bitcoin::hashes::{hash160, Hash};
use bitvm::treepp::*;
use rand::RngCore;

/// Number of bit positions in the Lamport signature.
pub const N: usize = 508;

/// Secret key for one bit position.
pub type SecretKeyBit = [u8; 16];

/// HASH160 of the secret key.
pub type PublicKeyBit = [u8; 20];

pub type Delta = [u8; 16];

/// Full Lamport secret key.
pub struct LamportSecretKey {
    pub sk0: Vec<SecretKeyBit>,
    pub delta: Delta,
}

impl LamportSecretKey {
    pub fn new() -> Self {
        let mut rng = rand::thread_rng();

        let mut delta = [0u8; 16];
        delta[15] = 1;
        rng.fill_bytes(&mut delta);

        let sk0: Vec<SecretKeyBit> = (0..N)
            .map(|_| {
                let mut key = [0u8; 16];
                rng.fill_bytes(&mut key);
                key
            })
            .collect();

        Self { sk0, delta }
    }

    pub fn sk1(&self, i: usize) -> SecretKeyBit {
        std::array::from_fn(|j| self.sk0[i][j] ^ self.delta[j])
    }
}

/// Full Lamport public key
pub struct LamportPublicKey {
    pub pk0: Vec<PublicKeyBit>,
    pub pk1: Vec<PublicKeyBit>,
}

impl LamportPublicKey {
    pub fn new(sk: &LamportSecretKey) -> Self {
        Self {
            pk0: sk.sk0.iter().map(|k| hash160_bytes(k)).collect(),
            pk1: (0..N).map(|i| hash160_bytes(&sk.sk1(i))).collect(),
        }
    }
}

/// A Lamport signature: N revealed labels (one per bit position).
pub type LamportSignature = Vec<SecretKeyBit>;

fn hash160_bytes(msg: &[u8]) -> PublicKeyBit {
    hash160::Hash::hash(msg).to_byte_array()
}

/// Produce a Lamport signature for the given N-bit message.
pub fn sign(sk: &LamportSecretKey, bits: &[bool]) -> LamportSignature {
    assert_eq!(bits.len(), N, "bits length must be {N}");
    bits.iter()
        .enumerate()
        .map(|(i, &bit)| if bit { sk.sk1(i) } else { sk.sk0[i] })
        .collect()
}

/// Bitcoin script that verifies a Lamport signature (CheckLampSig, Eq. 15 in BABE).
/// Stack input (bottom → top): `sig[0], sig[1], ..., sig[N-1]`
pub fn check_lampsig_script(pk: &LamportPublicKey) -> Script {
    script! {
        // sig[N-1] is on top; process from i=N-1 down to i=0
        for i in (0..N).rev() {
            OP_HASH160
            OP_DUP
            { pk.pk0[i].to_vec() }
            OP_EQUAL
            OP_SWAP
            { pk.pk1[i].to_vec() }
            OP_EQUAL
            OP_BOOLOR
            OP_VERIFY
        }
        OP_TRUE
    }
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_lamport_flow() {
        let sk = LamportSecretKey::new();
        let pk = LamportPublicKey::new(&sk);

        // Verify free-XOR property: sk1(i) = sk0[i] XOR delta
        for i in 0..N {
            let expected: SecretKeyBit = std::array::from_fn(|j| sk.sk0[i][j] ^ sk.delta[j]);
            assert_eq!(sk.sk1(i), expected, "free-XOR violated at position {i}");
        }

        // Random N-bit message
        let mut rng = rand::thread_rng();
        let bits: Vec<bool> = (0..N).map(|_| rng.next_u32() % 2 == 1).collect();

        let sig = sign(&sk, &bits);
        assert_eq!(sig.len(), N);

        // Push sig[0..N] onto the stack (sig[N-1] ends up on top), then verify
        let full_script = script! {
            for i in 0..N {
                { sig[i].to_vec() }
            }
            { check_lampsig_script(&pk) }
        };

        let result = execute_script(full_script);
        assert!(result.success, "valid Lamport signature should verify");
        assert_eq!(result.final_stack.len(), 1);
    }

    #[test]
    fn test_wrong_label_rejected() {
        let sk = LamportSecretKey::new();
        let pk = LamportPublicKey::new(&sk);

        let bits: Vec<bool> = vec![false; N];
        let mut sig = sign(&sk, &bits);

        // Corrupt one label
        sig[0][0] ^= 2;

        let full_script = script! {
            for i in 0..N {
                { sig[i].to_vec() }
            }
            { check_lampsig_script(&pk) }
        };

        let result = execute_script(full_script);
        assert!(!result.success, "corrupted label should be rejected");
    }
}