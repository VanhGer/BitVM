use std::ops::Range;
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

/// Bitcoin script for one half of the split CheckLampSigsMatch (Eq. 16 in BABE paper).
/// ## Stack input (bottom → top)
/// `L_{start}, ..., L_{end-1}, u_{start}, ..., u_{end-1}`
/// ## Stack depth
/// Peak depth = `2 * range.len() + 2` (from the OP_2DUP per iteration).
/// For `range.len() = N/2 = 254`: peak = 510 items — well within Bitcoin's 1000-item limit.
pub fn check_half_lamp_sigs_match(
    pk_a: &LamportPublicKey,
    pk_b: &LamportPublicKey,
    range: Range<usize>,
) -> Script {
    let len = range.len();
    let start = range.start;

    assert_eq!(len, N / 2, "expected half-range of length {}", N / 2);

    script! {
        // Stack at entry (bottom → top):
        //   L_{start}, ..., L_{start+len-1}, u_{start}, ..., u_{start+len-1}
        for idx in (0..len).rev() {
            // u_{start+idx} is TOS.
            OP_HASH160                                           // → h_u
            // L_{start+idx} is now (idx + 1) positions below TOS:
            // positions 0..idx hold the remaining u-section, position idx+1 holds L.
            { (idx + 1) as u32 } OP_ROLL                        // → h_u, L_{start+idx}
            OP_HASH160                                           // → h_u, h_L
            OP_2DUP
            // → h_u, h_L, h_u, h_L
            // Case bit = 0: HASH160(L) == pkA0  AND  HASH160(u) == pkB0
            { pk_a.pk0[start + idx].to_vec() } OP_EQUAL         // h_u, h_L, h_u, (h_L==pkA0)
            OP_SWAP                                              // h_u, h_L, (h_L==pkA0), h_u
            { pk_b.pk0[start + idx].to_vec() } OP_EQUAL         // h_u, h_L, (h_L==pkA0), (h_u==pkB0)
            OP_BOOLAND                                           // h_u, h_L, case0
            OP_ROT                                               // h_L, case0, h_u
            OP_ROT                                               // case0, h_u, h_L

            // Case bit = 1: HASH160(L) == pkA1  AND  HASH160(u) == pkB1
            { pk_a.pk1[start + idx].to_vec() } OP_EQUAL         // case0, h_u, (h_L==pkA1)
            OP_SWAP                                              // case0, (h_L==pkA1), h_u
            { pk_b.pk1[start + idx].to_vec() } OP_EQUAL         // case0, (h_L==pkA1), (h_u==pkB1)
            OP_BOOLAND                                           // case0, case1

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

    fn setup() -> (LamportSecretKey, LamportPublicKey, LamportSecretKey, LamportPublicKey, Vec<bool>) {
        let mut rng = rand::thread_rng();
        let sk_a = LamportSecretKey::new();
        let pk_a = LamportPublicKey::new(&sk_a);
        let sk_b = LamportSecretKey::new();
        let pk_b = LamportPublicKey::new(&sk_b);
        let bits: Vec<bool> = (0..N).map(|_| rng.next_u32() % 2 == 1).collect();
        (sk_a, pk_a, sk_b, pk_b, bits)
    }

    fn run_half(
        sig_a: &[[u8; 16]],
        sig_b: &[[u8; 16]],
        pk_a: &LamportPublicKey,
        pk_b: &LamportPublicKey,
        range: Range<usize>,
    ) -> bool {
        let script = script! {
            // Witness layout: L_{start},...,L_{end-1}, u_{start},...,u_{end-1}
            for i in range.clone() {
                { sig_a[i].to_vec() }
            }
            for i in range.clone() {
                { sig_b[i].to_vec() }
            }
            { check_half_lamp_sigs_match(pk_a, pk_b, range) }
        };
        execute_script(script).success
    }

    /// CA_1: first half (0..N/2) with matching signatures.
    #[test]
    fn test_ca1_valid() {
        let (sk_a, pk_a, sk_b, pk_b, bits) = setup();
        let sig_a = sign(&sk_a, &bits);
        let sig_b = sign(&sk_b, &bits);
        assert!(run_half(&sig_a, &sig_b, &pk_a, &pk_b, 0..N / 2));
    }

    /// CA_2: second half (N/2..N) Lamport check passes.
    #[test]
    fn test_ca2_lampsigs_match_valid() {
        let (sk_a, pk_a, sk_b, pk_b, bits) = setup();
        let sig_a = sign(&sk_a, &bits);
        let sig_b = sign(&sk_b, &bits);
        assert!(run_half(&sig_a, &sig_b, &pk_a, &pk_b, N / 2..N));
    }

    /// Mismatched bit at position 0 must be rejected by CA_1.
    #[test]
    fn test_ca1_bit_mismatch_rejected() {
        let (sk_a, pk_a, sk_b, pk_b, bits) = setup();
        let sig_a = sign(&sk_a, &bits);
        // B signs the flipped version of bit 0
        let mut bits_b = bits.clone();
        bits_b[0] = !bits_b[0];
        let sig_b = sign(&sk_b, &bits_b);
        assert!(!run_half(&sig_a, &sig_b, &pk_a, &pk_b, 0..N / 2));
    }

    /// Mismatched bit at position N/2 must be rejected by CA_2.
    #[test]
    fn test_ca2_bit_mismatch_rejected() {
        let (sk_a, pk_a, sk_b, pk_b, bits) = setup();
        let sig_a = sign(&sk_a, &bits);
        let mut bits_b = bits.clone();
        bits_b[N / 2] = !bits_b[N / 2];
        let sig_b = sign(&sk_b, &bits_b);
        assert!(!run_half(&sig_a, &sig_b, &pk_a, &pk_b, N / 2..N));
    }
}