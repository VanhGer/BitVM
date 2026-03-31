use std::ops::Range;

use bitcoin::hashes::{hash160, Hash};
use bitvm::treepp::*;

use super::lamport::{LamportPublicKey, N};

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

            OP_2DUP                                              // → h_u, h_L, h_u, h_L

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
    use rand::RngCore;

    use super::*;
    use super::super::lamport::{sign, LamportSecretKey, LamportPublicKey, N};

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
