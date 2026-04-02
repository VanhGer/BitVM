use ark_bn254::{Bn254, Fr, G1Affine};
use ark_crypto_primitives::snark::{CircuitSpecificSetupSNARK, SNARK};
use ark_ff::PrimeField;
use ark_relations::lc;
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError};
use ark_serialize::CanonicalDeserialize;
use bitvm::treepp::*;
use rand::{Rng, RngCore, SeedableRng};
use rand::prelude::IteratorRandom;
use verifiable_circuit_babe::babe::{babe_prover_assert, babe_prover_verify_setup, babe_prover_wrongly_challenged_cac, babe_verifier_cac_setup, babe_verifier_challenge_assert_cac, babe_verifier_open_and_solder, BabeBtcSig, ProverSetupState, VerifierPresigs, VerifierSetupState};
use verifiable_circuit_babe::gc::generate_and_write_fresh_circuit;
use verifiable_circuit_babe::lamport::{lamport_keygen, lamport_verify};
use verifiable_circuit_babe::transactions::TxChallengeAssertWitness;
use verifiable_circuit_babe::utils::derive_hashlock;

use super::lamport::{check_half_lamp_sigs_match, check_lampsig_script, LamportPublicKey, N};
use super::script::check_hash_lock_script;

#[derive(Copy, Clone)]
pub struct DummyMulCircuit<F: PrimeField> {
    pub a: Option<F>,
    pub b: Option<F>,
}

impl<F: PrimeField> ConstraintSynthesizer<F> for DummyMulCircuit<F> {
    fn generate_constraints(self, cs: ConstraintSystemRef<F>) -> Result<(), SynthesisError> {
        let a = cs.new_witness_variable(|| self.a.ok_or(SynthesisError::AssignmentMissing))?;
        let b = cs.new_witness_variable(|| self.b.ok_or(SynthesisError::AssignmentMissing))?;
        let c = cs.new_input_variable(|| Ok(self.a.unwrap() * self.b.unwrap()))?;
        cs.enforce_constraint(lc!() + a, lc!() + b, lc!() + c)?;
        Ok(())
    }
}
pub fn run_babe_with_script() {
    let mut rng = rand_chacha::ChaCha12Rng::seed_from_u64(42);
    let a = Fr::from(7u64);
    let b = Fr::from(9u64);

    let (groth16_pk, vk) = ark_groth16::Groth16::<Bn254>::setup(
        DummyMulCircuit::<Fr> { a: Some(a), b: Some(b) }, &mut rng,
    ).expect("groth16 setup");
    let proof = ark_groth16::Groth16::<Bn254>::prove(
        &groth16_pk,
        DummyMulCircuit::<Fr> { a: Some(a), b: Some(b) },
        &mut rng,
    ).expect("groth16 prove");
    let public_inputs = vec![a * b];

    // Verifier setup
    let (verifier, package) = babe_verifier_cac_setup(&vk, &public_inputs);

    // Prover choose finalized indices
    let finalized_indices = (0..10_usize).choose_multiple(&mut rng, 4);

    let (opened, finalized, soldering, hash_temp_val) = babe_verifier_open_and_solder(&verifier, &finalized_indices);

    // Prover verifies everything.
    babe_prover_verify_setup(&package, &opened, &finalized, &soldering, &vk, &public_inputs)
        .expect("prover setup verification failed");

    println!("Prover: generating Lamport signature...");
    let (lsk_p, lpk_p) = lamport_keygen(&mut rng);

    // Verifier choose base instance and finalized h_msg

    let base_idx = finalized_indices[0];
    let base_inst = &verifier.instances[base_idx];
    let base_inst_epk = package.commits[base_idx].epk.clone();
    let h_msgs_p: Vec<[u8; 20]> = finalized_indices.iter().map(|&idx| package.commits[idx].h_msg).collect();

    // CheckLampSig script for assert Transaction, where Pk = lpk_p
    let new_lpk_p = LamportPublicKey {
        pk0: lpk_p.0.iter().map(|s| s[0]).collect(),
        pk1: lpk_p.0.iter().map(|s| s[1]).collect(),
    };
    let check_lamp_sig_script: Script = check_lampsig_script(&new_lpk_p);

    let new_lpk_v = LamportPublicKey {
        pk0: base_inst_epk.iter().map(|s| s[0]).collect(),
        pk1: base_inst_epk.iter().map(|s| s[1]).collect(),
    };
    let check_half_lamp_sigs_match_script_1: Script = check_half_lamp_sigs_match(&new_lpk_p, &new_lpk_v, 0..N/2);
    let check_half_lamp_sigs_match_script_2: Script = check_half_lamp_sigs_match(&new_lpk_p, &new_lpk_v, N/2..N);
    // CA_2 connector: verifies HASH160(input) == hash_temp_val
    let temp_val_hashlock = script! {
        OP_HASH160
        { hash_temp_val.to_vec() }
        OP_EQUALVERIFY
        OP_TRUE
    };

    // HashLock for the 4 finalized msgs (WronglyChallenged Tx)
    let h_msgs_arr: [[u8; 20]; 4] = h_msgs_p.clone().try_into().unwrap();
    let finalized_msg_hashlock = check_hash_lock_script(h_msgs_arr);

    // Proving
    // Assert: Prover posts π₁ + Lamport sig on-chain.
    let assert_witness = babe_prover_assert(&proof, &lsk_p);
    let full_check_lamp_sig_script = script! {
        for i in 0..assert_witness.lamport_sig.0.len() {
            {assert_witness.lamport_sig.0[i].to_vec()}
        }
        {check_lamp_sig_script}
    };
    let result = execute_script(full_check_lamp_sig_script);
    assert!(result.success, "valid Lamport signature should verify");
    assert_eq!(result.final_stack.len(), 1);
    println!("Script: CheckLampSig script executed successfully, Lamport signature is valid.");

    // ChallengeAssert: Verifier verifies Lamport sig and reveals base-instance labels.
    let pi1 = G1Affine::deserialize_compressed(assert_witness.pi1.as_slice()).unwrap();
    println!("Verifier: Checking the Lamport signature in tx_Assert witness against pi1 and lpk_P...");
    if !lamport_verify(&lpk_p, &pi1, &assert_witness.lamport_sig) {
        panic!("Lamport signature verification failed in tx_ChallengeAssert");
    }

    // Derive labels from the base instance (finalized_indices[0]).
    let all_labels = base_inst.compute_pi1_labels_based_on_value(pi1);
    // all_labels[0..2] are constant-wire labels; [2..] are π₁ input labels.
    let input_labels: Vec<[u8; 16]> = all_labels[2..].iter().map(|s| s.0).collect();

    let challenge_witness = TxChallengeAssertWitness {
        input_labels,
        lamport_sig: assert_witness.lamport_sig.clone(),
        sig_v: BabeBtcSig::VerifierLiveSig,
        sig_p: BabeBtcSig::ProverPresigChallengeAssert,
    };
    let temp_value = verifier.temp_val;

    // CA_1: CheckLampSigsMatch for first half (0..N/2)
    // Stack: lamport_sig[0..N/2] (L, checked vs lpk_p), then input_labels[0..N/2] (u, checked vs lpk_v)
    let lsig = &challenge_witness.lamport_sig.0;
    let inp  = &challenge_witness.input_labels;
    let ca1_result = execute_script(script! {
        for i in 0..N/2 { { lsig[i].to_vec() } }
        for i in 0..N/2 { { inp[i].to_vec()  } }
        { check_half_lamp_sigs_match_script_1 }
    });
    assert!(ca1_result.success, "CA_1 CheckLampSigsMatch failed");

    // CA_2: CheckLampSigsMatch for second half (N/2..N)
    let ca2_result = execute_script(script! {
        for i in N/2..N { { lsig[i].to_vec() } }
        for i in N/2..N { { inp[i].to_vec()  } }
        { check_half_lamp_sigs_match_script_2 }
    });
    assert!(ca2_result.success, "CA_2 CheckLampSigsMatch failed");

    // CA_2 connector: temp_value must hash to hash_temp_val
    let temp_result = execute_script(script! {
        { temp_value.to_vec() }
        { temp_val_hashlock }
    });
    assert!(temp_result.success, "CA_2 temp_value hashlock failed");

    println!("Script: CheckLampSigsMatch run successfully");
    // WronglyChallenged: Prover evaluates GC (base first, then non-base if needed).
    println!("Prover: Finding msg...");

    let prover_state = ProverSetupState {
        lsk_p,
        finalized,
        soldering,
        h_msgs: h_msgs_p.clone(),
        presigs_v: VerifierPresigs {
            sig_assert: BabeBtcSig::VerifierPresigAssert,
            sig_withdraw: BabeBtcSig::VerifierPresigWithdraw,
        },
    };

    let (wc_witness, instance_id) = babe_prover_wrongly_challenged_cac(
        &challenge_witness,
        &proof,
        &prover_state,
    ).expect("failed to find valid msg");

    let hashlock_result = execute_script(script! {
        { wc_witness.msg.to_vec() }
        { finalized_msg_hashlock }
    });
    assert!(hashlock_result.success, "Hashlock check for finalized msgs failed with found msg)");
    println!("Script: checking the valid message");

    println!("Prover: posting tx_WronglyChallenged...");

    // Sanity: msg must satisfy the on-chain hashlock.
    let finalized_id = prover_state.finalized.iter().position(|d| d.index == instance_id).unwrap();
    assert_eq!(
        derive_hashlock(&wc_witness.msg),
        prover_state.h_msgs[finalized_id],
        "decrypted msg does not match h_msg"
    );
}

#[test]
fn test_babe_script() {
    generate_and_write_fresh_circuit();
    run_babe_with_script();
}