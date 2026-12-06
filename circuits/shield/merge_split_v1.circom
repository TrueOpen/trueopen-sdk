pragma circom 2.2.0;

include "./shield_common.circom";

// MergeSplitShield consolidates or splits up to N_IN input notes into up to N_OUT output notes,
// enforcing that every input and output shares the exact same (deposit_addr, pk) and value is conserved.
// Slot 0 input must be real (amount > 0); slots 1..N_IN-1 may be dummy (amount == 0) to allow 1-to-2 splits.
// Any output slot with out_amount == 0 produces output_commitment == 0 (skipped by chain).
//
// Public input order (N_IN + N_OUT + 3):
//   [merkle_root, nullifiers[0..N_IN-1], output_commitments[0..N_OUT-1], relay_fee, binding_hash_fr]
template MergeSplitShield(DEPTH, N_IN, N_OUT) {
    // Public inputs (exact order required by x/shield)
    signal input merkle_root;
    signal input nullifiers[N_IN];
    signal input output_commitments[N_OUT];
    signal input relay_fee;
    signal input binding_hash_fr;

    // Private witnesses
    signal input sk;
    signal input deposit_addr;
    signal input in_amount[N_IN];
    signal input in_rho[N_IN];
    signal input in_salt[N_IN];
    signal input in_leaf_index[N_IN];
    signal input in_path_elements[N_IN][DEPTH];
    signal input out_amount[N_OUT];
    signal input out_rho[N_OUT];

    component keys = DeriveShieldKeys();
    keys.sk <== sk;

    component addrBits = Num2Bits(160);
    addrBits.in <== deposit_addr;

    component feeBits = Num2Bits(64);
    feeBits.in <== relay_fee;

    component inputs[N_IN];
    signal sumIn[N_IN + 1];
    sumIn[0] <== 0;
    for (var i = 0; i < N_IN; i++) {
        inputs[i] = VerifyInputNote(DEPTH, i == 0 ? 0 : 1);
        inputs[i].merkle_root <== merkle_root;
        inputs[i].deposit_addr <== deposit_addr;
        inputs[i].pk <== keys.pk;
        inputs[i].nk <== keys.nk;
        inputs[i].nullifier <== nullifiers[i];
        inputs[i].amount <== in_amount[i];
        inputs[i].rho <== in_rho[i];
        inputs[i].salt <== in_salt[i];
        inputs[i].leaf_index <== in_leaf_index[i];
        for (var d = 0; d < DEPTH; d++) {
            inputs[i].path_elements[d] <== in_path_elements[i][d];
        }
        sumIn[i + 1] <== sumIn[i] + in_amount[i];
    }

    // Enforce pairwise-distinct nullifiers inside the circuit so the circuit is
    // self-sound even without external duplicate-nullifier admission checks.
    var pairCount = (N_IN * (N_IN - 1)) \ 2;
    component nfEq[pairCount];
    var pairIdx = 0;
    for (var i = 0; i < N_IN; i++) {
        for (var j = i + 1; j < N_IN; j++) {
            nfEq[pairIdx] = IsEqual();
            nfEq[pairIdx].in[0] <== nullifiers[i];
            nfEq[pairIdx].in[1] <== nullifiers[j];
            nfEq[pairIdx].out === 0;
            pairIdx++;
        }
    }

    component outputs[N_OUT];
    signal sumOut[N_OUT + 1];
    sumOut[0] <== 0;
    for (var j = 0; j < N_OUT; j++) {
        outputs[j] = VerifyOutputNote();
        outputs[j].deposit_addr <== deposit_addr;
        outputs[j].pk <== keys.pk;
        outputs[j].amount <== out_amount[j];
        outputs[j].rho <== out_rho[j];
        outputs[j].commitment <== output_commitments[j];
        sumOut[j + 1] <== sumOut[j] + out_amount[j];
    }

    sumIn[N_IN] === sumOut[N_OUT] + relay_fee;

    component bind = BindPublicHash();
    bind.binding_hash_fr <== binding_hash_fr;
}

component main {public [
    merkle_root,
    nullifiers,
    output_commitments,
    relay_fee,
    binding_hash_fr
]} = MergeSplitShield(32, 2, 2);
