pragma circom 2.2.0;

include "./shield_common.circom";

// CreateShieldedSession proves ownership of N_IN shielded notes (slot 0 real, slots 1..N_IN-1 optional dummy)
// sharing a single deposit_addr, conservation of value into (initial_deposit, admin_reserve, relay_fee, change_amount),
// lock of both change_commitment and refund_owner_binding to the same (deposit_addr, pk),
// and binding of all public transaction fields via binding_hash_fr.
//
// Public input order (N_IN + 7):
//   [merkle_root, nullifiers[0..N_IN-1], initial_deposit, admin_reserve, relay_fee,
//    change_commitment, refund_owner_binding, binding_hash_fr]
template CreateShieldedSession(DEPTH, N_IN) {
    // Public inputs (exact order required by x/shield)
    signal input merkle_root;
    signal input nullifiers[N_IN];
    signal input initial_deposit;
    signal input admin_reserve;
    signal input relay_fee;
    signal input change_commitment;
    signal input refund_owner_binding;
    signal input binding_hash_fr;

    // Private witnesses
    signal input sk;
    signal input deposit_addr;
    signal input in_amount[N_IN];
    signal input in_rho[N_IN];
    signal input in_salt[N_IN];
    signal input in_leaf_index[N_IN];
    signal input in_path_elements[N_IN][DEPTH];
    signal input change_amount;
    signal input change_rho;
    signal input refund_rho;

    // Key derivation and canonical 160-bit deposit address check.
    component keys = DeriveShieldKeys();
    keys.sk <== sk;

    component addrBits = Num2Bits(160);
    addrBits.in <== deposit_addr;

    // Range-check public uint64 outflow amounts.
    component depBits = Num2Bits(64);
    depBits.in <== initial_deposit;
    component resBits = Num2Bits(64);
    resBits.in <== admin_reserve;
    component feeBits = Num2Bits(64);
    feeBits.in <== relay_fee;

    // Verify all input notes and accumulate total input value.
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

    // Verify change note (zero commitment iff change_amount == 0).
    component changeNote = VerifyOutputNote();
    changeNote.deposit_addr <== deposit_addr;
    changeNote.pk <== keys.pk;
    changeNote.amount <== change_amount;
    changeNote.rho <== change_rho;
    changeNote.commitment <== change_commitment;

    // Verify refund_owner_binding is locked to the exact same (deposit_addr, pk).
    component refundBind = DeriveOwnerBinding();
    refundBind.deposit_addr <== deposit_addr;
    refundBind.pk <== keys.pk;
    refundBind.rho <== refund_rho;
    refundBind.owner_binding === refund_owner_binding;

    // Value conservation (all terms uint64-bounded; sum < 2^66 << BN254 Fr modulus).
    sumIn[N_IN] === initial_deposit + admin_reserve + relay_fee + change_amount;

    // Constrain binding_hash_fr into the Groth16 QAP.
    component bind = BindPublicHash();
    bind.binding_hash_fr <== binding_hash_fr;
}

component main {public [
    merkle_root,
    nullifiers,
    initial_deposit,
    admin_reserve,
    relay_fee,
    change_commitment,
    refund_owner_binding,
    binding_hash_fr
]} = CreateShieldedSession(32, 1);
