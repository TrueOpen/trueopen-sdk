pragma circom 2.2.0;

include "./shield_common.circom";

// DepositShieldedSession proves ownership of N_IN shielded notes sharing the exact same
// (deposit_addr, pk) as the target session's immutable refund_owner_binding, conservation
// of value into (deposit_amount, relay_fee, change_amount), and public field binding.
//
// Public input order (N_IN + 6):
//   [merkle_root, nullifiers[0..N_IN-1], deposit_amount, relay_fee,
//    change_commitment, refund_owner_binding, binding_hash_fr]
template DepositShieldedSession(DEPTH, N_IN) {
    // Public inputs (exact order required by x/shield)
    signal input merkle_root;
    signal input nullifiers[N_IN];
    signal input deposit_amount;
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

    component keys = DeriveShieldKeys();
    keys.sk <== sk;

    component addrBits = Num2Bits(160);
    addrBits.in <== deposit_addr;

    component depBits = Num2Bits(64);
    depBits.in <== deposit_amount;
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

    component changeNote = VerifyOutputNote();
    changeNote.deposit_addr <== deposit_addr;
    changeNote.pk <== keys.pk;
    changeNote.amount <== change_amount;
    changeNote.rho <== change_rho;
    changeNote.commitment <== change_commitment;

    // Prove the spent notes share the same (deposit_addr, pk) as the session's immutable refund_owner_binding.
    component refundBind = DeriveOwnerBinding();
    refundBind.deposit_addr <== deposit_addr;
    refundBind.pk <== keys.pk;
    refundBind.rho <== refund_rho;
    refundBind.owner_binding === refund_owner_binding;

    sumIn[N_IN] === deposit_amount + relay_fee + change_amount;

    component bind = BindPublicHash();
    bind.binding_hash_fr <== binding_hash_fr;
}

component main {public [
    merkle_root,
    nullifiers,
    deposit_amount,
    relay_fee,
    change_commitment,
    refund_owner_binding,
    binding_hash_fr
]} = DepositShieldedSession(32, 1);
