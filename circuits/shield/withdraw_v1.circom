pragma circom 2.2.0;

include "./shield_common.circom";

// WithdrawShield proves ownership of N_IN shielded notes and enforces that the public
// recipient_addr_fr equals the original deposit_addr committed in the spent notes,
// guaranteeing withdrawals can only return funds to the original depositor.
//
// Public input order (N_IN + 6):
//   [merkle_root, nullifiers[0..N_IN-1], recipient_addr_fr, withdraw_amount,
//    relay_fee, change_commitment, binding_hash_fr]
template WithdrawShield(DEPTH, N_IN) {
    // Public inputs (exact order required by x/shield)
    signal input merkle_root;
    signal input nullifiers[N_IN];
    signal input recipient_addr_fr;
    signal input withdraw_amount;
    signal input relay_fee;
    signal input change_commitment;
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

    component keys = DeriveShieldKeys();
    keys.sk <== sk;

    component addrBits = Num2Bits(160);
    addrBits.in <== deposit_addr;

    // Anti-transfer invariant: withdrawal recipient MUST equal the note's original deposit_addr.
    recipient_addr_fr === deposit_addr;

    component wdBits = Num2Bits(64);
    wdBits.in <== withdraw_amount;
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

    sumIn[N_IN] === withdraw_amount + relay_fee + change_amount;

    component bind = BindPublicHash();
    bind.binding_hash_fr <== binding_hash_fr;
}

component main {public [
    merkle_root,
    nullifiers,
    recipient_addr_fr,
    withdraw_amount,
    relay_fee,
    change_commitment,
    binding_hash_fr
]} = WithdrawShield(32, 1);
