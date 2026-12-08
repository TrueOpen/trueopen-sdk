pragma circom 2.2.0;

include "./shield_common.circom";

// ShieldJoinSplitV2 is the universal 2-input, 2-output BN254 Groth16 circuit verifying
// all four TrueOpen shielded pool spend actions on the shared depth-32 Poseidon Merkle tree:
//   action_kind == 1: CREATE_SESSION  (MsgCreateShieldedSession)
//   action_kind == 2: DEPOSIT_SESSION (MsgDepositShieldedSession)
//   action_kind == 3: MERGE_SPLIT     (MsgMergeSplitShield)
//   action_kind == 4: WITHDRAW        (MsgWithdrawShield)
//
// Exact public input order (10 canonical BN254 Fr scalars):
//   [0] merkle_root
//   [1] nullifiers[0]       (slot 0 real nonzero note: ALLOW_DUMMY = 0)
//   [2] nullifiers[1]       (slot 1 real nonzero note OR zero-amount dummy note: ALLOW_DUMMY = 1)
//   [3] out_commitments[0]  (change_commitment for actions {1,2,4}; output_commitments[0] for action 3)
//   [4] out_commitments[1]  (0 for actions {1,2,4}; output_commitments[1] for action 3)
//   [5] public_outflow      (initial_deposit + admin_reserve for 1; deposit_amount for 2; 0 for 3; withdraw_amount for 4)
//   [6] relay_fee           (uint64 relay fee)
//   [7] ext_lock_fr         (refund_owner_binding for {1,2}; 0 for 3; recipient_addr_fr for 4)
//   [8] action_kind         (1, 2, 3, or 4)
//   [9] binding_hash_fr     (action-specific transcript binding scalar)
template ShieldJoinSplitV2(DEPTH, N_IN, N_OUT) {
    // Public inputs (exact order required by SHIELD_OPT_V2_SPEC Section 2)
    signal input merkle_root;
    signal input nullifiers[N_IN];
    signal input out_commitments[N_OUT];
    signal input public_outflow;
    signal input relay_fee;
    signal input ext_lock_fr;
    signal input action_kind;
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
    signal input refund_rho;

    // 1. Key derivation (enforces sk != 0) and canonical 160-bit deposit address check.
    component keys = DeriveShieldKeys();
    keys.sk <== sk;

    component addrBits = Num2Bits(160);
    addrBits.in <== deposit_addr;

    // 2. Range-check public uint64 outflow and relay fee.
    component outflowBits = Num2Bits(64);
    outflowBits.in <== public_outflow;

    component feeBits = Num2Bits(64);
    feeBits.in <== relay_fee;

    // 3. Verify input notes (slot 0 real: ALLOW_DUMMY = 0; slots 1..N_IN-1 optional dummy: ALLOW_DUMMY = 1).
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

    // Enforce pairwise-distinct nullifiers inside the circuit for self-soundness.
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

    // 4. Verify output / change notes (salt = 0, locked to (deposit_addr, keys.pk); out_amount == 0 <=> out_commitments == 0).
    component outputs[N_OUT];
    signal sumOut[N_OUT + 1];
    sumOut[0] <== 0;
    for (var j = 0; j < N_OUT; j++) {
        outputs[j] = VerifyOutputNote();
        outputs[j].deposit_addr <== deposit_addr;
        outputs[j].pk <== keys.pk;
        outputs[j].amount <== out_amount[j];
        outputs[j].rho <== out_rho[j];
        outputs[j].commitment <== out_commitments[j];
        sumOut[j + 1] <== sumOut[j] + out_amount[j];
    }

    // 5. Value conservation (all terms uint64-bounded; sum < 2^66 << BN254 Fr modulus).
    sumIn[N_IN] === sumOut[N_OUT] + public_outflow + relay_fee;

    // 6. Action selector: action_kind must be in {1, 2, 3, 4}.
    component isCreate = IsEqual();
    isCreate.in[0] <== action_kind;
    isCreate.in[1] <== 1;

    component isDeposit = IsEqual();
    isDeposit.in[0] <== action_kind;
    isDeposit.in[1] <== 2;

    component isMergeSplit = IsEqual();
    isMergeSplit.in[0] <== action_kind;
    isMergeSplit.in[1] <== 3;

    component isWithdraw = IsEqual();
    isWithdraw.in[0] <== action_kind;
    isWithdraw.in[1] <== 4;

    isCreate.out + isDeposit.out + isMergeSplit.out + isWithdraw.out === 1;
    signal isSession <== isCreate.out + isDeposit.out;

    // 7. Action-specific lock constraints:
    // Session lock (action_kind in {1, 2}):
    //   ext_lock_fr == DeriveOwnerBinding(deposit_addr, keys.pk, refund_rho)
    //   out_commitments[1] == 0
    component refundBind = DeriveOwnerBinding();
    refundBind.deposit_addr <== deposit_addr;
    refundBind.pk <== keys.pk;
    refundBind.rho <== refund_rho;

    isSession * (ext_lock_fr - refundBind.owner_binding) === 0;
    isSession * out_commitments[1] === 0;

    // MergeSplit lock (action_kind == 3):
    //   public_outflow == 0 and ext_lock_fr == 0
    isMergeSplit.out * public_outflow === 0;
    isMergeSplit.out * ext_lock_fr === 0;

    // Withdraw anti-transfer lock (action_kind == 4):
    //   ext_lock_fr == deposit_addr and out_commitments[1] == 0
    isWithdraw.out * (ext_lock_fr - deposit_addr) === 0;
    isWithdraw.out * out_commitments[1] === 0;

    // Unconditional zero second output amount for single-change actions {1, 2, 4}.
    (isSession + isWithdraw.out) * out_amount[1] === 0;

    // 8. Public hash QAP anchor.
    component bind = BindPublicHash();
    bind.binding_hash_fr <== binding_hash_fr;
}

component main {public [
    merkle_root,
    nullifiers,
    out_commitments,
    public_outflow,
    relay_fee,
    ext_lock_fr,
    action_kind,
    binding_hash_fr
]} = ShieldJoinSplitV2(32, 2, 2);
