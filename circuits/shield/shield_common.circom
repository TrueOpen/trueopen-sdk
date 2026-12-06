pragma circom 2.2.0;

include "circomlib/circuits/poseidon.circom";
include "circomlib/circuits/bitify.circom";
include "circomlib/circuits/comparators.circom";
include "circomlib/circuits/mux1.circom";

// Domain constants matching the TrueOpen shielded pool protocol specification.
// DOMAIN_SPEND_PK      = 1
// DOMAIN_NULLIFIER_KEY = 2
// DOMAIN_NOTE_SECRET   = 3
// DOMAIN_NULLIFIER     = 4

// Derives pk = Poseidon2(1, sk) and nk = Poseidon2(2, sk), enforcing sk != 0.
template DeriveShieldKeys() {
    signal input sk;
    signal output pk;
    signal output nk;

    component skZero = IsZero();
    skZero.in <== sk;
    skZero.out === 0;

    component hPk = Poseidon(2);
    hPk.inputs[0] <== 1;
    hPk.inputs[1] <== sk;
    pk <== hPk.out;

    component hNk = Poseidon(2);
    hNk.inputs[0] <== 2;
    hNk.inputs[1] <== sk;
    nk <== hNk.out;
}

// Computes owner_binding = Poseidon2(deposit_addr, Poseidon3(3, pk, rho)).
template DeriveOwnerBinding() {
    signal input deposit_addr;
    signal input pk;
    signal input rho;
    signal output owner_binding;

    component hSecret = Poseidon(3);
    hSecret.inputs[0] <== 3;
    hSecret.inputs[1] <== pk;
    hSecret.inputs[2] <== rho;

    component hBind = Poseidon(2);
    hBind.inputs[0] <== deposit_addr;
    hBind.inputs[1] <== hSecret.out;
    owner_binding <== hBind.out;
}

// Computes note_commitment = Poseidon3(amount, owner_binding, salt).
template DeriveNoteCommitment() {
    signal input amount;
    signal input owner_binding;
    signal input salt;
    signal output commitment;

    component hCm = Poseidon(3);
    hCm.inputs[0] <== amount;
    hCm.inputs[1] <== owner_binding;
    hCm.inputs[2] <== salt;
    commitment <== hCm.out;
}

// Computes nullifier = Poseidon4(4, nk, rho, leaf_index).
template DeriveNullifier() {
    signal input nk;
    signal input rho;
    signal input leaf_index;
    signal output nullifier;

    component hNf = Poseidon(4);
    hNf.inputs[0] <== 4;
    hNf.inputs[1] <== nk;
    hNf.inputs[2] <== rho;
    hNf.inputs[3] <== leaf_index;
    nullifier <== hNf.out;
}

// Computes the depth-DEPTH Poseidon2 Merkle root for leaf at path_bits (LSB first).
// path_bits[d] == 0 => leaf is left child, path_elements[d] is right sibling.
// path_bits[d] == 1 => path_elements[d] is left sibling, leaf is right child.
template MerkleRootCalculator(DEPTH) {
    signal input leaf;
    signal input path_bits[DEPTH];
    signal input path_elements[DEPTH];
    signal output root;

    signal cur[DEPTH + 1];
    cur[0] <== leaf;

    component mux[DEPTH];
    component hashers[DEPTH];

    for (var d = 0; d < DEPTH; d++) {
        // Enforce path_bits[d] is boolean locally so MerkleRootCalculator is self-sound.
        path_bits[d] * (1 - path_bits[d]) === 0;

        mux[d] = MultiMux1(2);
        mux[d].c[0][0] <== cur[d];
        mux[d].c[0][1] <== path_elements[d];
        mux[d].c[1][0] <== path_elements[d];
        mux[d].c[1][1] <== cur[d];
        mux[d].s <== path_bits[d];

        hashers[d] = Poseidon(2);
        hashers[d].inputs[0] <== mux[d].out[0];
        hashers[d].inputs[1] <== mux[d].out[1];
        cur[d + 1] <== hashers[d].out;
    }

    root <== cur[DEPTH];
}

// Verifies one input note against merkle_root and nullifier.
// When ALLOW_DUMMY == 1 and amount == 0, Merkle root equality is bypassed while
// nullifier derivation still runs so the slot commits an unused unique nullifier.
template VerifyInputNote(DEPTH, ALLOW_DUMMY) {
    signal input merkle_root;
    signal input deposit_addr;
    signal input pk;
    signal input nk;
    signal input nullifier;

    signal input amount;
    signal input rho;
    signal input salt;
    signal input leaf_index;
    signal input path_elements[DEPTH];

    // Enforce uint64 range on amount to prevent modular wraparound.
    component amountBits = Num2Bits(64);
    amountBits.in <== amount;

    // Enforce 0 <= leaf_index < 2^DEPTH and extract Merkle path direction bits.
    component idxBits = Num2Bits(DEPTH);
    idxBits.in <== leaf_index;

    // Derive commitment = Poseidon3(amount, Poseidon2(deposit_addr, Poseidon3(3, pk, rho)), salt).
    component ownerBind = DeriveOwnerBinding();
    ownerBind.deposit_addr <== deposit_addr;
    ownerBind.pk <== pk;
    ownerBind.rho <== rho;

    component noteCm = DeriveNoteCommitment();
    noteCm.amount <== amount;
    noteCm.owner_binding <== ownerBind.owner_binding;
    noteCm.salt <== salt;

    // Recompute depth-DEPTH Merkle root.
    component tree = MerkleRootCalculator(DEPTH);
    tree.leaf <== noteCm.commitment;
    for (var d = 0; d < DEPTH; d++) {
        tree.path_bits[d] <== idxBits.out[d];
        tree.path_elements[d] <== path_elements[d];
    }

    component amtZero = IsZero();
    amtZero.in <== amount;
    if (ALLOW_DUMMY == 1) {
        (1 - amtZero.out) * (tree.root - merkle_root) === 0;
    } else {
        amtZero.out === 0;
        tree.root === merkle_root;
    }

    // Enforce unique nullifier = Poseidon4(4, nk, rho, leaf_index).
    component nf = DeriveNullifier();
    nf.nk <== nk;
    nf.rho <== rho;
    nf.leaf_index <== leaf_index;
    nf.nullifier === nullifier;
}

// Verifies one output / change note commitment (salt = 0) locked to (deposit_addr, pk).
// Zero-output convention: amount == 0 iff commitment == 0 (skipped by chain).
template VerifyOutputNote() {
    signal input deposit_addr;
    signal input pk;
    signal input amount;
    signal input rho;
    signal input commitment;

    component amountBits = Num2Bits(64);
    amountBits.in <== amount;

    component ownerBind = DeriveOwnerBinding();
    ownerBind.deposit_addr <== deposit_addr;
    ownerBind.pk <== pk;
    ownerBind.rho <== rho;

    component noteCm = DeriveNoteCommitment();
    noteCm.amount <== amount;
    noteCm.owner_binding <== ownerBind.owner_binding;
    noteCm.salt <== 0;

    component amtZero = IsZero();
    amtZero.in <== amount;

    signal expectedCm;
    expectedCm <== (1 - amtZero.out) * noteCm.commitment;
    commitment === expectedCm;
}

// Ensures binding_hash_fr participates in a non-linear R1CS constraint so Groth16
// cannot optimize away or leave the public binding input unconstrained.
template BindPublicHash() {
    signal input binding_hash_fr;
    signal binding_hash_sq;
    binding_hash_sq <== binding_hash_fr * binding_hash_fr;
}
