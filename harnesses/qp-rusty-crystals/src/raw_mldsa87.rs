use std::array;

use qp_rusty_crystals_dilithium::{
    fips202, packing, params, poly,
    poly::Poly,
    polyvec,
    polyvec::{Polyveck, Polyvecl},
};

const K: usize = params::K;

struct UnpackedSecretKey {
    public_seed_rho: [u8; params::SEEDBYTES],
    public_key_hash_tr: [u8; params::TR_BYTES],
    private_key_seed: [u8; params::SEEDBYTES],
    secret_poly_t0_ntt: Polyveck,
    secret_poly_s1_ntt: Polyvecl,
    secret_poly_s2_ntt: Polyveck,
}

struct SigningContext {
    expanded_matrix_a: [Polyvecl; K],
    message_hash_mu: [u8; params::CRHBYTES],
    signing_entropy_rho_prime: [u8; params::CRHBYTES],
}

fn unpack_secret_key_for_signing(secret_key_bytes: &[u8]) -> UnpackedSecretKey {
    let mut public_seed_rho = [0u8; params::SEEDBYTES];
    let mut public_key_hash_tr = [0u8; params::TR_BYTES];
    let mut private_key_seed = [0u8; params::SEEDBYTES];
    let mut secret_poly_t0 = Polyveck::default();
    let mut secret_poly_s1 = Polyvecl::default();
    let mut secret_poly_s2 = Polyveck::default();

    packing::unpack_sk(
        &mut public_seed_rho,
        &mut public_key_hash_tr,
        &mut private_key_seed,
        &mut secret_poly_t0,
        &mut secret_poly_s1,
        &mut secret_poly_s2,
        secret_key_bytes,
    );

    polyvec::l_ntt(&mut secret_poly_s1);
    polyvec::k_ntt(&mut secret_poly_s2);
    polyvec::k_ntt(&mut secret_poly_t0);

    UnpackedSecretKey {
        public_seed_rho,
        public_key_hash_tr,
        private_key_seed,
        secret_poly_t0_ntt: secret_poly_t0,
        secret_poly_s1_ntt: secret_poly_s1,
        secret_poly_s2_ntt: secret_poly_s2,
    }
}

fn prepare_signing_context(
    unpacked_sk: &UnpackedSecretKey,
    message: &[u8],
    hedge_randomness: Option<[u8; params::SEEDBYTES]>,
) -> SigningContext {
    let mut keccak_state = fips202::KeccakState::default();
    fips202::shake256_absorb(
        &mut keccak_state,
        &unpacked_sk.public_key_hash_tr,
        params::TR_BYTES,
    );
    fips202::shake256_absorb(&mut keccak_state, message, message.len());
    fips202::shake256_finalize(&mut keccak_state);

    let mut message_hash_mu = [0u8; params::CRHBYTES];
    fips202::shake256_squeeze(&mut message_hash_mu, params::CRHBYTES, &mut keccak_state);

    let mut hedge_bytes = hedge_randomness.unwrap_or([0u8; params::SEEDBYTES]);
    keccak_state.init();
    fips202::shake256_absorb(
        &mut keccak_state,
        &unpacked_sk.private_key_seed,
        params::SEEDBYTES,
    );
    fips202::shake256_absorb(&mut keccak_state, &hedge_bytes, params::SEEDBYTES);
    fips202::shake256_absorb(&mut keccak_state, &message_hash_mu, params::CRHBYTES);
    fips202::shake256_finalize(&mut keccak_state);

    let mut signing_entropy_rho_prime = [0u8; params::CRHBYTES];
    fips202::shake256_squeeze(
        &mut signing_entropy_rho_prime,
        params::CRHBYTES,
        &mut keccak_state,
    );
    hedge_bytes.fill(0);

    let mut expanded_matrix_a: [Polyvecl; K] = array::from_fn(|_| Polyvecl::default());
    polyvec::matrix_expand(&mut expanded_matrix_a, &unpacked_sk.public_seed_rho);

    SigningContext {
        expanded_matrix_a,
        message_hash_mu,
        signing_entropy_rho_prime,
    }
}

fn compute_and_check_signature_z(
    signature_z: &mut Polyvecl,
    masking_vector_y: &Polyvecl,
    challenge_poly_c: &Poly,
    secret_poly_s1_ntt: &Polyvecl,
) -> bool {
    polyvec::l_pointwise_poly_montgomery(signature_z, challenge_poly_c, secret_poly_s1_ntt);
    polyvec::l_invntt_tomont(signature_z);
    polyvec::l_add(signature_z, masking_vector_y);
    polyvec::l_reduce(signature_z);
    polyvec::polyvecl_is_norm_within_bound(signature_z, (params::GAMMA1 - params::BETA) as i32)
}

fn compute_and_check_commitment_w0(
    commitment_w0: &mut Polyveck,
    challenge_poly_c: &Poly,
    secret_poly_s2_ntt: &Polyveck,
) -> bool {
    let mut temp_vector = Polyveck::default();
    polyvec::k_pointwise_poly_montgomery(&mut temp_vector, challenge_poly_c, secret_poly_s2_ntt);
    polyvec::k_invntt_tomont(&mut temp_vector);
    polyvec::k_sub(commitment_w0, &temp_vector);
    polyvec::k_reduce(commitment_w0);
    polyvec::polyveck_is_norm_within_bound(commitment_w0, (params::GAMMA2 - params::BETA) as i32)
}

fn compute_and_check_challenge_t0(
    challenge_t0: &mut Polyveck,
    challenge_poly_c: &Poly,
    secret_poly_t0_ntt: &Polyveck,
) -> bool {
    polyvec::k_pointwise_poly_montgomery(challenge_t0, challenge_poly_c, secret_poly_t0_ntt);
    polyvec::k_invntt_tomont(challenge_t0);
    polyvec::k_reduce(challenge_t0);
    polyvec::polyveck_is_norm_within_bound(challenge_t0, params::GAMMA2 as i32)
}

fn compute_and_check_hint_vector(
    hint_vector_h: &mut Polyveck,
    commitment_w0: &Polyveck,
    challenge_t0: &Polyveck,
    commitment_w1: &Polyveck,
) -> bool {
    let mut w0_plus_challenge_t0 = commitment_w0.clone();
    polyvec::k_add(&mut w0_plus_challenge_t0, challenge_t0);
    let hint_weight = polyvec::k_make_hint(hint_vector_h, &w0_plus_challenge_t0, commitment_w1);
    hint_weight <= params::OMEGA as i32
}

fn generate_masking_vector_and_commitment(
    masking_vector_y: &mut Polyvecl,
    commitment_w1: &mut Polyveck,
    commitment_w0: &mut Polyveck,
    signature_z_temp: &mut Polyvecl,
    expanded_matrix_a: &[Polyvecl; K],
    signing_entropy: &[u8],
    attempt_nonce: u16,
) {
    polyvec::l_uniform_gamma1(masking_vector_y, signing_entropy, attempt_nonce);
    *signature_z_temp = masking_vector_y.clone();
    polyvec::l_ntt(signature_z_temp);
    polyvec::matrix_pointwise_montgomery(commitment_w1, expanded_matrix_a, signature_z_temp);
    polyvec::k_reduce(commitment_w1);
    polyvec::k_invntt_tomont(commitment_w1);
    polyvec::k_caddq(commitment_w1);
    polyvec::k_decompose(commitment_w1, commitment_w0);
}

fn generate_challenge_polynomial(
    signature_buffer: &mut [u8],
    commitment_w1: &Polyveck,
    message_hash_mu: &[u8],
) -> Poly {
    polyvec::k_pack_w1(signature_buffer, commitment_w1);

    let mut keccak_state = fips202::KeccakState::default();
    fips202::shake256_absorb(&mut keccak_state, message_hash_mu, params::CRHBYTES);
    fips202::shake256_absorb(
        &mut keccak_state,
        signature_buffer,
        K * params::POLYW1_PACKEDBYTES,
    );
    fips202::shake256_finalize(&mut keccak_state);
    fips202::shake256_squeeze(signature_buffer, params::C_DASH_BYTES, &mut keccak_state);

    let mut challenge_poly_c = Poly::default();
    poly::challenge(&mut challenge_poly_c, signature_buffer);
    poly::ntt(&mut challenge_poly_c);
    challenge_poly_c
}

pub fn sign_raw_message(
    secret_key_bytes: &[u8],
    message: &[u8],
    hedge: Option<[u8; params::SEEDBYTES]>,
) -> [u8; params::SIGNBYTES] {
    let unpacked_sk = unpack_secret_key_for_signing(secret_key_bytes);
    let signing_ctx = prepare_signing_context(&unpacked_sk, message, hedge);

    const MIN_SIGNING_ATTEMPTS: u16 = 16;

    let mut masking_vector_y = Polyvecl::default();
    let mut commitment_w1 = Polyveck::default();
    let mut commitment_w0 = Polyveck::default();
    let mut hint_vector_h = Polyveck::default();
    let mut signature_found = false;
    let mut dummy_output = [0u8; params::SIGNBYTES];
    let mut valid_challenge = [0u8; params::C_DASH_BYTES];
    let mut valid_signature_z = Polyvecl::default();
    let mut valid_hint_h = Polyveck::default();
    let mut attempt_nonce = 0u16;

    loop {
        for _ in 0..MIN_SIGNING_ATTEMPTS {
            let mut signature_z = Polyvecl::default();
            generate_masking_vector_and_commitment(
                &mut masking_vector_y,
                &mut commitment_w1,
                &mut commitment_w0,
                &mut signature_z,
                &signing_ctx.expanded_matrix_a,
                &signing_ctx.signing_entropy_rho_prime,
                attempt_nonce,
            );

            let challenge_poly_c = generate_challenge_polynomial(
                &mut dummy_output,
                &commitment_w1,
                &signing_ctx.message_hash_mu,
            );

            let condition1 = compute_and_check_signature_z(
                &mut signature_z,
                &masking_vector_y,
                &challenge_poly_c,
                &unpacked_sk.secret_poly_s1_ntt,
            );
            let condition2 = compute_and_check_commitment_w0(
                &mut commitment_w0,
                &challenge_poly_c,
                &unpacked_sk.secret_poly_s2_ntt,
            );

            let mut challenge_t0 = Polyveck::default();
            let condition3 = compute_and_check_challenge_t0(
                &mut challenge_t0,
                &challenge_poly_c,
                &unpacked_sk.secret_poly_t0_ntt,
            );
            let condition4 = compute_and_check_hint_vector(
                &mut hint_vector_h,
                &commitment_w0,
                &challenge_t0,
                &commitment_w1,
            );

            let all_conditions_met = condition1 && condition2 && condition3 && condition4;
            let empty_hint = Polyveck::default();
            let safe_hint = if all_conditions_met {
                &hint_vector_h
            } else {
                &empty_hint
            };
            packing::pack_sig(&mut dummy_output, None, &signature_z, safe_hint);

            if all_conditions_met && !signature_found {
                valid_challenge.copy_from_slice(&dummy_output[..params::C_DASH_BYTES]);
                valid_signature_z = signature_z;
                valid_hint_h = hint_vector_h.clone();
                signature_found = true;
            }

            attempt_nonce += 1;
        }

        if signature_found {
            let mut signature_output = [0u8; params::SIGNBYTES];
            packing::pack_sig(
                &mut signature_output,
                Some(&valid_challenge),
                &valid_signature_z,
                &valid_hint_h,
            );
            return signature_output;
        }
    }
}

pub fn verify_raw_message(signature: &[u8], message: &[u8], public_key_bytes: &[u8]) -> bool {
    if signature.len() != params::SIGNBYTES {
        return false;
    }

    let mut buf = [0u8; K * params::POLYW1_PACKEDBYTES];
    let mut rho = [0u8; params::SEEDBYTES];
    let mut mu = [0u8; params::CRHBYTES];
    let mut c = [0u8; params::C_DASH_BYTES];
    let mut c2 = [0u8; params::C_DASH_BYTES];
    let mut cp = Poly::default();
    let mut mat: [Polyvecl; K] = array::from_fn(|_| Polyvecl::default());
    let mut z = Polyvecl::default();
    let mut t1 = Polyveck::default();
    let mut w1 = Polyveck::default();
    let mut h = Polyveck::default();
    let mut state = fips202::KeccakState::default();

    packing::unpack_pk(&mut rho, &mut t1, public_key_bytes);
    if !packing::unpack_sig(&mut c, &mut z, &mut h, signature) {
        return false;
    }
    if !polyvec::polyvecl_is_norm_within_bound(&z, (params::GAMMA1 - params::BETA) as i32) {
        return false;
    }

    fips202::shake256(
        &mut mu,
        params::CRHBYTES,
        public_key_bytes,
        params::PUBLICKEYBYTES,
    );
    fips202::shake256_absorb(&mut state, &mu, params::CRHBYTES);
    fips202::shake256_absorb(&mut state, message, message.len());
    fips202::shake256_finalize(&mut state);
    fips202::shake256_squeeze(&mut mu, params::CRHBYTES, &mut state);

    poly::challenge(&mut cp, &c);
    polyvec::matrix_expand(&mut mat, &rho);

    polyvec::l_ntt(&mut z);
    polyvec::matrix_pointwise_montgomery(&mut w1, &mat, &z);

    poly::ntt(&mut cp);
    polyvec::k_shiftl(&mut t1);
    polyvec::k_ntt(&mut t1);
    let shifted_t1 = t1.clone();
    polyvec::k_pointwise_poly_montgomery(&mut t1, &cp, &shifted_t1);

    polyvec::k_sub(&mut w1, &t1);
    polyvec::k_reduce(&mut w1);
    polyvec::k_invntt_tomont(&mut w1);
    polyvec::k_caddq(&mut w1);
    polyvec::k_use_hint(&mut w1, &h);
    polyvec::k_pack_w1(&mut buf, &w1);

    state.init();
    fips202::shake256_absorb(&mut state, &mu, params::CRHBYTES);
    fips202::shake256_absorb(&mut state, &buf, K * params::POLYW1_PACKEDBYTES);
    fips202::shake256_finalize(&mut state);
    fips202::shake256_squeeze(&mut c2, params::C_DASH_BYTES, &mut state);

    c == c2
}
