use std::collections::HashMap;
use std::env;
use std::io::{self, BufRead, Write};
use std::panic;

use qp_rusty_crystals_threshold::{
    PrivateKeyShare, PublicKey, ThresholdConfig, ThresholdError, ThresholdSigner,
    broadcast::Signature, generate_with_dealer, signing_protocol::MAX_RETRY_ATTEMPTS,
};
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const SUPPORTED_PARAM_SET: i64 = 87;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum ThresholdMode {
    TwoOfTwo,
    TwoOfThree,
    ThreeOfFive,
}

impl ThresholdMode {
    fn parse(value: &str) -> Result<Self, String> {
        match value {
            "2of2" => Ok(Self::TwoOfTwo),
            "2of3" => Ok(Self::TwoOfThree),
            "3of5" => Ok(Self::ThreeOfFive),
            _ => Err(format!(
                "invalid --threshold-config '{value}', expected one of: 2of2, 2of3, 3of5"
            )),
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::TwoOfTwo => "2of2",
            Self::TwoOfThree => "2of3",
            Self::ThreeOfFive => "3of5",
        }
    }

    fn threshold(self) -> usize {
        match self {
            Self::TwoOfTwo => 2,
            Self::TwoOfThree => 2,
            Self::ThreeOfFive => 3,
        }
    }

    fn config(self) -> Result<ThresholdConfig, String> {
        match self {
            Self::TwoOfTwo => ThresholdConfig::new(2, 2),
            Self::TwoOfThree => ThresholdConfig::new(2, 3),
            Self::ThreeOfFive => ThresholdConfig::new(3, 5),
        }
        .map_err(|e| format!("threshold config init failed: {e}"))
    }
}

#[derive(Serialize, Deserialize)]
struct HarnessThresholdSecretKey {
    version: u8,
    mode: ThresholdMode,
    public_key: PublicKey,
    shares: Vec<PrivateKeyShare>,
}

#[derive(Deserialize)]
struct Request {
    function: String,
    #[serde(default)]
    inputs: HashMap<String, String>,
    #[serde(default)]
    params: HashMap<String, i64>,
}

#[derive(Serialize)]
struct Response {
    #[serde(skip_serializing_if = "Option::is_none")]
    outputs: Option<HashMap<String, String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    #[serde(skip_serializing_if = "is_false")]
    unsupported: bool,
}

#[derive(Serialize)]
struct Handshake {
    implementation: String,
    functions: Vec<String>,
}

fn is_false(b: &bool) -> bool {
    !b
}

fn ok_resp(outputs: HashMap<String, String>) -> Response {
    Response {
        outputs: Some(outputs),
        error: None,
        unsupported: false,
    }
}

fn err_resp(msg: String) -> Response {
    Response {
        outputs: None,
        error: Some(msg),
        unsupported: false,
    }
}

fn unsupported_resp() -> Response {
    Response {
        outputs: None,
        error: None,
        unsupported: true,
    }
}

fn parse_mode_from_args() -> Result<ThresholdMode, String> {
    let mut args = env::args().skip(1);
    let mut mode = None;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--threshold-config" => {
                let value = args
                    .next()
                    .ok_or_else(|| "missing value for --threshold-config".to_string())?;
                mode = Some(ThresholdMode::parse(&value)?);
            }
            value if value.starts_with("threshold-config=") => {
                let (_, value) = value
                    .split_once('=')
                    .ok_or_else(|| "invalid threshold-config argument".to_string())?;
                mode = Some(ThresholdMode::parse(value)?);
            }
            "2of2" | "2of3" | "3of5" => {
                mode = Some(ThresholdMode::parse(&arg)?);
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }

    mode.ok_or_else(|| {
        "missing required threshold configuration (use 2of2, 2of3, 3of5, or --threshold-config <mode>)"
            .to_string()
    })
}

fn get_input_bytes(inputs: &HashMap<String, String>, key: &str) -> Result<Vec<u8>, String> {
    let value = inputs
        .get(key)
        .ok_or_else(|| format!("missing input '{key}'"))?;
    hex::decode(value).map_err(|e| format!("invalid hex for '{key}': {e}"))
}

fn get_input_bytes_any(inputs: &HashMap<String, String>, keys: &[&str]) -> Result<Vec<u8>, String> {
    for key in keys {
        if let Some(value) = inputs.get(*key) {
            return hex::decode(value).map_err(|e| format!("invalid hex for '{key}': {e}"));
        }
    }

    Err(format!("missing input '{}'", keys.join("' or '")))
}

fn expect_fixed<const N: usize>(bytes: Vec<u8>, label: &str) -> Result<[u8; N], String> {
    let len = bytes.len();
    bytes
        .try_into()
        .map_err(|_| format!("{label} must be {N} bytes, got {len}"))
}

fn expect_param_set(params: &HashMap<String, i64>) -> Result<(), Response> {
    let param_set = params
        .get("param_set")
        .copied()
        .unwrap_or(SUPPORTED_PARAM_SET);
    if param_set != SUPPORTED_PARAM_SET {
        return Err(unsupported_resp());
    }
    Ok(())
}

fn encode_envelope(envelope: &HarnessThresholdSecretKey) -> Result<Vec<u8>, String> {
    bincode::serialize(envelope).map_err(|e| format!("failed to encode threshold secret key: {e}"))
}

fn decode_envelope(bytes: &[u8]) -> Result<HarnessThresholdSecretKey, String> {
    let envelope: HarnessThresholdSecretKey =
        bincode::deserialize(bytes).map_err(|e| format!("invalid threshold secret key: {e}"))?;
    if envelope.version != 1 {
        return Err(format!(
            "unsupported threshold secret key version: {}",
            envelope.version
        ));
    }
    Ok(envelope)
}

fn derive_attempt_seed(
    mode: ThresholdMode,
    rnd: &[u8; 32],
    attempt: u32,
    party_id: u32,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"crucible-threshold-signing");
    hasher.update(mode.as_str().as_bytes());
    hasher.update(rnd);
    hasher.update(attempt.to_le_bytes());
    hasher.update(party_id.to_le_bytes());
    let digest = hasher.finalize();

    let mut seed = [0u8; 32];
    seed.copy_from_slice(&digest);
    seed
}

fn is_retryable_threshold_error(err: &ThresholdError) -> bool {
    matches!(
        err,
        ThresholdError::CombinationFailed
            | ThresholdError::ConstraintViolation
            | ThresholdError::RejectionSampling
    )
}

fn valid_resp(valid: bool) -> Response {
    let mut outputs = HashMap::new();
    outputs.insert(
        "valid".to_string(),
        if valid { "01" } else { "00" }.to_string(),
    );
    ok_resp(outputs)
}

fn handle_keygen(req: &Request, mode: ThresholdMode) -> Response {
    if let Err(resp) = expect_param_set(&req.params) {
        return resp;
    }

    let seed = match get_input_bytes(&req.inputs, "seed")
        .and_then(|bytes| expect_fixed::<32>(bytes, "seed"))
    {
        Ok(seed) => seed,
        Err(e) => return err_resp(e),
    };

    let config = match mode.config() {
        Ok(config) => config,
        Err(e) => return err_resp(e),
    };

    let (public_key, shares) = match generate_with_dealer(&seed, config) {
        Ok(result) => result,
        Err(e) => return err_resp(format!("threshold keygen failed: {e}")),
    };

    let envelope = HarnessThresholdSecretKey {
        version: 1,
        mode,
        public_key: public_key.clone(),
        shares,
    };
    let secret_key = match encode_envelope(&envelope) {
        Ok(bytes) => bytes,
        Err(e) => return err_resp(e),
    };

    let mut outputs = HashMap::new();
    outputs.insert("pk".to_string(), hex::encode(public_key.as_bytes()));
    outputs.insert("sk".to_string(), hex::encode(secret_key));
    ok_resp(outputs)
}

fn sign_with_threshold(
    envelope: &HarnessThresholdSecretKey,
    mode: ThresholdMode,
    message: &[u8],
    rnd: [u8; 32],
) -> Result<Vec<u8>, String> {
    if envelope.mode != mode {
        return Err(format!(
            "secret key mode {} does not match harness mode {}",
            envelope.mode.as_str(),
            mode.as_str()
        ));
    }

    let config = mode.config()?;
    let mut shares = envelope.shares.clone();
    shares.sort_by_key(|share| share.party_id());

    let threshold = mode.threshold();
    let active_shares: Vec<PrivateKeyShare> = shares.into_iter().take(threshold).collect();
    if active_shares.len() != threshold {
        return Err(format!(
            "secret key only contains {} shares, need {}",
            active_shares.len(),
            threshold
        ));
    }

    'attempts: for attempt in 0..MAX_RETRY_ATTEMPTS {
        let mut signers = Vec::with_capacity(active_shares.len());
        for share in &active_shares {
            let signer = ThresholdSigner::new(share.clone(), envelope.public_key.clone(), config)
                .map_err(|e| format!("failed to create threshold signer: {e}"))?;
            signers.push(signer);
        }

        let party_ids: Vec<u32> = signers.iter().map(|signer| signer.party_id()).collect();

        let mut round1 = Vec::with_capacity(signers.len());
        for signer in &mut signers {
            let seed = derive_attempt_seed(mode, &rnd, attempt, signer.party_id());
            let mut rng = ChaCha20Rng::from_seed(seed);
            match signer.round1_commit(&mut rng) {
                Ok(broadcast) => round1.push(broadcast),
                Err(e) if is_retryable_threshold_error(&e) => continue 'attempts,
                Err(e) => return Err(format!("round1 failed: {e}")),
            }
        }

        let mut round2 = Vec::with_capacity(signers.len());
        for idx in 0..signers.len() {
            let others: Vec<_> = round1
                .iter()
                .filter(|broadcast| broadcast.party_id != party_ids[idx])
                .cloned()
                .collect();
            match signers[idx].round2_reveal(message, b"", &others) {
                Ok(broadcast) => round2.push(broadcast),
                Err(e) if is_retryable_threshold_error(&e) => continue 'attempts,
                Err(e) => return Err(format!("round2 failed: {e}")),
            }
        }

        let mut round3 = Vec::with_capacity(signers.len());
        for idx in 0..signers.len() {
            let others: Vec<_> = round2
                .iter()
                .filter(|broadcast| broadcast.party_id != party_ids[idx])
                .cloned()
                .collect();
            match signers[idx].round3_respond(&others) {
                Ok(broadcast) => round3.push(broadcast),
                Err(e) if is_retryable_threshold_error(&e) => continue 'attempts,
                Err(e) => return Err(format!("round3 failed: {e}")),
            }
        }

        match signers[0].combine_with_message(message, b"", &round2, &round3) {
            Ok(signature) => {
                if qp_rusty_crystals_threshold::verify_signature(
                    &envelope.public_key,
                    message,
                    b"",
                    &signature,
                ) {
                    return Ok(signature.into_bytes());
                }
                continue 'attempts;
            }
            Err(e) if is_retryable_threshold_error(&e) => continue 'attempts,
            Err(e) => return Err(format!("combine failed: {e}")),
        }
    }

    Err(format!(
        "threshold signing failed after {} deterministic attempts",
        MAX_RETRY_ATTEMPTS
    ))
}

fn handle_sign(req: &Request, mode: ThresholdMode) -> Response {
    if let Err(resp) = expect_param_set(&req.params) {
        return resp;
    }

    let secret_key = match get_input_bytes(&req.inputs, "sk") {
        Ok(bytes) => bytes,
        Err(e) => return err_resp(e),
    };
    let envelope = match decode_envelope(&secret_key) {
        Ok(envelope) => envelope,
        Err(e) => return err_resp(e),
    };

    let message = match get_input_bytes(&req.inputs, "message") {
        Ok(bytes) => bytes,
        Err(e) => return err_resp(e),
    };
    let rnd = match get_input_bytes(&req.inputs, "rnd")
        .and_then(|bytes| expect_fixed::<32>(bytes, "rnd"))
    {
        Ok(rnd) => rnd,
        Err(e) => return err_resp(e),
    };

    let signature = match sign_with_threshold(&envelope, mode, &message, rnd) {
        Ok(signature) => signature,
        Err(e) => return err_resp(e),
    };

    let mut outputs = HashMap::new();
    outputs.insert("signature".to_string(), hex::encode(signature));
    ok_resp(outputs)
}

fn handle_verify(req: &Request) -> Response {
    if let Err(resp) = expect_param_set(&req.params) {
        return resp;
    }

    let pk_bytes = match get_input_bytes(&req.inputs, "pk") {
        Ok(bytes) => bytes,
        Err(e) => return err_resp(e),
    };
    let signature_bytes = match get_input_bytes_any(&req.inputs, &["sigma", "signature"]) {
        Ok(bytes) => bytes,
        Err(e) => return err_resp(e),
    };
    let message = match get_input_bytes(&req.inputs, "message") {
        Ok(bytes) => bytes,
        Err(e) => return err_resp(e),
    };

    let public_key = match PublicKey::from_bytes(&pk_bytes) {
        Ok(public_key) => public_key,
        Err(_) => return valid_resp(false),
    };
    let signature = match Signature::from_bytes(&signature_bytes) {
        Some(signature) => signature,
        None => return valid_resp(false),
    };

    valid_resp(qp_rusty_crystals_threshold::verify_signature(
        &public_key,
        &message,
        b"",
        &signature,
    ))
}

fn handle_request(req: &Request, mode: ThresholdMode) -> Response {
    match req.function.as_str() {
        "ML_DSA_KeyGen" => handle_keygen(req, mode),
        "ML_DSA_Sign" => handle_sign(req, mode),
        "ML_DSA_Verify" => handle_verify(req),
        _ => unsupported_resp(),
    }
}

fn handle_request_safe(req: &Request, mode: ThresholdMode) -> Response {
    match panic::catch_unwind(panic::AssertUnwindSafe(|| handle_request(req, mode))) {
        Ok(resp) => resp,
        Err(e) => {
            let msg = if let Some(s) = e.downcast_ref::<&str>() {
                s.to_string()
            } else if let Some(s) = e.downcast_ref::<String>() {
                s.clone()
            } else {
                "unknown panic".to_string()
            };
            err_resp(format!("panic: {msg}"))
        }
    }
}

fn main() {
    let mode = match parse_mode_from_args() {
        Ok(mode) => mode,
        Err(err) => {
            eprintln!("{err}");
            std::process::exit(1);
        }
    };

    let stdout = io::stdout();
    let mut out = stdout.lock();

    let handshake = Handshake {
        implementation: format!(
            "qp-rusty-crystals-threshold@illuzen/threshold:{}",
            mode.as_str()
        ),
        functions: vec![
            "ML_DSA_KeyGen".to_string(),
            "ML_DSA_Sign".to_string(),
            "ML_DSA_Verify".to_string(),
        ],
    };
    serde_json::to_writer(&mut out, &handshake).unwrap();
    out.write_all(b"\n").unwrap();
    out.flush().unwrap();

    let stdin = io::stdin();
    for line in stdin.lock().lines() {
        let line = match line {
            Ok(line) => line,
            Err(_) => break,
        };
        if line.trim().is_empty() {
            break;
        }

        let req: Request = match serde_json::from_str(&line) {
            Ok(req) => req,
            Err(e) => {
                let resp = err_resp(format!("invalid JSON: {e}"));
                serde_json::to_writer(&mut out, &resp).unwrap();
                out.write_all(b"\n").unwrap();
                out.flush().unwrap();
                continue;
            }
        };

        let resp = handle_request_safe(&req, mode);
        serde_json::to_writer(&mut out, &resp).unwrap();
        out.write_all(b"\n").unwrap();
        out.flush().unwrap();
    }
}
