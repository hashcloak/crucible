use std::collections::HashMap;
use std::io::{self, BufRead, Write};
use std::panic;

mod raw_mldsa87;

use qp_rusty_crystals_dilithium::SensitiveBytes32;
use qp_rusty_crystals_dilithium::ml_dsa_87::{Keypair, PUBLICKEYBYTES, SECRETKEYBYTES};
use serde::{Deserialize, Serialize};

const SUPPORTED_PARAM_SET: i64 = 87;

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

fn get_input_bytes(inputs: &HashMap<String, String>, key: &str) -> Result<Vec<u8>, String> {
    let hex_str = inputs
        .get(key)
        .ok_or_else(|| format!("missing input '{key}'"))?;
    hex::decode(hex_str).map_err(|e| format!("invalid hex for '{key}': {e}"))
}

fn get_input_bytes_any(inputs: &HashMap<String, String>, keys: &[&str]) -> Result<Vec<u8>, String> {
    for key in keys {
        if let Some(hex_str) = inputs.get(*key) {
            return hex::decode(hex_str).map_err(|e| format!("invalid hex for '{key}': {e}"));
        }
    }

    Err(format!("missing input '{}'", keys.join("' or '")))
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

fn expect_fixed<const N: usize>(bytes: Vec<u8>, label: &str) -> Result<[u8; N], String> {
    let len = bytes.len();
    bytes
        .try_into()
        .map_err(|_| format!("{label} must be {N} bytes, got {len}"))
}

fn handle_keygen(req: &Request) -> Response {
    if let Err(resp) = expect_param_set(&req.params) {
        return resp;
    }

    let seed = match get_input_bytes(&req.inputs, "seed")
        .and_then(|bytes| expect_fixed::<32>(bytes, "seed"))
    {
        Ok(seed) => seed,
        Err(e) => return err_resp(e),
    };

    let mut seed = seed;
    let keypair = Keypair::generate(SensitiveBytes32::from(&mut seed));

    let mut outputs = HashMap::new();
    outputs.insert("pk".to_string(), hex::encode(keypair.public.to_bytes()));
    outputs.insert("sk".to_string(), hex::encode(keypair.secret.to_bytes()));
    ok_resp(outputs)
}

fn handle_sign(req: &Request) -> Response {
    if let Err(resp) = expect_param_set(&req.params) {
        return resp;
    }

    let sk_bytes = match get_input_bytes(&req.inputs, "sk") {
        Ok(bytes) => bytes,
        Err(e) => return err_resp(e),
    };
    if sk_bytes.len() != SECRETKEYBYTES {
        return err_resp(format!(
            "sk must be {SECRETKEYBYTES} bytes, got {}",
            sk_bytes.len()
        ));
    }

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

    let signature = raw_mldsa87::sign_raw_message(&sk_bytes, &message, Some(rnd));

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
    if pk_bytes.len() != PUBLICKEYBYTES {
        return err_resp(format!(
            "pk must be {PUBLICKEYBYTES} bytes, got {}",
            pk_bytes.len()
        ));
    }

    let message = match get_input_bytes(&req.inputs, "message") {
        Ok(bytes) => bytes,
        Err(e) => return err_resp(e),
    };
    let signature = match get_input_bytes_any(&req.inputs, &["sigma", "signature"]) {
        Ok(bytes) => bytes,
        Err(e) => return err_resp(e),
    };

    let valid = raw_mldsa87::verify_raw_message(&signature, &message, &pk_bytes);

    let mut outputs = HashMap::new();
    outputs.insert(
        "valid".to_string(),
        if valid { "01" } else { "00" }.to_string(),
    );
    ok_resp(outputs)
}

fn handle_request(req: &Request) -> Response {
    match req.function.as_str() {
        "ML_DSA_KeyGen" => handle_keygen(req),
        "ML_DSA_Sign" => handle_sign(req),
        "ML_DSA_Verify" => handle_verify(req),
        _ => unsupported_resp(),
    }
}

fn handle_request_safe(req: &Request) -> Response {
    match panic::catch_unwind(panic::AssertUnwindSafe(|| handle_request(req))) {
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
    let stdout = io::stdout();
    let mut out = stdout.lock();

    let handshake = Handshake {
        implementation: "qp-rusty-crystals-dilithium@illuzen/threshold".to_string(),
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

        let resp = handle_request_safe(&req);
        serde_json::to_writer(&mut out, &resp).unwrap();
        out.write_all(b"\n").unwrap();
        out.flush().unwrap();
    }
}
