use serde_json::{Value, json};
use std::{
    env,
    io::{Read, Write},
    net::TcpStream,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

pub struct Rpc {
    address: String,
    log: Option<PathBuf>,
}

impl Rpc {
    pub fn new(address: impl Into<String>) -> Self {
        let log = env::var_os("WO05_RPC_LOG").map(PathBuf::from);
        Self { address: address.into(), log }
    }

    pub fn call(&self, method: &str, params: Value) -> Result<Value, String> {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let body = serde_json::to_vec(&json!({
            "id": id,
            "jsonrpc": "2.0",
            "method": method,
            "params": params,
        }))
        .map_err(|e| e.to_string())?;
        let mut stream = TcpStream::connect(&self.address).map_err(|e| e.to_string())?;
        write!(
            stream,
            "POST / HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
            self.address,
            body.len()
        )
        .map_err(|e| e.to_string())?;
        stream.write_all(&body).map_err(|e| e.to_string())?;
        let mut response = Vec::new();
        stream.read_to_end(&mut response).map_err(|e| e.to_string())?;
        let split = response
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .ok_or_else(|| "malformed HTTP response".to_string())?;
        let value: Value = serde_json::from_slice(&response[split + 4..])
            .map_err(|e| format!("invalid JSON-RPC response: {e}"))?;
        if let Some(log) = &self.log {
            if let Some(parent) = log.parent() {
                std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            let mut file = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(log)
                .map_err(|e| e.to_string())?;
            writeln!(
                file,
                "{} {} {}",
                method,
                serde_json::to_string(&params).map_err(|e| e.to_string())?,
                serde_json::to_string(&value).map_err(|e| e.to_string())?
            )
            .map_err(|e| e.to_string())?;
        }
        if let Some(error) = value.get("error") {
            return Err(error.to_string());
        }
        value
            .get("result")
            .cloned()
            .ok_or_else(|| "JSON-RPC response omitted result".to_string())
    }
}

pub fn run_cli() -> Result<(), String> {
    let mut args = env::args().skip(1);
    match args.next().as_deref() {
        Some("rpc") => {
            let address = args.next().unwrap_or_else(|| "127.0.0.1:28114".to_string());
            let method = args.next().ok_or("rpc requires method")?;
            let params: Value = args
                .next()
                .map(|raw| serde_json::from_str(&raw).map_err(|e| e.to_string()))
                .transpose()?
                .unwrap_or_else(|| json!([]));
            println!("{}", Rpc::new(address).call(&method, params)?);
            Ok(())
        }
        Some("run") => crate::chain::run(),
        _ => Err("usage: wo-morph-05-node-harness run | rpc [ADDRESS] METHOD [PARAMS_JSON]".into()),
    }
}

pub fn decode_hex(value: &str) -> Result<Vec<u8>, String> {
    let value = value.strip_prefix("0x").unwrap_or(value);
    if value.len() % 2 != 0 {
        return Err("odd hex length".into());
    }
    value
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let pair = std::str::from_utf8(pair).map_err(|e| e.to_string())?;
            u8::from_str_radix(pair, 16).map_err(|e| e.to_string())
        })
        .collect()
}

pub fn encode_hex(value: &[u8]) -> String {
    value.iter().map(|byte| format!("{byte:02x}")).collect()
}
