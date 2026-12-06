use {
    crossbeam_channel::{Sender, bounded},
    serde_json::{Value, json},
    solana_client::client_error::reqwest::{
        Client, header::ACCEPT_ENCODING, redirect::Policy, retry,
    },
    solana_hash::Hash,
    solana_transaction::{Transaction, versioned::VersionedTransaction},
    solana_transaction_status::{Encodable, EncodedTransaction, UiTransactionEncoding},
    std::{
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
        thread::{Builder, JoinHandle},
        time::{Duration, Instant},
    },
};

const DEVNET_GENESIS: &str = "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG";
const DEVNET_RPC: &str = "https://api.devnet.solana.com/";
pub(super) const RPC_DEADLINE: Duration = Duration::from_secs(3);
const MAX_RESPONSE_BYTES: usize = 16_384;

pub(super) struct Offer {
    pub(super) transaction: Transaction,
    pub(super) live: Arc<AtomicBool>,
    pub(super) deadline: Instant,
    pub(super) min_context_slot: u64,
    pub(super) er_slot: u64,
    pub(super) phase: &'static str,
}

impl Offer {
    fn current(&self) -> bool {
        self.live.load(Ordering::Acquire) && Instant::now() < self.deadline
    }
}

pub(super) fn spawn(genesis: Hash) -> Option<(Sender<Offer>, JoinHandle<()>)> {
    if genesis.to_string() != DEVNET_GENESIS {
        return None;
    }
    // Rendezvous only: RPC can accept new work only while no request is in flight.
    let (sender, receiver) = bounded::<Offer>(0);
    let join = Builder::new().name("solPortalRpc".into()).spawn(move || {
        let runtime = match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(runtime) => runtime,
            Err(error) => {
                log::warn!("Portal devnet RPC fallback runtime unavailable: {error}");
                return;
            }
        };
        let client = match Client::builder()
            .https_only(true)
            .no_proxy()
            .redirect(Policy::none())
            .retry(retry::never())
            .connect_timeout(RPC_DEADLINE)
            .build()
        {
            Ok(client) => client,
            Err(error) => {
                log::warn!("Portal devnet RPC fallback client unavailable: {error}");
                return;
            }
        };
        log::info!("Portal devnet RPC fallback enabled");
        let mut pinned = false;
        while let Ok(offer) = receiver.recv() {
            let result = runtime.block_on(async {
                tokio::time::timeout_at(
                    offer.deadline.into(),
                    submit(&client, DEVNET_RPC, &offer, &mut pinned),
                )
                .await
            });
            let outcome = match result {
                Ok(Ok(())) => "rpc_accepted",
                Ok(Err(reason)) => reason,
                Err(_) => "rpc_deadline",
            };
            log::info!(
                "Portal settlement RPC fallback phase={} er_slot={} signature={} outcome={outcome}",
                offer.phase,
                offer.er_slot,
                offer
                    .transaction
                    .signatures
                    .first()
                    .copied()
                    .unwrap_or_default()
            );
        }
    });
    match join {
        Ok(join) => Some((sender, join)),
        Err(error) => {
            log::warn!("Portal devnet RPC fallback worker unavailable: {error}");
            None
        }
    }
}

fn send_params(transaction: &Transaction, min_context_slot: u64) -> Result<Value, &'static str> {
    let EncodedTransaction::Binary(wire, _) =
        VersionedTransaction::from(transaction.clone()).encode(UiTransactionEncoding::Base64)
    else {
        return Err("rpc_encoding_invalid");
    };
    Ok(json!([wire, {
        "encoding": "base64", "skipPreflight": false, "preflightCommitment": "processed",
        "maxRetries": 0, "minContextSlot": min_context_slot,
    }]))
}

async fn submit(
    client: &Client,
    url: &str,
    offer: &Offer,
    pinned: &mut bool,
) -> Result<(), &'static str> {
    if !offer.current() {
        return Err("rpc_cancelled");
    }
    if !*pinned {
        if rpc(client, url, 1, "getGenesisHash", json!([]))
            .await?
            .as_str()
            != Some(DEVNET_GENESIS)
        {
            return Err("rpc_genesis_mismatch");
        }
        *pinned = true;
    }
    let params = send_params(&offer.transaction, offer.min_context_slot)?;
    if !offer.current() {
        return Err("rpc_cancelled");
    }
    let signature = offer
        .transaction
        .signatures
        .first()
        .ok_or("rpc_missing_signature")?
        .to_string();
    let result = rpc(client, url, 2, "sendTransaction", params).await?;
    if result.as_str() != Some(&signature) {
        return Err("rpc_signature_mismatch");
    }
    Ok(())
}

async fn rpc(
    client: &Client,
    url: &str,
    id: u64,
    method: &str,
    params: Value,
) -> Result<Value, &'static str> {
    let mut response = client
        .post(url)
        .header(ACCEPT_ENCODING, "identity")
        .json(&json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}))
        .send()
        .await
        .map_err(|_| "rpc_transport_error")?;
    if response.status().as_u16() == 429 {
        return Err("rpc_rate_limited");
    }
    if !response.status().is_success() {
        return Err("rpc_http_error");
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| "rpc_transport_error")? {
        if chunk.len() > MAX_RESPONSE_BYTES.saturating_sub(bytes.len()) {
            return Err("rpc_response_oversized");
        }
        bytes.extend(chunk);
    }
    let json: Value = serde_json::from_slice(&bytes).map_err(|_| "rpc_response_invalid")?;
    if json["jsonrpc"] != "2.0" || json["id"] != id {
        return Err("rpc_response_invalid");
    }
    if json.get("error").is_some() {
        return Err("rpc_rejected");
    }
    json.get("result").cloned().ok_or("rpc_response_invalid")
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        solana_keypair::Keypair,
        solana_pubkey::Pubkey,
        solana_signer::Signer,
        solana_system_interface::instruction::transfer,
        solana_transaction_status::TransactionBinaryEncoding,
        std::{
            io::{BufRead, BufReader, Read, Write},
            net::TcpListener,
        },
    };

    fn offer() -> Offer {
        let payer = Keypair::new();
        Offer {
            transaction: Transaction::new_signed_with_payer(
                &[transfer(&payer.pubkey(), &Pubkey::new_unique(), 1)],
                Some(&payer.pubkey()),
                &[&payer],
                Hash::new_unique(),
            ),
            live: Arc::new(AtomicBool::new(true)),
            deadline: Instant::now() + RPC_DEADLINE,
            min_context_slot: 17,
            er_slot: 23,
            phase: "propose_v2",
        }
    }

    fn fixture(responses: Vec<String>) -> (String, JoinHandle<Vec<Value>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let thread = std::thread::spawn(move || {
            responses
                .into_iter()
                .map(|result| {
                    let until = Instant::now() + Duration::from_secs(5);
                    let mut stream = loop {
                        match listener.accept() {
                            Ok((stream, _)) => break stream,
                            Err(error)
                                if error.kind() == std::io::ErrorKind::WouldBlock
                                    && Instant::now() < until =>
                            {
                                std::thread::sleep(Duration::from_millis(5));
                            }
                            Err(error) => panic!("expected one bounded HTTP request: {error}"),
                        }
                    };
                    stream
                        .set_read_timeout(Some(Duration::from_secs(2)))
                        .unwrap();
                    let mut reader = BufReader::new(&stream);
                    let mut content_len = None;
                    loop {
                        let mut line = String::new();
                        assert!(reader.read_line(&mut line).unwrap() > 0);
                        if line == "\r\n" {
                            break;
                        }
                        if let Some(len) = line.to_ascii_lowercase().strip_prefix("content-length:")
                        {
                            content_len = Some(len.trim().parse::<usize>().unwrap());
                        }
                    }
                    let mut bytes = vec![0; content_len.unwrap()];
                    reader.read_exact(&mut bytes).unwrap();
                    let request: Value = serde_json::from_slice(&bytes).unwrap();
                    let response = json!({"jsonrpc": "2.0", "id": request["id"], "result": result})
                        .to_string();
                    write!(
                        stream,
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: \
                         {}\r\nConnection: close\r\n\r\n{}",
                        response.len(),
                        response
                    )
                    .unwrap();
                    request
                })
                .collect()
        });
        (url, thread)
    }

    #[tokio::test]
    async fn devnet_rpc_preflights_the_original_signed_wire() {
        let offer = offer();
        let (url, server) = fixture(vec![
            DEVNET_GENESIS.into(),
            offer.transaction.signatures[0].to_string(),
        ]);
        assert_eq!(
            submit(
                &Client::builder().no_proxy().build().unwrap(),
                &url,
                &offer,
                &mut false
            )
            .await,
            Ok(())
        );
        let requests = server.join().unwrap();
        assert_eq!(requests[0]["method"], "getGenesisHash");
        assert_eq!(requests[1]["method"], "sendTransaction");
        assert_eq!(
            requests[1]["params"][1],
            json!({"encoding":"base64", "skipPreflight":false,
            "preflightCommitment":"processed", "maxRetries":0, "minContextSlot":17})
        );
        let wire = requests[1]["params"][0].as_str().unwrap().to_string();
        let decoded = EncodedTransaction::Binary(wire, TransactionBinaryEncoding::Base64)
            .decode()
            .unwrap();
        assert_eq!(
            bincode::serialize(&decoded).unwrap(),
            bincode::serialize(&offer.transaction).unwrap()
        );
    }

    #[tokio::test]
    async fn unset_or_wrong_network_never_receives_transaction_bytes() {
        assert!(spawn(Hash::new_unique()).is_none());
        let (url, server) = fixture(vec![Hash::new_unique().to_string()]);
        let offer = offer();
        assert_eq!(
            submit(
                &Client::builder().no_proxy().build().unwrap(),
                &url,
                &offer,
                &mut false
            )
            .await,
            Err("rpc_genesis_mismatch")
        );
        assert_eq!(server.join().unwrap()[0]["method"], "getGenesisHash");
    }
}
