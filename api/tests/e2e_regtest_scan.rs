use std::net::SocketAddr;
use std::sync::Arc;

use corepc_node::client::bitcoin::Amount;
use corepc_node::Node;
use reqwest::StatusCode;
use serde_json::{json, Value};
use stealth_bitcoincore::{read_cookie_file, BitcoinCoreRpc};
use tokio::sync::oneshot;

#[tokio::test]
async fn scan_descriptor_clean_then_findings_after_regtest_activity() {
    let node = start_node();
    let mining_addr = node.client.new_address().unwrap();
    mine(&node, 110, &mining_addr);

    let alice = node.create_wallet("alice").unwrap();
    let bob = node.create_wallet("bob").unwrap();

    // Fund bob so it can create payments to alice.
    let bob_fund_addr = bob.new_address().unwrap();
    node.client
        .send_to_address(&bob_fund_addr, Amount::from_btc(2.0).unwrap())
        .unwrap();
    mine(&node, 1, &mining_addr);

    let reused_addr = alice.new_address().unwrap();
    let descriptor = alice
        .get_address_info(&reused_addr)
        .unwrap()
        .descriptor
        .expect("wallet address has no descriptor");

    let rpc_url = node.rpc_url();
    let cookie_path = node.params.cookie_file.clone();
    let gateway = tokio::task::spawn_blocking(move || {
        let (user, pass) = read_cookie_file(&cookie_path).expect("failed to read cookie file");
        BitcoinCoreRpc::from_url(&rpc_url, Some(user), Some(pass)).expect("failed to build gateway")
    })
    .await
    .unwrap();
    let server = ApiServer::spawn(gateway).await;
    let client = reqwest::Client::new();

    // A freshly derived, never-used descriptor has no on-chain history: the
    // scan analyzes nothing, which is distinct from an analyzed-and-clean wallet.
    let first = scan_descriptor(&client, &server, &descriptor).await;
    assert_eq!(first.status, StatusCode::OK);
    assert_eq!(first.body["summary"]["clean"], Value::Bool(false));
    assert_eq!(first.body["summary"]["analyzed_nothing"], Value::Bool(true));
    assert_eq!(first.body["stats"]["transactions_analyzed"], Value::from(0));

    // Reuse one receive address twice to trigger address-reuse finding.
    bob.send_to_address(&reused_addr, Amount::from_sat(1_000_000))
        .unwrap();
    bob.send_to_address(&reused_addr, Amount::from_sat(2_000_000))
        .unwrap();
    mine(&node, 1, &mining_addr);

    let second = scan_descriptor(&client, &server, &descriptor).await;
    assert_eq!(second.status, StatusCode::OK);
    assert_eq!(second.body["summary"]["clean"], Value::Bool(false));
    assert!(
        second.body["summary"]["findings"]
            .as_u64()
            .unwrap_or_default()
            > 0
    );
    assert!(
        second.body["stats"]["transactions_analyzed"]
            .as_u64()
            .unwrap_or_default()
            > 0
    );

    server.stop().await;
}

#[tokio::test]
async fn async_scan_job_completes_and_delete_reports_final_state() {
    let node = start_node();
    let mining_addr = node.client.new_address().unwrap();
    mine(&node, 110, &mining_addr);

    let alice = node.create_wallet("alice_async").unwrap();
    let alice_addr = alice.new_address().unwrap();
    node.client
        .send_to_address(&alice_addr, Amount::ONE_BTC)
        .unwrap();
    mine(&node, 1, &mining_addr);

    let descriptor = alice
        .get_address_info(&alice_addr)
        .unwrap()
        .descriptor
        .expect("wallet address has no descriptor");

    let rpc_url = node.rpc_url();
    let cookie_path = node.params.cookie_file.clone();
    let gateway = tokio::task::spawn_blocking(move || {
        let (user, pass) = read_cookie_file(&cookie_path).expect("failed to read cookie file");
        BitcoinCoreRpc::from_url(&rpc_url, Some(user), Some(pass)).expect("failed to build gateway")
    })
    .await
    .unwrap();
    let server = ApiServer::spawn(gateway).await;
    let client = reqwest::Client::new();

    let created = client
        .post(server.url("/api/wallet/scans"))
        .json(&json!({ "descriptor": descriptor }))
        .send()
        .await
        .unwrap();
    assert_eq!(created.status(), StatusCode::ACCEPTED);
    let created: Value = created.json().await.unwrap();
    let scan_id = created["scan_id"].as_str().expect("scan_id string");

    const VALID_STATES: [&str; 7] = [
        "pending",
        "rescanning",
        "loading_history",
        "analyzing",
        "done",
        "failed",
        "cancelled",
    ];
    let mut last = Value::Null;
    for _ in 0..300 {
        let response = client
            .get(server.url(&format!("/api/wallet/scans/{scan_id}")))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        last = response.json().await.unwrap();
        let state = last["state"].as_str().expect("state string");
        assert!(VALID_STATES.contains(&state), "unexpected state: {state}");
        if matches!(state, "done" | "failed" | "cancelled") {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }

    assert_eq!(last["state"], "done", "job did not finish cleanly: {last}");
    assert!(last["error"].is_null(), "{last}");
    assert!(
        last["report"]["stats"]["transactions_analyzed"]
            .as_u64()
            .unwrap_or_default()
            >= 1,
        "report missing wallet activity: {last}"
    );

    // Deleting a finished job reports its final state with 200.
    let deleted = client
        .delete(server.url(&format!("/api/wallet/scans/{scan_id}")))
        .send()
        .await
        .unwrap();
    assert_eq!(deleted.status(), StatusCode::OK);
    let deleted: Value = deleted.json().await.unwrap();
    assert_eq!(deleted["state"], "done");

    server.stop().await;
}

fn start_node() -> Node {
    let exe = corepc_node::exe_path().expect("bitcoind not found");
    let mut conf = corepc_node::Conf::default();
    conf.args.push("-txindex");
    Node::with_conf(exe, &conf).expect("failed to start regtest node")
}

fn mine(node: &Node, blocks: usize, addr: &corepc_node::client::bitcoin::Address) {
    node.client.generate_to_address(blocks, addr).unwrap();
}

#[tokio::test]
async fn cache_wallet_flag_keeps_the_scan_wallet_on_the_node() {
    let node = start_node();
    let mining_addr = node.client.new_address().unwrap();
    mine(&node, 110, &mining_addr);
    let alice = node.create_wallet("alice").unwrap();
    let addr = alice.new_address().unwrap();
    node.client
        .send_to_address(&addr, Amount::from_sat(500_000))
        .unwrap();
    mine(&node, 1, &mining_addr);

    let rpc_url = node.rpc_url();
    let cookie_path = node.params.cookie_file.clone();
    let gateway = tokio::task::spawn_blocking(move || {
        let (user, pass) = read_cookie_file(&cookie_path).expect("failed to read cookie file");
        BitcoinCoreRpc::from_url(&rpc_url, Some(user), Some(pass)).expect("failed to build gateway")
    })
    .await
    .unwrap();
    let server = ApiServer::spawn(gateway).await;
    let client = reqwest::Client::new();

    let response = client
        .post(server.url("/api/wallet/scan"))
        .json(&json!({ "descriptor": format!("addr({addr})"), "cache_wallet": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let loaded: Vec<String> = node.client.call("listwallets", &[]).unwrap();
    assert!(
        loaded.iter().any(|w| w.starts_with("_stealth_cache_")),
        "cache_wallet must reach the engine and keep the wallet, got: {loaded:?}"
    );
    server.stop().await;
}

#[tokio::test]
async fn a_job_above_max_txs_stops_and_goes_on_when_sent_again_with_the_count() {
    let node = start_node();
    let mining_addr = node.client.new_address().unwrap();
    mine(&node, 110, &mining_addr);
    let alice = node.create_wallet("alice").unwrap();
    let addr = alice.new_address().unwrap();
    for _ in 0..5 {
        node.client
            .send_to_address(&addr, Amount::from_sat(100_000))
            .unwrap();
        mine(&node, 1, &mining_addr);
    }

    let rpc_url = node.rpc_url();
    let cookie_path = node.params.cookie_file.clone();
    let gateway = tokio::task::spawn_blocking(move || {
        let (user, pass) = read_cookie_file(&cookie_path).expect("failed to read cookie file");
        BitcoinCoreRpc::from_url(&rpc_url, Some(user), Some(pass)).expect("failed to build gateway")
    })
    .await
    .unwrap();
    let server = ApiServer::spawn(gateway).await;
    let client = reqwest::Client::new();
    let descriptor = format!("addr({addr})");

    let stopped = finished_job(
        &client,
        &server,
        json!({ "descriptor": descriptor, "max_txs": 3 }),
    )
    .await;
    assert_eq!(stopped["state"], "failed", "{stopped}");
    assert_eq!(
        stopped["limit_exceeded"],
        json!({ "of": "wallet", "tx_count": 5, "limit": 3 })
    );
    let loaded: Vec<String> = node.client.call("listwallets", &[]).unwrap();
    assert!(
        !loaded.iter().any(|w| w.starts_with("_stealth")),
        "the scan wallet must be unloaded: {loaded:?}"
    );

    let tx_count = stopped["limit_exceeded"]["tx_count"].clone();
    let done = finished_job(
        &client,
        &server,
        json!({ "descriptor": descriptor, "max_txs": tx_count }),
    )
    .await;
    assert_eq!(done["state"], "done", "{done}");
    assert_eq!(done["report"]["stats"]["transactions_analyzed"], 5);
    server.stop().await;
}

async fn finished_job(client: &reqwest::Client, server: &ApiServer, body: Value) -> Value {
    let created: Value = client
        .post(server.url("/api/wallet/scans"))
        .json(&body)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let scan_id = created["scan_id"].as_str().expect("scan_id string");
    for _ in 0..300 {
        let job: Value = client
            .get(server.url(&format!("/api/wallet/scans/{scan_id}")))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        if matches!(job["state"].as_str(), Some("done" | "failed" | "cancelled")) {
            return job;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    panic!("the scan job never finished");
}

async fn scan_descriptor(
    client: &reqwest::Client,
    server: &ApiServer,
    descriptor: &str,
) -> ScanResponse {
    let response = client
        .post(server.url("/api/wallet/scan"))
        .json(&json!({ "descriptor": descriptor }))
        .send()
        .await
        .unwrap();
    let status = response.status();
    let body: Value = response.json().await.unwrap();
    ScanResponse { status, body }
}

struct ScanResponse {
    status: StatusCode,
    body: Value,
}

struct ApiServer {
    address: SocketAddr,
    shutdown_tx: Option<oneshot::Sender<()>>,
    handle: tokio::task::JoinHandle<()>,
    /// Held so the gateway outlives the server task; dropped explicitly
    /// on a blocking thread to avoid reqwest::blocking runtime panics.
    gateway: Option<Arc<dyn stealth_engine::gateway::BlockchainGateway + Send + Sync>>,
}

impl ApiServer {
    async fn spawn(gateway: BitcoinCoreRpc) -> Self {
        let gateway: Arc<dyn stealth_engine::gateway::BlockchainGateway + Send + Sync> =
            Arc::new(gateway);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (shutdown_tx, shutdown_rx) = oneshot::channel();

        let server = axum::serve(
            listener,
            stealth_api::app_with_gateway(Some(gateway.clone())),
        )
        .with_graceful_shutdown(async {
            let _ = shutdown_rx.await;
        });

        let handle = tokio::spawn(async move {
            let _ = server.await;
        });

        Self {
            address,
            shutdown_tx: Some(shutdown_tx),
            handle,
            gateway: Some(gateway),
        }
    }

    fn url(&self, path_and_query: &str) -> String {
        format!("http://{}{}", self.address, path_and_query)
    }

    async fn stop(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        let _ = self.handle.await;
        // Drop the gateway (reqwest::blocking::Client) on a blocking
        // thread so its internal Tokio runtime can shut down safely.
        if let Some(gw) = self.gateway.take() {
            tokio::task::spawn_blocking(move || drop(gw)).await.ok();
        }
    }
}

async fn gateway_with(rpc_url: String, user: String, pass: String) -> BitcoinCoreRpc {
    tokio::task::spawn_blocking(move || {
        BitcoinCoreRpc::from_url(&rpc_url, Some(user), Some(pass)).expect("failed to build gateway")
    })
    .await
    .unwrap()
}

async fn post_scan(server: &ApiServer, body: Value) -> ScanResponse {
    let response = reqwest::Client::new()
        .post(server.url("/api/wallet/scan"))
        .json(&body)
        .send()
        .await
        .unwrap();
    let status = response.status();
    let body: Value = response.json().await.unwrap();
    ScanResponse { status, body }
}

#[tokio::test]
async fn a_txid_the_node_does_not_know_is_404_never_502() {
    let node = start_node();
    let (user, pass) = read_cookie_file(&node.params.cookie_file).expect("cookie");
    let server = ApiServer::spawn(gateway_with(node.rpc_url(), user, pass).await).await;
    let unknown = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
    let answer = post_scan(
        &server,
        json!({ "utxos": [{ "txid": unknown, "vout": 0 }] }),
    )
    .await;
    assert_eq!(answer.status, StatusCode::NOT_FOUND, "{}", answer.body);
    assert_eq!(answer.body["error"]["code"], "not_found");
    let message = answer.body["error"]["message"].as_str().unwrap_or_default();
    assert!(message.contains(unknown), "{message}");
    server.stop().await;
}

#[tokio::test]
async fn a_descriptor_the_node_cannot_parse_is_400() {
    let node = start_node();
    let (user, pass) = read_cookie_file(&node.params.cookie_file).expect("cookie");
    let server = ApiServer::spawn(gateway_with(node.rpc_url(), user, pass).await).await;
    let answer = post_scan(&server, json!({ "descriptor": "addr(not-an-address)" })).await;
    assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{}", answer.body);
    assert_eq!(answer.body["error"]["code"], "invalid_input");
    server.stop().await;
}

#[tokio::test]
async fn credentials_the_node_refuses_are_502_and_never_echoed() {
    let node = start_node();
    let secret = "hunter2-not-echoed";
    let server =
        ApiServer::spawn(gateway_with(node.rpc_url(), "nobody".into(), secret.into()).await).await;
    let answer = post_scan(
        &server,
        json!({ "descriptor": "addr(bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080)" }),
    )
    .await;
    assert_eq!(answer.status, StatusCode::BAD_GATEWAY, "{}", answer.body);
    assert_eq!(answer.body["error"]["code"], "node_auth_failed");
    assert!(!answer.body.to_string().contains(secret), "{}", answer.body);
    server.stop().await;
}

#[tokio::test]
async fn a_node_that_is_not_listening_is_503() {
    let server = ApiServer::spawn(
        gateway_with("http://127.0.0.1:1".into(), "alice".into(), "s3cret".into()).await,
    )
    .await;
    let answer = post_scan(
        &server,
        json!({ "descriptor": "addr(bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080)" }),
    )
    .await;
    assert_eq!(
        answer.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        answer.body
    );
    assert_eq!(answer.body["error"]["code"], "node_unreachable");
    assert!(
        !answer.body.to_string().contains("s3cret"),
        "{}",
        answer.body
    );
    server.stop().await;
}
