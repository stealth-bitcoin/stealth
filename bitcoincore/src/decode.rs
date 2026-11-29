//! Decoding: raw transactions into DecodedTransaction, and the node values they carry.

use bitcoin::address::NetworkUnchecked;
use bitcoin::{Address, Amount, Txid};
use serde::Deserialize;
use serde_json::{json, Value};
use stealth_model::error::AnalysisError;
use stealth_model::gateway::{
    DecodedTransaction, DescriptorType, TxFetchResults, TxInputRef, TxOutput,
};
use stealth_model::types::btc_to_amount;

use crate::rpc::{fetch_error, BitcoinCoreRpc, JsonRpcBatchEnvelope, RpcError, RPC_BATCH_SIZE};

impl BitcoinCoreRpc {
    pub(crate) fn decode_transactions(
        &self,
        txids: &[Txid],
    ) -> Result<TxFetchResults, AnalysisError> {
        let mut out = Vec::with_capacity(txids.len());
        for chunk in txids.chunks(RPC_BATCH_SIZE) {
            let params: Vec<Vec<Value>> = chunk
                .iter()
                .map(|txid| vec![json!(txid.to_string()), json!(true)])
                .collect();
            let results = self.call_batch::<RawTransaction>("getrawtransaction", &params)?;
            out.extend(Self::convert_fetched(
                chunk.iter().copied().zip(results).collect(),
            )?);
        }
        Ok(out)
    }

    fn convert_fetched(
        fetched: Vec<(Txid, JsonRpcBatchEnvelope<RawTransaction>)>,
    ) -> Result<TxFetchResults, AnalysisError> {
        // Only not-found stays per tx; callers skip ancestors a node without txindex lacks.
        fetched
            .into_iter()
            .map(|(txid, envelope)| match (envelope.result, envelope.error) {
                (_, Some(error)) => {
                    match fetch_error(txid, RpcError::Node("getrawtransaction".into(), error)) {
                        not_found @ AnalysisError::TransactionNotFound { .. } => {
                            Ok((txid, Err(not_found)))
                        }
                        other => Err(other),
                    }
                }
                (Some(raw), None) => Ok((txid, Ok(Self::convert_raw_transaction(raw)?))),
                (None, None) => Err(AnalysisError::unexpected_reply(format!(
                    "getrawtransaction {txid} returned no result"
                ))),
            })
            .collect()
    }

    pub(crate) fn decode_transaction(
        &self,
        txid: Txid,
    ) -> Result<DecodedTransaction, AnalysisError> {
        let tx = self
            .call_rpc::<RawTransaction>(
                None,
                "getrawtransaction",
                vec![json!(txid.to_string()), json!(true)],
            )
            .map_err(|error| fetch_error(txid, error))?;
        Self::convert_raw_transaction(tx)
    }

    fn convert_raw_transaction(tx: RawTransaction) -> Result<DecodedTransaction, AnalysisError> {
        Ok(DecodedTransaction {
            txid: parse_txid("getrawtransaction", &tx.txid)?,
            vin: tx
                .vin
                .into_iter()
                .map(|input| {
                    Ok(TxInputRef {
                        previous_txid: match &input.txid {
                            Some(s) => parse_txid("getrawtransaction", s)?,
                            // Bitcoin protocol: coinbase inputs reference all-zeros.
                            None => <Txid as bitcoin::hashes::Hash>::all_zeros(),
                        },
                        previous_vout: input.vout.unwrap_or_default(),
                        sequence: input.sequence.unwrap_or(0xffff_ffff),
                        coinbase: input.coinbase.is_some(),
                    })
                })
                .collect::<Result<Vec<_>, AnalysisError>>()?,
            vout: tx
                .vout
                .into_iter()
                .map(|output| {
                    // Outputs include counterparties'; ownership comes from the wallet calls.
                    let address: Option<Address<NetworkUnchecked>> = output
                        .script_pub_key
                        .address
                        .or_else(|| {
                            output
                                .script_pub_key
                                .addresses
                                .and_then(|mut items| items.pop())
                        })
                        .and_then(|s| s.parse().ok());
                    Ok(TxOutput {
                        n: output.n,
                        script_type: address
                            .as_ref()
                            .map(DescriptorType::infer_from_address)
                            .or_else(|| {
                                output
                                    .script_pub_key
                                    .script_type
                                    .as_deref()
                                    .map(descriptor_type_from_script_pub_key)
                            })
                            .unwrap_or(DescriptorType::Unknown),
                        address,
                        value: node_amount("getrawtransaction", output.value, || {
                            format!("output {}:{}", tx.txid, output.n)
                        })?,
                    })
                })
                .collect::<Result<Vec<_>, AnalysisError>>()?,
            // Core prints the version unsigned; keep its bits as rust-bitcoin's Version does.
            version: tx.version.map_or(2, u32::cast_signed),
            locktime: tx.locktime.unwrap_or_default(),
            vsize: tx.vsize.unwrap_or_default(),
            // Counted on the active chain, so never negative; if it were, read it as unconfirmed.
            confirmations: depth(tx.confirmations),
        })
    }
}

/// Converts a `getrawtransaction` verbose reply as a scan does; `None` when the
/// bytes are not such a reply. Only built with the `fuzzing` feature, which is
/// unstable and outside semver: not part of the crate's API.
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub fn convert_raw_transaction_json(
    json: &[u8],
) -> Option<Result<DecodedTransaction, AnalysisError>> {
    let raw: RawTransaction = serde_json::from_slice(json).ok()?;
    Some(BitcoinCoreRpc::convert_raw_transaction(raw))
}

pub(crate) fn parse_address(
    method: &str,
    s: &str,
    place: impl Fn() -> String,
) -> Result<Address<NetworkUnchecked>, AnalysisError> {
    s.parse().map_err(|e| {
        AnalysisError::unexpected_reply(format!(
            "{method}: invalid wallet address '{s}' in {}: {e}",
            place()
        ))
    })
}

pub(crate) fn node_amount(
    method: &str,
    btc: f64,
    place: impl Fn() -> String,
) -> Result<Amount, AnalysisError> {
    // btc_to_amount's error only restates the value; the place is what helps.
    btc_to_amount(btc).map_err(|_| {
        AnalysisError::unexpected_reply(format!(
            "{method}: invalid amount {btc} BTC in {}",
            place()
        ))
    })
}

pub(crate) fn parse_txid(method: &str, s: &str) -> Result<Txid, AnalysisError> {
    s.parse::<Txid>()
        .map_err(|e| AnalysisError::unexpected_reply(format!("{method}: invalid txid '{s}': {e}")))
}

/// The depth of a kept tx; an absent count is unconfirmed.
pub(crate) fn depth(confirmations: Option<i64>) -> u32 {
    confirmations.map_or(0, |count| u32::try_from(count.max(0)).unwrap_or(u32::MAX))
}

fn descriptor_type_from_script_pub_key(script_type: &str) -> DescriptorType {
    match script_type {
        "witness_v0_keyhash" => DescriptorType::P2wpkh,
        "witness_v1_taproot" => DescriptorType::P2tr,
        "scripthash" => DescriptorType::P2sh,
        "pubkeyhash" => DescriptorType::P2pkh,
        _ => DescriptorType::Unknown,
    }
}

#[derive(Debug, Deserialize)]
struct RawTransaction {
    txid: String,
    vin: Vec<RawVin>,
    vout: Vec<RawVout>,
    version: Option<u32>,
    locktime: Option<u32>,
    vsize: Option<u32>,
    confirmations: Option<i64>,
}

#[derive(Debug, Deserialize)]
struct RawVin {
    txid: Option<String>,
    vout: Option<u32>,
    coinbase: Option<String>,
    sequence: Option<u32>,
}

#[derive(Debug, Deserialize)]
struct RawVout {
    value: f64,
    n: u32,
    #[serde(rename = "scriptPubKey")]
    script_pub_key: RawScriptPubKey,
}

#[derive(Debug, Deserialize)]
struct RawScriptPubKey {
    address: Option<String>,
    addresses: Option<Vec<String>>,
    #[serde(rename = "type")]
    script_type: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::{BitcoinCoreRpc, RawTransaction};
    use crate::history::{ListTransactionEntry, ListUnspentEntry};
    use crate::rpc::JsonRpcBatchEnvelope;
    use crate::test_support::{
        assert_names_call_and_txid, tx_entry, unspent_entry, ADDR, ORIGINAL, TXID,
    };
    use bitcoin::{Amount, Txid};
    use serde_json::json;
    use stealth_model::error::AnalysisError;

    #[test]
    fn values_the_node_sent_that_cannot_be_read_are_unexpected_replies() {
        let place = || "entry 0".to_owned();
        for error in [
            super::parse_address("listunspent", "not-an-address", place).unwrap_err(),
            super::node_amount("listunspent", -1.0, place).unwrap_err(),
            super::parse_txid("listunspent", "not-a-txid").unwrap_err(),
        ] {
            assert!(
                matches!(&error, AnalysisError::UnexpectedReply { message: m, .. } if m.starts_with("listunspent: ")),
                "{error:?}"
            );
        }
    }

    fn raw_tx(address: &str, value: f64) -> RawTransaction {
        serde_json::from_value(json!({
            "txid": TXID,
            "vin": [],
            "vout": [{ "value": value, "n": 0, "scriptPubKey": { "address": address } }],
        }))
        .unwrap()
    }

    #[test]
    fn a_negative_getrawtransaction_depth_parses_as_unconfirmed() {
        let raw = |confirmations: i64| -> RawTransaction {
            serde_json::from_value(json!({
                "txid": ORIGINAL, "hash": ORIGINAL, "version": 2, "size": 222,
                "vsize": 141, "weight": 561, "locktime": 0,
                "vin": [{ "txid": TXID, "vout": 0, "sequence": 4294967293_u32 }],
                "vout": [{
                    "value": 0.001, "n": 0,
                    "scriptPubKey": { "address": ADDR, "type": "witness_v0_keyhash" },
                }],
                "confirmations": confirmations,
            }))
            .expect("a negative confirmation count must parse")
        };
        for (reported, read) in [(-1, 0), (0, 0), (7, 7)] {
            let tx = BitcoinCoreRpc::convert_raw_transaction(raw(reported)).unwrap();
            assert_eq!(tx.confirmations, read, "{reported}");
        }
    }

    #[test]
    fn negative_output_value_is_an_error() {
        let result = BitcoinCoreRpc::convert_raw_transaction(raw_tx(ADDR, -1.0));
        assert!(result.is_err());
    }

    #[test]
    fn unparseable_output_address_is_tolerated() {
        let tx = BitcoinCoreRpc::convert_raw_transaction(raw_tx("bogus", 1.0)).unwrap();
        assert_eq!(tx.vout[0].address, None);
        assert_eq!(tx.vout[0].value, Amount::from_sat(100_000_000));
    }

    #[test]
    fn invalid_wallet_data_errors_name_the_call_and_the_txid() {
        assert_names_call_and_txid(
            BitcoinCoreRpc::convert_list_transaction_entry(tx_entry("send", ADDR, -1e300)),
            "listtransactions",
        );
        assert_names_call_and_txid(
            BitcoinCoreRpc::convert_list_transaction_entry(tx_entry("receive", "bogus", 1.0)),
            "listtransactions",
        );
        assert_names_call_and_txid(
            BitcoinCoreRpc::convert_list_unspent_entry(unspent_entry(ADDR, -1.0)),
            "listunspent",
        );
        assert_names_call_and_txid(
            BitcoinCoreRpc::convert_list_unspent_entry(unspent_entry("bogus", 1.0)),
            "listunspent",
        );
        assert_names_call_and_txid(
            BitcoinCoreRpc::convert_raw_transaction(raw_tx(ADDR, -1.0)),
            "getrawtransaction",
        );
    }

    fn envelope(reply: serde_json::Value) -> JsonRpcBatchEnvelope<RawTransaction> {
        serde_json::from_value(reply).unwrap()
    }

    fn fetch(
        reply: serde_json::Value,
    ) -> Result<stealth_model::gateway::TxFetchResults, AnalysisError> {
        let txid: Txid = TXID.parse().unwrap();
        BitcoinCoreRpc::convert_fetched(vec![(txid, envelope(reply))])
    }

    #[test]
    fn a_transaction_the_node_cannot_find_stays_per_transaction() {
        let results = fetch(json!({
            "id": 0, "result": null,
            "error": { "code": -5, "message": "No such mempool or blockchain transaction" },
        }))
        .unwrap();
        assert!(matches!(
            results[0].1,
            Err(AnalysisError::TransactionNotFound { .. })
        ));
    }

    #[test]
    fn a_fetched_transaction_converts() {
        let raw = json!({
            "txid": TXID, "vin": [],
            "vout": [{ "value": 1.0, "n": 0, "scriptPubKey": { "address": ADDR } }],
        });
        let results = fetch(json!({ "id": 0, "result": raw, "error": null })).unwrap();
        assert!(results[0].1.is_ok());
    }

    #[test]
    fn a_version_core_prints_above_i32_max_keeps_its_bits() {
        // Core prints the version as an unsigned 32-bit number.
        for (printed, bits) in [
            (0_u32, 0_i32),
            (1, 1),
            (2, 2),
            (2_147_483_647, i32::MAX),
            (2_147_483_648, i32::MIN),
            (4_294_967_295, -1),
        ] {
            let raw = json!({ "txid": TXID, "version": printed, "vin": [], "vout": [] });
            let results = fetch(json!({ "id": 0, "result": raw, "error": null })).unwrap();
            let tx = results[0].1.as_ref().unwrap();
            assert_eq!(tx.version, bits, "{printed}");
            assert_eq!(tx.version.cast_unsigned(), printed, "{printed}");
        }
    }

    #[test]
    fn a_transaction_without_a_version_reads_as_version_2() {
        let tx = BitcoinCoreRpc::convert_raw_transaction(raw_tx(ADDR, 1.0)).unwrap();
        assert_eq!(tx.version, 2);
    }

    #[test]
    fn other_rpc_errors_fail_the_fetch() {
        let result = fetch(json!({
            "id": 0, "result": null,
            "error": { "code": -28, "message": "Loading block index..." },
        }));
        assert!(matches!(
            result,
            Err(AnalysisError::NodeBusy {
                rpc_code: Some(-28),
                ..
            })
        ));
        let result = fetch(json!({
            "id": 0, "result": null,
            "error": { "code": -1, "message": "boom" },
        }));
        assert!(matches!(result, Err(AnalysisError::Rpc { code: -1, .. })));
    }

    #[test]
    fn an_rpc_error_without_a_code_fails_the_fetch() {
        let result = fetch(json!({
            "id": 0, "result": null, "error": { "message": "proxy says no" },
        }));
        assert!(matches!(result, Err(AnalysisError::UnexpectedReply { .. })));
    }

    #[test]
    fn a_null_result_fails_the_fetch() {
        let result = fetch(json!({ "id": 0, "result": null, "error": null }));
        assert!(matches!(result, Err(AnalysisError::UnexpectedReply { .. })));
    }

    #[test]
    fn fetched_transaction_with_invalid_data_fails_the_fetch() {
        let result = fetch(json!({
            "id": 0, "error": null,
            "result": {
                "txid": TXID, "vin": [],
                "vout": [{ "value": -1.0, "n": 0, "scriptPubKey": { "address": ADDR } }],
            },
        }));
        assert!(result.is_err());
    }

    #[test]
    fn a_transaction_not_found_names_getrawtransaction() {
        let results = fetch(json!({
            "id": 0, "result": null,
            "error": { "code": -5, "message": "No such mempool or blockchain transaction" },
        }))
        .unwrap();
        let txid: Txid = TXID.parse().unwrap();
        assert_eq!(
            results[0].1.as_ref().unwrap_err(),
            &AnalysisError::transaction_not_found(
                txid,
                None,
                "getrawtransaction: No such mempool or blockchain transaction"
            )
        );
    }

    #[test]
    fn an_invalid_txid_names_the_call() {
        let bad = "zz";
        let lt: ListTransactionEntry = serde_json::from_value(json!({
            "txid": bad, "address": ADDR, "category": "receive", "amount": 1.0,
        }))
        .unwrap();
        let lu: ListUnspentEntry = serde_json::from_value(json!({
            "txid": bad, "vout": 0, "address": ADDR, "amount": 1.0,
        }))
        .unwrap();
        let tx: RawTransaction =
            serde_json::from_value(json!({ "txid": bad, "vin": [], "vout": [] })).unwrap();
        let vin: RawTransaction = serde_json::from_value(json!({
            "txid": TXID, "vin": [{ "txid": bad, "vout": 0 }], "vout": [],
        }))
        .unwrap();
        let cases = [
            (
                BitcoinCoreRpc::convert_list_transaction_entry(lt).map(|_| ()),
                "listtransactions",
            ),
            (
                BitcoinCoreRpc::convert_list_unspent_entry(lu).map(|_| ()),
                "listunspent",
            ),
            (
                BitcoinCoreRpc::convert_raw_transaction(tx).map(|_| ()),
                "getrawtransaction",
            ),
            (
                BitcoinCoreRpc::convert_raw_transaction(vin).map(|_| ()),
                "getrawtransaction",
            ),
        ];
        for (result, method) in cases {
            let message = result.unwrap_err().to_string();
            assert!(
                message.contains(&format!("{method}: invalid txid 'zz'")),
                "{message}"
            );
        }
    }

    #[cfg(feature = "fuzzing")]
    #[test]
    fn the_fuzzing_export_converts_a_reply_and_passes_over_other_bytes() {
        let reply = json!({
            "txid": TXID,
            "vin": [],
            "vout": [{ "value": 0.0001, "n": 0, "scriptPubKey": { "address": ADDR } }],
        });
        let tx = crate::convert_raw_transaction_json(reply.to_string().as_bytes())
            .expect("a getrawtransaction reply")
            .expect("it converts");
        assert_eq!(tx.txid.to_string(), TXID);
        assert_eq!(tx.vout[0].value, Amount::from_sat(10_000));
        assert!(crate::convert_raw_transaction_json(b"not a reply").is_none());
    }
}
