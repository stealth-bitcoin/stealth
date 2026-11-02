use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::config::{default_rpc_port, BitcoinCoreConfig};

pub(crate) fn temp_dir(label: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "stealth-bitcoincore-{label}-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

pub(crate) fn cookie_config(datadir: PathBuf, network: &str) -> BitcoinCoreConfig {
    BitcoinCoreConfig {
        network: network.into(),
        datadir: Some(datadir),
        rpchost: "127.0.0.1".into(),
        rpcport: default_rpc_port(network),
        rpcuser: None,
        rpcpassword: None,
        cookie_file: None,
    }
}
