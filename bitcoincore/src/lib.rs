mod config;
mod decode;
mod gateway;
mod history;
mod rpc;
mod scrub;
#[cfg(test)]
mod test_support;
mod wallet;

pub use config::{
    canonical_rpc_url, default_cookie_candidates, network_datadir_subdir, network_for_rpc_port,
    read_cookie_file, refuse_old_misreads, rpc_url_host_port, split_host_port, split_url_authority,
    split_url_scheme, BitcoinCoreConfig, HostPortError, RpcAuth,
};
pub use rpc::BitcoinCoreRpc;
pub use wallet::cache_wallet_name;

// For a fuzz crate only; unstable and outside semver.
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub use decode::convert_raw_transaction_json;
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub use gateway::hardened_as_h;
