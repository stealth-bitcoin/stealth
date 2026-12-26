//! How the API builds its Bitcoin Core gateway from its settings.

use std::path::{Path, PathBuf};

use stealth_bitcoincore::{
    canonical_rpc_url, default_cookie_candidates, network_for_rpc_port, read_cookie_file,
    rpc_url_host_port, BitcoinCoreRpc, RpcAuth,
};
use stealth_engine::error::AnalysisError;

/// RPC settings the API reads from `STEALTH_RPC_*`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RpcSettings {
    pub url: String,
    pub user: Option<String>,
    pub pass: Option<String>,
    pub cookie: Option<PathBuf>,
}

/// Pick the auth: explicit user/pass, cookie path, bitcoin.conf, detected cookie, none.
pub fn select_auth(
    settings: &RpcSettings,
    bitcoin_conf: impl FnOnce() -> Option<(String, String)>,
    detect_cookie: impl FnOnce() -> Option<PathBuf>,
) -> RpcAuth {
    if let (Some(user), Some(pass)) = (&settings.user, &settings.pass) {
        return RpcAuth::UserPass(user.clone(), pass.clone());
    }
    if let Some(cookie) = &settings.cookie {
        return RpcAuth::CookieFile(cookie.clone());
    }
    if let Some((user, pass)) = bitcoin_conf() {
        return RpcAuth::UserPass(user, pass);
    }
    detect_cookie().map_or(RpcAuth::None, RpcAuth::CookieFile)
}

/// Build the gateway; a cookie is handed over as a path so the gateway re-reads it after a node restart.
pub fn build_gateway(
    settings: &RpcSettings,
    bitcoin_conf: impl FnOnce() -> Option<(String, String)>,
    detect_cookie: impl FnOnce() -> Option<PathBuf>,
) -> Result<BitcoinCoreRpc, AnalysisError> {
    // A URL the gateway would read otherwise is refused before anything logs or searches
    // with it; what is logged is exactly what the gateway connects to.
    let shown_url = canonical_rpc_url(&settings.url).map_err(AnalysisError::config)?;
    let auth = select_auth(settings, bitcoin_conf, detect_cookie);
    // Fail at startup on an unreadable cookie, as before; the gateway reads its own copy.
    if let RpcAuth::CookieFile(path) = &auth {
        read_cookie_file(path)?;
    }
    let kind = match &auth {
        RpcAuth::UserPass(..) => "userpass",
        RpcAuth::CookieFile(_) => "cookie",
        RpcAuth::None => "none",
    };
    tracing::info!(rpc_url = %shown_url, rpc_auth = kind, "stealth-api RPC configured");
    BitcoinCoreRpc::from_url_auth(&settings.url, auth)
}

/// Where to look for a cookie given only the RPC port.
pub fn cookie_candidates_for_port(bitcoin_dir: &Path, port: u16) -> Vec<PathBuf> {
    let network = network_for_rpc_port(port).unwrap_or("mainnet");
    let mut candidates = default_cookie_candidates(bitcoin_dir, network);
    // A testnet4 node may keep the testnet3 port; Core then writes under testnet4/.
    if network == "testnet" {
        candidates.insert(1, bitcoin_dir.join("testnet4").join(".cookie"));
    }
    candidates
}

/// Host and port the gateway connects to for an RPC URL (no port is 8332); `None` when
/// the URL is refused.
pub fn host_port_from_url(url: &str) -> Option<(String, u16)> {
    // The gateway's own parser and default, so both agree on which node a URL names.
    rpc_url_host_port(url)
        .ok()
        .map(|(host, port)| (host, port.unwrap_or(8332)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings() -> RpcSettings {
        RpcSettings {
            url: "http://127.0.0.1:18443".into(),
            ..RpcSettings::default()
        }
    }

    fn temp_cookie(name: &str) -> PathBuf {
        let path =
            std::env::temp_dir().join(format!("stealth-api-{}-{name}.cookie", std::process::id()));
        std::fs::write(&path, "__cookie__:secret").unwrap();
        path
    }

    fn no_conf() -> Option<(String, String)> {
        None
    }

    fn no_cookie() -> Option<PathBuf> {
        None
    }

    #[test]
    fn explicit_user_and_pass_win() {
        let cookie = temp_cookie("explicit");
        let settings = RpcSettings {
            user: Some("u".into()),
            pass: Some("p".into()),
            cookie: Some(cookie.clone()),
            ..settings()
        };
        let auth = select_auth(&settings, no_conf, || Some(cookie.clone()));
        std::fs::remove_file(&cookie).unwrap();
        assert_eq!(auth, RpcAuth::UserPass("u".into(), "p".into()));
    }

    #[test]
    fn a_given_cookie_is_handed_over_as_a_path() {
        let cookie = temp_cookie("given");
        let settings = RpcSettings {
            cookie: Some(cookie.clone()),
            ..settings()
        };
        let auth = select_auth(&settings, no_conf, no_cookie);
        std::fs::remove_file(&cookie).unwrap();
        assert_eq!(auth, RpcAuth::CookieFile(cookie));
    }

    #[test]
    fn a_detected_cookie_is_handed_over_as_a_path() {
        let cookie = temp_cookie("detected");
        let auth = select_auth(&settings(), no_conf, || Some(cookie.clone()));
        std::fs::remove_file(&cookie).unwrap();
        assert_eq!(auth, RpcAuth::CookieFile(cookie));
    }

    #[test]
    fn bitcoin_conf_credentials_come_before_a_detected_cookie() {
        let auth = select_auth(
            &settings(),
            || Some(("cu".into(), "cp".into())),
            || Some(PathBuf::from("/nowhere/.cookie")),
        );
        assert_eq!(auth, RpcAuth::UserPass("cu".into(), "cp".into()));
    }

    #[test]
    fn an_unreadable_cookie_fails_at_startup() {
        let settings = RpcSettings {
            cookie: Some(PathBuf::from("/nowhere/.cookie")),
            ..settings()
        };
        let error = build_gateway(&settings, no_conf, no_cookie).err();
        assert!(
            matches!(error, Some(AnalysisError::CookieUnreadable { .. })),
            "{error:?}"
        );
    }

    #[test]
    fn a_url_the_gateway_would_read_otherwise_is_a_config_error() {
        let settings = RpcSettings {
            url: "https://127.0.0.1:18443".into(),
            ..settings()
        };
        let error = build_gateway(&settings, no_conf, no_cookie).err();
        assert!(
            matches!(error, Some(AnalysisError::Config { .. })),
            "{error:?}"
        );
    }

    #[test]
    fn port_18332_tries_testnet3_then_testnet4_then_root() {
        let dir = std::path::Path::new("/home/u/.bitcoin");
        assert_eq!(
            cookie_candidates_for_port(dir, 18332),
            vec![
                dir.join("testnet3/.cookie"),
                dir.join("testnet4/.cookie"),
                dir.join(".cookie"),
            ]
        );
        assert_eq!(
            cookie_candidates_for_port(dir, 48332),
            vec![dir.join("testnet4/.cookie"), dir.join(".cookie")]
        );
        assert_eq!(
            cookie_candidates_for_port(dir, 1234),
            vec![dir.join(".cookie")]
        );
    }

    #[test]
    fn nothing_configured_means_no_auth() {
        assert_eq!(select_auth(&settings(), no_conf, no_cookie), RpcAuth::None);
    }

    #[test]
    fn credentials_in_the_url_are_refused_and_never_echoed() {
        for password in [
            "hunter2",
            "pa/ss",
            "pa?ss",
            "pa#ss",
            "p/a?s#s@x:y",
            "p@ss",
            "p:ss",
            "pa%2Fss",
        ] {
            let settings = RpcSettings {
                url: format!("http://alice:{password}@127.0.0.1:18443"),
                ..RpcSettings::default()
            };
            let error = build_gateway(&settings, no_conf, no_cookie)
                .err()
                .map(|error| error.to_string())
                .unwrap_or_default();
            assert!(
                !error.contains(password) && !error.contains("alice"),
                "{error}"
            );
            assert!(error.contains("STEALTH_RPC_PASS"), "{password}: {error}");
        }
    }

    #[test]
    fn urls_give_their_port() {
        assert_eq!(
            host_port_from_url("http://127.0.0.1:18443/"),
            Some(("127.0.0.1".to_owned(), 18443))
        );
        // The path is never used to connect, so a URL with one is refused.
        assert_eq!(host_port_from_url("http://127.0.0.1:18443/wallet/x"), None);
        // No port is 8332, as the gateway connects.
        assert_eq!(
            host_port_from_url("http://node.lan"),
            Some(("node.lan".to_owned(), 8332))
        );
        assert_eq!(host_port_from_url("http://u:pa/ss@127.0.0.1:18443"), None);
        for url in [
            "http://127.0.0.1:18443/wallet/my@w",
            "http://127.0.0.1:18443/?a=b@c",
            "http://127.0.0.1:18443#f@x",
            "http://alice:12/hunter2@127.0.0.1:18999",
        ] {
            assert_eq!(host_port_from_url(url), None, "{url} must be refused");
        }
        assert_eq!(host_port_from_url("http://u:pa%2Fss@127.0.0.1:18443"), None);
    }
}
