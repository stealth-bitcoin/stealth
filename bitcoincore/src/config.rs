//! Gateway configuration: stealth.ini, cookie files and the node's address.

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use ini::Ini;
use stealth_model::error::AnalysisError;

#[derive(Clone, PartialEq, Eq)]
pub struct BitcoinCoreConfig {
    pub network: String,
    pub datadir: Option<PathBuf>,
    pub rpchost: String,
    pub rpcport: u16,
    pub rpcuser: Option<String>,
    pub rpcpassword: Option<String>,
    /// Cookie file to authenticate with, in place of the datadir's default.
    pub cookie_file: Option<PathBuf>,
}

/// How the gateway authenticates to Bitcoin Core.
#[derive(Clone, PartialEq, Eq)]
pub enum RpcAuth {
    UserPass(String, String),
    /// Read by the gateway, cached, and re-read when the node answers 401.
    CookieFile(PathBuf),
    None,
}

/// A host as written, without any `user:password@` in front of it.
pub(crate) fn host_without_userinfo(host: &str) -> &str {
    host.rsplit_once('@').map_or(host, |(_, host)| host)
}

// By hand, so a password never reaches a log line.
impl fmt::Debug for BitcoinCoreConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BitcoinCoreConfig")
            .field("network", &self.network)
            .field("datadir", &self.datadir)
            .field("rpchost", &host_without_userinfo(&self.rpchost))
            .field("rpcport", &self.rpcport)
            .field("rpcuser", &self.rpcuser)
            .field(
                "rpcpassword",
                &self.rpcpassword.as_ref().map(|_| "<redacted>"),
            )
            .field("cookie_file", &self.cookie_file)
            .finish()
    }
}

impl fmt::Debug for RpcAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UserPass(user, _) => f
                .debug_tuple("UserPass")
                .field(user)
                .field(&"<redacted>")
                .finish(),
            Self::CookieFile(path) => f.debug_tuple("CookieFile").field(path).finish(),
            Self::None => f.write_str("None"),
        }
    }
}

impl BitcoinCoreConfig {
    pub fn from_ini_file(path: impl AsRef<Path>) -> Result<Self, AnalysisError> {
        let path = path.as_ref();
        let ini = Ini::load_from_file(path)
            .map_err(|error| AnalysisError::EnvironmentUnavailable(error.to_string()))?;
        let section = ini.section(Some("bitcoin")).ok_or_else(|| {
            AnalysisError::EnvironmentUnavailable("missing [bitcoin] section".into())
        })?;

        let network = section
            .get("network")
            .or_else(|| section.get("chain"))
            .map(|value| value.trim().to_lowercase())
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| "regtest".into());
        let datadir = section.get("datadir").and_then(|value| {
            let trimmed = value.trim();
            if trimmed.is_empty() {
                None
            } else if Path::new(trimmed).is_absolute() {
                Some(PathBuf::from(trimmed))
            } else {
                Some(
                    path.parent()
                        .unwrap_or_else(|| Path::new("."))
                        .join(trimmed),
                )
            }
        });

        Ok(Self {
            rpcport: section
                .get("rpcport")
                .and_then(|value| value.parse::<u16>().ok())
                .unwrap_or_else(|| default_rpc_port(&network)),
            rpchost: section
                .get("rpchost")
                .map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty())
                .unwrap_or_else(|| "127.0.0.1".into()),
            rpcuser: section
                .get("rpcuser")
                .map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty()),
            rpcpassword: section
                .get("rpcpassword")
                .map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty()),
            network,
            datadir,
            cookie_file: None,
        })
    }

    pub(crate) fn cookie_credentials(&self) -> Result<(String, String), AnalysisError> {
        if let Some(path) = &self.cookie_file {
            return read_cookie_file(path);
        }
        let datadir = self.datadir.as_ref().ok_or_else(|| {
            AnalysisError::EnvironmentUnavailable("missing datadir for cookie auth".into())
        })?;
        for candidate in default_cookie_candidates(datadir, &self.network) {
            if !candidate.exists() {
                continue;
            }
            if let Ok(creds) = read_cookie_file(&candidate) {
                return Ok(creds);
            }
        }

        Err(AnalysisError::EnvironmentUnavailable(
            "could not locate a readable Bitcoin Core cookie file".into(),
        ))
    }
}

/// Datadir subdirectory Bitcoin Core uses for a network; `None` means the root.
pub fn network_datadir_subdir(network: &str) -> Option<&'static str> {
    match network {
        "testnet" | "testnet3" | "test" => Some("testnet3"),
        "testnet4" => Some("testnet4"),
        "signet" => Some("signet"),
        "regtest" => Some("regtest"),
        _ => None,
    }
}

/// Network a default Bitcoin Core RPC port belongs to.
pub fn network_for_rpc_port(port: u16) -> Option<&'static str> {
    match port {
        8332 => Some("mainnet"),
        18332 => Some("testnet"),
        48332 => Some("testnet4"),
        38332 => Some("signet"),
        18443 => Some("regtest"),
        _ => None,
    }
}

/// Where Bitcoin Core writes the `.cookie` for a network, most specific first.
pub fn default_cookie_candidates(datadir: &Path, network: &str) -> Vec<PathBuf> {
    let root = datadir.join(".cookie");
    match network_datadir_subdir(network) {
        Some(subdir) => vec![datadir.join(subdir).join(".cookie"), root],
        None => vec![root],
    }
}

/// Read a Bitcoin Core `.cookie` file, returning `(user, password)`.
///
/// The cookie format is a single line of `__cookie__:hex_password`.
pub fn read_cookie_file(path: &Path) -> Result<(String, String), AnalysisError> {
    let contents = fs::read_to_string(path).map_err(|e| {
        AnalysisError::EnvironmentUnavailable(format!(
            "cannot read cookie file {}: {e}",
            path.display()
        ))
    })?;
    let mut parts = contents.trim().splitn(2, ':');
    let user = parts
        .next()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            AnalysisError::EnvironmentUnavailable(format!("invalid cookie file {}", path.display()))
        })?
        .to_string();
    let pass = parts
        .next()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            AnalysisError::EnvironmentUnavailable(format!("invalid cookie file {}", path.display()))
        })?
        .to_string();
    Ok((user, pass))
}

// Accepts the same names as `network_datadir_subdir`, plus mainnet's.
pub(crate) fn default_rpc_port(network: &str) -> u16 {
    match (network, network_datadir_subdir(network)) {
        ("main" | "mainnet", _) => 8332,
        (_, Some("testnet3")) => 18332,
        (_, Some("testnet4")) => 48332,
        (_, Some("signet")) => 38332,
        _ => 18443,
    }
}

pub(crate) fn parse_host_port_from_url(url: &str) -> (String, u16) {
    let without_scheme = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"))
        .unwrap_or(url);
    let authority = without_scheme.split('/').next().unwrap_or(without_scheme);
    match authority.rsplit_once(':') {
        Some((host, port_str)) => {
            let port = port_str.parse::<u16>().unwrap_or(8332);
            (host.to_owned(), port)
        }
        None => (authority.to_owned(), 8332),
    }
}

pub(crate) fn infer_network_from_port(port: u16) -> String {
    network_for_rpc_port(port).unwrap_or("regtest").to_owned()
}

#[cfg(test)]
mod tests {
    use super::{
        default_cookie_candidates, default_rpc_port, network_datadir_subdir, network_for_rpc_port,
        BitcoinCoreConfig,
    };
    use crate::test_support::{cookie_config, temp_dir};
    use std::path::{Path, PathBuf};

    #[test]
    fn debug_never_prints_a_password() {
        let config = BitcoinCoreConfig {
            network: "regtest".to_owned(),
            datadir: Some(PathBuf::from("/data/bitcoin")),
            rpchost: "alice:hunter2@127.0.0.1".to_owned(),
            rpcport: 18443,
            rpcuser: Some("alice".to_owned()),
            rpcpassword: Some("hunter2".to_owned()),
            cookie_file: Some(PathBuf::from("/data/bitcoin/.cookie")),
        };
        let auth = super::RpcAuth::UserPass("alice".to_owned(), "hunter2".to_owned());
        let shown = [
            format!("{config:?}"),
            format!("{config:#?}"),
            format!("{auth:?}"),
            format!("{auth:#?}"),
        ];
        for text in shown {
            assert!(text.contains("alice"), "{text}");
            assert!(!text.contains("hunter2"), "{text}");
        }
        assert!(format!("{config:?}").contains("\"127.0.0.1\""));
        // The paths are not secrets and stay in the output.
        for text in [format!("{config:?}"), format!("{config:#?}")] {
            assert!(text.contains("\"/data/bitcoin\""), "{text}");
            assert!(text.contains("\"/data/bitcoin/.cookie\""), "{text}");
        }
        let cookie = super::RpcAuth::CookieFile(PathBuf::from("/data/bitcoin/.cookie"));
        assert_eq!(
            format!("{cookie:?}"),
            "CookieFile(\"/data/bitcoin/.cookie\")"
        );
        assert_eq!(format!("{:?}", super::RpcAuth::None), "None");

        // A password can hold an `@`: the host is what follows the last one.
        let at_in_password = BitcoinCoreConfig {
            rpchost: "u:p@ss@h".to_owned(),
            rpcpassword: Some("p@ss".to_owned()),
            ..config
        };
        for text in [
            format!("{at_in_password:?}"),
            format!("{at_in_password:#?}"),
        ] {
            assert!(text.contains("rpchost: \"h\","), "{text}");
            assert!(!text.contains("p@ss") && !text.contains("ss@"), "{text}");
        }
    }

    #[test]
    fn default_cookie_path_follows_core_datadir_layout() {
        for (network, subdir) in [
            ("testnet", "testnet3"),
            ("testnet4", "testnet4"),
            ("signet", "signet"),
            ("regtest", "regtest"),
            ("mainnet", ""),
        ] {
            let datadir = temp_dir(network);
            let dir = datadir.join(subdir);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join(".cookie"), format!("__cookie__:{network}")).unwrap();
            let creds = cookie_config(datadir.clone(), network).cookie_credentials();
            std::fs::remove_dir_all(&datadir).unwrap();
            assert_eq!(
                creds.ok(),
                Some(("__cookie__".to_string(), network.to_string())),
                "{network} cookie must be read from <datadir>/{subdir}/.cookie"
            );
        }
    }

    #[test]
    fn network_defaults_match_bitcoin_core_ports() {
        assert_eq!(default_rpc_port("regtest"), 18443);
        assert_eq!(default_rpc_port("testnet"), 18332);
        assert_eq!(default_rpc_port("testnet4"), 48332);
        assert_eq!(default_rpc_port("signet"), 38332);
        assert_eq!(default_rpc_port("mainnet"), 8332);
    }

    #[test]
    fn every_network_name_gets_its_core_port() {
        for (network, port) in [
            ("main", 8332),
            ("mainnet", 8332),
            ("test", 18332),
            ("testnet", 18332),
            ("testnet3", 18332),
            ("testnet4", 48332),
            ("signet", 38332),
            ("regtest", 18443),
        ] {
            assert_eq!(default_rpc_port(network), port, "{network}");
        }
    }

    #[test]
    fn ini_network_or_chain_without_rpcport_gets_the_network_port() {
        for (key, network, port) in [
            ("network", "testnet3", 18332),
            ("chain", "testnet3", 18332),
            ("chain", "main", 8332),
            ("chain", "testnet4", 48332),
        ] {
            let dir = temp_dir("ini");
            let path = dir.join("stealth.ini");
            std::fs::write(&path, format!("[bitcoin]\n{key}={network}\n")).unwrap();
            let config = BitcoinCoreConfig::from_ini_file(&path).unwrap();
            std::fs::remove_dir_all(dir).unwrap();
            assert_eq!(config.rpcport, port, "{key}={network}");
        }
    }

    #[test]
    fn network_maps_to_core_datadir_subdir() {
        assert_eq!(network_datadir_subdir("mainnet"), None);
        assert_eq!(network_datadir_subdir("testnet"), Some("testnet3"));
        assert_eq!(network_datadir_subdir("testnet3"), Some("testnet3"));
        assert_eq!(network_datadir_subdir("test"), Some("testnet3"));
        assert_eq!(network_datadir_subdir("testnet4"), Some("testnet4"));
        assert_eq!(network_datadir_subdir("signet"), Some("signet"));
        assert_eq!(network_datadir_subdir("regtest"), Some("regtest"));
        assert_eq!(network_datadir_subdir("bogus"), None);
    }

    #[test]
    fn rpc_ports_round_trip_through_network() {
        for network in ["mainnet", "testnet", "testnet4", "signet", "regtest"] {
            assert_eq!(
                network_for_rpc_port(default_rpc_port(network)),
                Some(network)
            );
        }
        assert_eq!(network_for_rpc_port(1234), None);
    }

    #[test]
    fn cookie_candidates_try_network_dir_then_root() {
        let dir = Path::new("/data");
        assert_eq!(
            default_cookie_candidates(dir, "testnet"),
            vec![dir.join("testnet3/.cookie"), dir.join(".cookie")]
        );
        assert_eq!(
            default_cookie_candidates(dir, "mainnet"),
            vec![dir.join(".cookie")]
        );
    }
}
