//! Gateway configuration: stealth.ini, cookie files and the node's address.

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use ini::Ini;
use stealth_model::error::{AnalysisError, CookieProblem};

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
            .map_err(|error| AnalysisError::config(format!("{}: {error}", path.display())))?;
        let section = ini.section(Some("bitcoin")).ok_or_else(|| {
            AnalysisError::config(format!("{}: missing [bitcoin] section", path.display()))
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
        let datadir = self
            .datadir
            .as_ref()
            .ok_or(AnalysisError::no_credentials())?;
        for candidate in default_cookie_candidates(datadir, &self.network) {
            if !candidate.exists() {
                continue;
            }
            if let Ok(creds) = read_cookie_file(&candidate) {
                return Ok(creds);
            }
        }

        Err(AnalysisError::cookie_unreadable(
            None,
            CookieProblem::NotFound,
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
        AnalysisError::cookie_unreadable(
            Some(path.to_path_buf()),
            CookieProblem::unreadable(e.kind()),
        )
    })?;
    let malformed =
        || AnalysisError::cookie_unreadable(Some(path.to_path_buf()), CookieProblem::Malformed);
    let mut parts = contents.trim().splitn(2, ':');
    let user = parts
        .next()
        .filter(|s| !s.is_empty())
        .ok_or_else(malformed)?
        .to_string();
    let pass = parts
        .next()
        .filter(|s| !s.is_empty())
        .ok_or_else(malformed)?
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

/// Split a URL into its `scheme://` (empty when it has none) and the rest. A scheme is
/// letters, digits, `+`, `-` and `.`, starting with a letter, so the `://` of a password
/// such as `u:a://b@host` is not taken for one.
pub fn split_url_scheme(url: &str) -> (&str, &str) {
    let Some(at) = url.find("://") else {
        return ("", url);
    };
    let scheme = &url[..at];
    let valid = scheme
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic())
        && scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'));
    if valid {
        url.split_at(at + 3)
    } else {
        ("", url)
    }
}

/// The URL's `scheme://`, its authority (`user:password@host:port`, which ends at the
/// first `/`, `?` or `#`) and what follows.
pub fn split_url_authority(url: &str) -> (&str, &str, &str) {
    let (scheme, rest) = split_url_scheme(url);
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    (scheme, authority, tail)
}

const URL_USERINFO_REFUSED: &str = "the RPC URL holds an @, as a user and password would; they are not taken from the URL: remove them and give the user in STEALTH_RPC_USER and the password in STEALTH_RPC_PASS, or use the node's cookie with STEALTH_RPC_COOKIE";

const URL_READ_OTHERWISE: &str = "for now the RPC URL must start with http:// in lower case, or with no scheme, and give a port after a bracketed IPv6 host";

const URL_NOT_PLAIN: &str = "the RPC URL must be http://host:port with a plain host and a port from 1 to 65535, without a path, a query or another scheme such as https, since anything else could make the node connected to differ from the one named";

/// Why [`split_host_port`] refused a value; it never carries the value itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostPortError {
    /// A character no host has (`@`, `/`, `?`, `\`, `%`, a space...), an unclosed bracket, no
    /// host, or a number written other than as a plain a.b.c.d.
    NotAHost,
    /// A port that is not a number from 1 to 65535.
    BadPort,
}

/// `host`, `host:port`, `[v6]` or `[v6]:port`, plus a bare IPv6 address when `bare_v6`
/// (rpcconnect takes one; a URL cannot). Only host characters pass, so what is logged is
/// what is connected to.
pub fn split_host_port(value: &str, bare_v6: bool) -> Result<(String, Option<u16>), HostPortError> {
    let (host, port) = match value.strip_prefix('[') {
        Some(rest) => {
            let (v6, after) = rest.split_once(']').ok_or(HostPortError::NotAHost)?;
            if v6.is_empty()
                || !v6
                    .chars()
                    .all(|c| c.is_ascii_hexdigit() || matches!(c, ':' | '.'))
            {
                return Err(HostPortError::NotAHost);
            }
            let port = match after {
                "" => None,
                _ => Some(after.strip_prefix(':').ok_or(HostPortError::NotAHost)?),
            };
            (format!("[{v6}]"), port)
        }
        None => {
            let host_char =
                |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':');
            if !value.chars().all(host_char) {
                return Err(HostPortError::NotAHost);
            }
            match value.split_once(':') {
                Some((host, port)) if !port.contains(':') => (host.to_owned(), Some(port)),
                Some(_) if bare_v6 => (format!("[{value}]"), None),
                Some(_) => return Err(HostPortError::NotAHost),
                None => (value.to_owned(), None),
            }
        }
    };
    // URL parsers read a host ending in a number as IPv4 (127.1, 0x7f.1, 2130706433, 0177...)
    // and connect where the text does not say, so only a plain a.b.c.d passes.
    if host.is_empty() || (ends_in_a_number(&host) && !is_plain_ipv4(&host)) {
        return Err(HostPortError::NotAHost);
    }
    match port.map(str::parse::<u16>) {
        None => Ok((host, None)),
        Some(Ok(port)) if port != 0 => Ok((host, Some(port))),
        Some(_) => Err(HostPortError::BadPort),
    }
}

// WHATWG's "ends in a number": the last label is decimal digits or 0x and hex digits.
fn ends_in_a_number(host: &str) -> bool {
    let last = host.trim_end_matches('.').rsplit('.').next().unwrap_or("");
    let hex = last
        .strip_prefix("0x")
        .or_else(|| last.strip_prefix("0X"))
        .is_some_and(|digits| digits.chars().all(|c| c.is_ascii_hexdigit()));
    hex || (!last.is_empty() && last.chars().all(|c| c.is_ascii_digit()))
}

// Four decimal parts from 0 to 255, without leading zeros.
fn is_plain_ipv4(host: &str) -> bool {
    let parts: Vec<&str> = host.split('.').collect();
    parts.len() == 4
        && parts.iter().all(|part| {
            !part.is_empty()
                && part.len() <= 3
                && part.chars().all(|c| c.is_ascii_digit())
                && (part.len() == 1 || !part.starts_with('0'))
                && part.parse::<u16>().is_ok_and(|value| value <= 255)
        })
}

/// Host and port of an RPC URL: `http://` or no scheme, a plain host, an optional port
/// (`None` means none was given) and at most a trailing `/`. Anything else is refused,
/// a user and password with their own message; the error never repeats the URL.
pub fn rpc_url_host_port(url: &str) -> Result<(String, Option<u16>), String> {
    let (scheme, authority, tail) = split_url_authority(url);
    // A user and password in the URL would silently beat the ones given where they belong
    // (reqwest sends them first), and an @ past the host part can only be such a pair cut
    // short: refuse any @.
    if authority.contains('@') || tail.contains('@') {
        return Err(URL_USERINFO_REFUSED.to_owned());
    }
    if !(scheme.is_empty() || scheme.eq_ignore_ascii_case("http://")) {
        return Err(URL_NOT_PLAIN.to_owned());
    }
    let rest = &url[scheme.len()..];
    let host_port = rest.strip_suffix('/').unwrap_or(rest);
    split_host_port(host_port, false).map_err(|_| URL_NOT_PLAIN.to_owned())
}

/// The URL the gateway connects to, `http://host:port`, for logs.
pub fn canonical_rpc_url(url: &str) -> Result<String, String> {
    let (host, port) = rpc_url_host_port(url)?;
    Ok(format!("http://{host}:{}", port.unwrap_or(8332)))
}

/// Refuses, for now, the two URL forms the gateway read as another URL before
/// [`rpc_url_host_port`]: a scheme not in lower case (`HTTP://h:p` went to a host named `http`
/// on port 8332) and a bracketed IPv6 host without a port (`http://[::1]` became no URL at all).
/// Read as written, they would take a credential still picked the old way to the node they
/// name, where the old code sent nothing. Each binary calls it until it picks credentials as
/// its final code does. A URL [`rpc_url_host_port`] refuses passes, so that its own error is
/// the one given.
pub fn refuse_old_misreads(url: &str) -> Result<(), String> {
    if rpc_url_host_port(url).is_err() {
        return Ok(());
    }
    let (scheme, rest) = split_url_scheme(url);
    let bare_v6 = rest.strip_suffix('/').unwrap_or(rest).ends_with(']');
    if (!scheme.is_empty() && scheme != "http://") || bare_v6 {
        return Err(URL_READ_OTHERWISE.to_owned());
    }
    Ok(())
}

pub(crate) fn parse_host_port_from_url(url: &str) -> Result<(String, u16), AnalysisError> {
    let (host, port) = rpc_url_host_port(url).map_err(AnalysisError::config)?;
    Ok((host, port.unwrap_or(8332)))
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
    use stealth_model::error::{AnalysisError, CookieProblem};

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
    fn a_config_file_that_cannot_be_read_or_lacks_its_section_is_a_config_error() {
        let dir = temp_dir("ini-errors");
        let missing = dir.join("absent.ini");
        let error = BitcoinCoreConfig::from_ini_file(&missing).expect_err("no such file");
        assert!(
            matches!(&error, AnalysisError::Config { message, .. } if message.contains("absent.ini")),
            "{error:?}"
        );
        let no_section = dir.join("no-section.ini");
        std::fs::write(&no_section, "[other]\nnetwork = regtest\n").unwrap();
        let error = BitcoinCoreConfig::from_ini_file(&no_section).expect_err("no [bitcoin]");
        assert!(
            matches!(&error, AnalysisError::Config { message, .. } if message.contains("missing [bitcoin] section")),
            "{error:?}"
        );
    }

    #[test]
    fn a_cookie_that_cannot_be_used_says_why_and_keeps_its_path_out_of_the_message() {
        let dir = temp_dir("cookie-errors");
        let no_password = dir.join("no-password.cookie");
        std::fs::write(&no_password, "no-colon-here").unwrap();
        let no_user = dir.join("no-user.cookie");
        std::fs::write(&no_user, ":password").unwrap();
        let absent = dir.join("absent.cookie");
        let cookie = |path: PathBuf| super::read_cookie_file(&path).expect_err("no usable cookie");
        for (path, malformed) in [(absent, false), (no_password, true), (no_user, true)] {
            let error = cookie(path.clone());
            let AnalysisError::CookieUnreadable {
                path: Some(named),
                problem,
                ..
            } = &error
            else {
                panic!("{error:?}");
            };
            assert_eq!(named, &path);
            if !malformed {
                assert_eq!(
                    problem,
                    &CookieProblem::unreadable(std::io::ErrorKind::NotFound)
                );
            }
            assert_eq!(
                matches!(problem, CookieProblem::Malformed),
                malformed,
                "{error:?}"
            );
            assert!(!error.to_string().contains("cookie-errors"), "{error}");
        }
        let error = cookie_config(dir.join("empty"), "regtest")
            .cookie_credentials()
            .expect_err("no cookie anywhere");
        assert_eq!(
            error,
            AnalysisError::cookie_unreadable(None, CookieProblem::NotFound)
        );
        let error = BitcoinCoreConfig {
            datadir: None,
            ..cookie_config(dir, "regtest")
        }
        .cookie_credentials()
        .expect_err("no datadir");
        assert_eq!(error, AnalysisError::no_credentials());
    }

    #[test]
    fn a_cookie_error_never_carries_what_the_file_holds() {
        let dir = temp_dir("cookie-secret");
        let cookie = dir.join(".cookie");
        // No colon, so the whole line would be the password if it were read as one.
        std::fs::write(&cookie, "s3cretcookievalue").unwrap();
        let error = super::read_cookie_file(&cookie).expect_err("malformed");
        for text in [
            error.to_string(),
            format!("{error:?}"),
            format!("{error:#?}"),
        ] {
            assert!(!text.contains("s3cretcookievalue"), "{text}");
        }
    }

    #[test]
    fn an_rpc_url_that_is_not_http_host_port_is_a_config_error() {
        let error = super::parse_host_port_from_url("ftp://127.0.0.1:18443").expect_err("ftp");
        assert!(matches!(&error, AnalysisError::Config { .. }), "{error:?}");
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

    #[test]
    fn the_logged_url_is_the_one_the_gateway_connects_to() {
        use super::{canonical_rpc_url, parse_host_port_from_url};
        for (url, canonical) in [
            ("http://127.0.0.1:18443", "http://127.0.0.1:18443"),
            ("http://127.0.0.1:18443/", "http://127.0.0.1:18443"),
            ("127.0.0.1:18443", "http://127.0.0.1:18443"),
            ("HTTP://node.lan:19000", "http://node.lan:19000"),
            ("http://1node.lan:19000", "http://1node.lan:19000"),
            ("http://10.0.0.255:19000", "http://10.0.0.255:19000"),
            ("http://node", "http://node:8332"),
            ("http://[::1]:18443", "http://[::1]:18443"),
            ("http://[::1]", "http://[::1]:8332"),
        ] {
            assert_eq!(canonical_rpc_url(url).as_deref(), Ok(canonical), "{url}");
            let rpc = crate::BitcoinCoreRpc::from_url(url, None, None).unwrap();
            assert_eq!(rpc.rpc_url(None), canonical, "{url}");
            assert!(parse_host_port_from_url(url).is_ok(), "{url}");
        }
    }

    #[test]
    fn a_bare_ipv6_host_is_taken_only_where_asked() {
        use super::{split_host_port, HostPortError};
        assert_eq!(split_host_port("::1", true), Ok(("[::1]".to_owned(), None)));
        assert_eq!(split_host_port("::1", false), Err(HostPortError::NotAHost));
    }

    #[test]
    fn a_url_that_is_not_http_and_a_plain_host_port_is_refused_without_echoing_it() {
        for url in [
            "http://127.0.0.2:9999\\.zq:18443",
            "https://127.0.0.1:18443",
            "ftp://127.0.0.1:18443",
            "http://127.0.0.1:18443/wallet/zq",
            "http://127.0.0.1:18443?zq",
            "http://127.0.0.1:0",
            "http://127.0.0.1:",
            "http://127.0.0.1:zq",
            "http://::1:18443",
            "http://zq zq:18443",
            "http://zq%2e:18443",
            // URL parsers read these as IPv4 and connect elsewhere than the text says.
            "http://0x7f.1:18443",
            "http://2130706433:18443",
            "http://0177.0.0.1:18443",
            "http://127.1:18443",
            "http://127.0.0.01:18443",
            "http://1.2.3.256:18443",
            "http://node.0x1:18443",
            "http://0X7F000001:18443",
            "http://127.1.:18443",
            "http://[zq:18443",
            "http://[fe80::1%25zq]:18443",
            "http://",
        ] {
            let error = super::canonical_rpc_url(url).unwrap_err();
            assert!(!error.contains("zq") && !error.contains("9999"), "{error}");
            assert!(
                crate::BitcoinCoreRpc::from_url(url, None, None).is_err(),
                "{url}"
            );
        }
    }

    #[test]
    fn any_at_in_the_url_is_refused_without_echoing_it() {
        for url in [
            // The path is not used to connect, so any @ past the host part is refused.
            "http://127.0.0.1:18443/wallet/zq@xy",
            "http://127.0.0.1:18443/?zq=b@xy",
            "http://127.0.0.1:18443#zq@xy",
            "http://alice:12/zqxy@127.0.0.1:18999",
            "alice:zq@n/xy@127.0.0.1:18443",
            "http://u:zq/xy@127.0.0.1:18443",
            "http://u:zq?xy@127.0.0.1:18443",
            "http://u:zq#xy@127.0.0.1:18443",
            "u:zq://xy@host:18443",
            // A user and password, even percent-encoded, are not taken from the URL.
            "http://zq:xy@127.0.0.1:18443",
            "http://zq:xy%2F@127.0.0.1:18443",
        ] {
            let error = crate::BitcoinCoreRpc::from_url(url, None, None)
                .map(|_| ())
                .unwrap_err()
                .to_string();
            assert!(error.contains("STEALTH_RPC_PASS"), "{error}");
            assert!(!error.contains("zq") && !error.contains("xy"), "{error}");
        }
    }

    #[test]
    fn the_forms_read_otherwise_before_are_refused_for_now() {
        use super::refuse_old_misreads;
        for url in [
            "HTTP://127.0.0.1:18443",
            "Http://node.lan:19000",
            "http://[::1]",
            "http://[2001:db8::5]/",
            "[::1]",
        ] {
            let error = refuse_old_misreads(url).unwrap_err();
            assert!(error.contains("for now"), "{url}: {error}");
        }
        for url in [
            "http://127.0.0.1:18443",
            "127.0.0.1:18443",
            "http://[::1]:18443",
            "http://node.lan",
            "http://[::ffff:127.0.0.1]:18443",
        ] {
            assert_eq!(refuse_old_misreads(url), Ok(()), "{url}");
        }
        // A URL the rule refuses gets the rule's own error.
        assert_eq!(refuse_old_misreads("https://127.0.0.1:18443"), Ok(()));
    }
}
