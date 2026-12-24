//! The data model of Stealth: the report, findings, scan settings, errors and the
//! `BlockchainGateway` trait a node backend implements.
//!
//! The `bitcoin` crate is re-exported, at the version these types use
//! (`stealth_model::bitcoin::Txid`, say), so a dependent need not guess it:
//!
//! ```
//! use stealth_model::bitcoin::Txid;
//! use stealth_model::error::AnalysisError;
//!
//! let txid: Txid = "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b"
//!     .parse()
//!     .unwrap();
//! let error = AnalysisError::transaction_not_found(txid, None, "gone");
//! assert!(error.to_string().starts_with("transaction not found"));
//! ```

pub mod config;
pub mod descriptor;
pub mod error;
pub mod gateway;
pub mod progress;
pub mod scan;
pub mod types;

pub use bitcoin;
pub use types::*;
