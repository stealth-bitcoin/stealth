//! The regtest tier: a story built in memory is realised as real transactions on a
//! throwaway regtest node and judged by the same oracle on the translated ids.
//!
//! Two Core wallets sign: the harness wallet, whose descriptors the engine scans
//! through the real gateway, and "others", who hold every address that is not the
//! wallet's. A payer the in-memory story knows nothing about (a phantom input) becomes
//! a coin the miner funds for others; a coin's age is honoured by mining between
//! levels of confirmations, oldest first. The fee rate a story plans for each send is
//! the one habit this tier cannot realise, so it is left out of the judgement (see
//! [`judged`]). A piece this tier cannot build says so in [`Piece::regtest_skip`] and is
//! left out of its stories.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicUsize, Ordering};
use std::sync::{Mutex, Once};
use std::time::{Duration, Instant};

use bitcoin::absolute::LockTime;
use bitcoin::consensus::encode::{deserialize_hex, serialize_hex};
use bitcoin::transaction::Version;
use bitcoin::{
    Address, Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness,
};
use corepc_node::{AddressType, Node};
use serde_json::{json, Value};
use stealth_bitcoincore::BitcoinCoreRpc;
use stealth_engine::engine::{AnalysisEngine, EngineSettings, ScanTarget};
use stealth_engine::gateway::DecodedTransaction;
use stealth_engine::types::Report;

use crate::implications::MAP;
use crate::oracle::judge;
use crate::pieces::Piece;
use crate::story::{build, Addr, Story};

type Client = corepc_node::Client;
type Outcome<T> = Result<T, String>;

/// Fee of a transaction the tier funds itself: a phantom payer's or the miner's.
const FUND_FEE: u64 = 10_000;
/// A phantom payer's coin is at least this, so a tx whose real inputs already cover its
/// outputs still pays a fee.
const MIN_PHANTOM: u64 = 50_000;
/// Mature coinbases the miner starts with.
const MINER_BLOCKS: usize = 300;

/// A story as the node holds it: the in-memory story with its ids translated, and what
/// the engine reported for it.
#[derive(Debug)]
pub struct Realized {
    pub story: Story,
    pub report: Report,
    pub elapsed_ms: u128,
}

/// A running regtest node with a miner; stories are realised on it one after another,
/// each in wallets of its own. The node's data lives under the temp dir in a directory
/// named by this process (see [`datadir_name`]); it goes when the stage is dropped, and
/// when the process is stopped by SIGTERM or SIGINT (see [`watch_signals`]).
pub struct Stage {
    node: Node,
    miner_address: Address,
    stories: usize,
    datadir: PathBuf,
}

impl Stage {
    pub fn start() -> Stage {
        let root = std::env::temp_dir();
        sweep(&root);
        watch_signals();
        let exe = corepc_node::exe_path().expect("bitcoind not found");
        let datadir = root.join(datadir_name(
            std::process::id(),
            STAGES.fetch_add(1, Ordering::SeqCst),
        ));
        let mut conf = corepc_node::Conf::default();
        conf.args.push("-txindex");
        conf.staticdir = Some(datadir.clone());
        // Registered before the start, so a signal during it still finds the directory. A
        // stop already under way may have looked before the directory was there: then no
        // node starts.
        live().push(datadir.clone());
        halt_if_stopping();
        // A node stopped by a signal while it starts, or while it mines the miner's coins,
        // fails that call; the stop is the news.
        let node = expect_unless_stopping(Node::with_conf(exe, &conf), "failed to start bitcoind");
        let client = &node.client;
        let miner_address = expect_unless_stopping(client.new_address(), "miner address");
        let mined = client.generate_to_address(MINER_BLOCKS, &miner_address);
        expect_unless_stopping(mined, "mining the miner's coins");
        Stage {
            node,
            miner_address,
            stories: 0,
            datadir,
        }
    }

    /// Where the node keeps its data.
    pub fn datadir(&self) -> &Path {
        &self.datadir
    }

    /// Everything wrong with the report of `pieces` realised on the node, as the oracle
    /// sees it; empty when the detectors are right. The fee-rate habit is not judged.
    pub fn problems(&mut self, pieces: &[Piece]) -> Outcome<(Realized, Vec<String>)> {
        let realized = self.realize(&build(pieces))?;
        let problems = judge(&realized.story, &judged(&realized.report), MAP);
        Ok((realized, problems))
    }

    /// Realises `story` on the node and scans the harness wallet's descriptors through the
    /// gateway.
    pub fn realize(&mut self, story: &Story) -> Outcome<Realized> {
        if let Some((piece, why)) = story
            .pieces
            .iter()
            .find_map(|p| p.regtest_skip().map(|w| (p, w)))
        {
            return Err(format!("{piece} cannot be built on regtest: {why}"));
        }
        let started = Instant::now();
        let n = self.stories;
        self.stories += 1;
        let harness = self.wallet(&format!("harness-{n}"))?;
        let others = self.wallet(&format!("others-{n}"))?;
        let mut run = Run {
            stage: self,
            story,
            harness: &harness,
            others: &others,
            addresses: HashMap::new(),
            coins: HashMap::new(),
            txids: HashMap::new(),
        };
        run.plant()?;
        let translated = story.translate(&run.txids, &run.address_strings());
        let report = run.scan(&translated)?;
        for wallet in [&harness, &others] {
            wallet
                .call::<Value>("unloadwallet", &[])
                .map_err(|e| format!("unloadwallet: {e}"))?;
        }
        Ok(Realized {
            story: translated,
            report,
            elapsed_ms: started.elapsed().as_millis(),
        })
    }

    fn wallet(&self, name: &str) -> Outcome<Client> {
        self.node
            .create_wallet(name)
            .map_err(|e| format!("createwallet {name}: {e}"))
    }

    fn mine(&self, blocks: u32) -> Outcome<()> {
        if blocks == 0 {
            return Ok(());
        }
        self.node
            .client
            .generate_to_address(blocks as usize, &self.miner_address)
            .map(|_| ())
            .map_err(|e| format!("mining {blocks} blocks: {e}"))
    }

    fn height(&self) -> Outcome<u32> {
        self.node
            .client
            .call::<u32>("getblockcount", &[])
            .map_err(|e| format!("getblockcount: {e}"))
    }

    fn send(&self, tx: &Transaction) -> Outcome<Txid> {
        // A payer's tx may pay a large fee: the rate guard is off.
        self.node
            .client
            .call::<String>("sendrawtransaction", &[json!(serialize_hex(tx)), json!(0)])
            .map_err(|e| format!("sendrawtransaction: {e}"))?;
        Ok(tx.compute_txid())
    }

    fn gateway(&self) -> Outcome<BitcoinCoreRpc> {
        let cookie = std::fs::read_to_string(&self.node.params.cookie_file)
            .map_err(|e| format!("cookie: {e}"))?;
        let (user, pass) = cookie
            .trim()
            .split_once(':')
            .ok_or("cookie without a colon")?;
        BitcoinCoreRpc::from_url(
            &self.node.rpc_url(),
            Some(user.to_owned()),
            Some(pass.to_owned()),
        )
        .map_err(|e| format!("gateway: {e}"))
    }
}

impl Drop for Stage {
    fn drop(&mut self) {
        // The signal thread stops the node and removes the directory itself.
        halt_if_stopping();
        let _ = self.node.stop();
        live().retain(|d| *d != self.datadir);
        let _ = std::fs::remove_dir_all(&self.datadir);
    }
}

// ─── the node's directory and the stop on a signal ──────────────────────────

/// The prefix of a node's directory under the temp dir.
const DATADIR_PREFIX: &str = "stealth-harness-";
/// How long a node gets to shut down after SIGTERM before it is killed.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(30);

/// Stages started by this process, numbering their directories.
static STAGES: AtomicUsize = AtomicUsize::new(0);
/// The directories of the nodes this process is running.
static LIVE: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());
/// Set once a signal is being handled; holds a report being written to the end.
static GATE: Gate = Gate::new();
/// The write end of the pipe the signal handler writes the signal to.
static SIGNAL_PIPE: AtomicI32 = AtomicI32::new(-1);

/// Parks the calling thread for good once a signal is being handled: the signal thread
/// is stopping the node and removing its directory, and ends the process when it is
/// done. What the node answers from then on is the shutdown, not the story, so a tier
/// calls this before each story, each shrink candidate, its verdict and a story's
/// failure line, and a stopped tier ends without a verdict and without a report.
pub fn halt_if_stopping() {
    if GATE.stopping() {
        loop {
            std::thread::park();
        }
    }
}

/// The value of `call`, a node call of a stage's start, or a panic with `what`. A failed
/// call parks first when a stop is under way (see [`halt_if_stopping`]): the signal thread
/// stopped the node, and a test failed by that would end the process before the thread
/// removes the node's directory.
#[track_caller]
fn expect_unless_stopping<T, E: std::fmt::Debug>(call: Result<T, E>, what: &str) -> T {
    if call.is_err() {
        halt_if_stopping();
    }
    call.expect(what)
}

/// Runs `write` unless a signal is being handled, and holds the signal path off while it
/// runs: a report is written whole, before the stop, or not at all. None when stopping.
pub fn unless_stopping<T>(write: impl FnOnce() -> T) -> Option<T> {
    GATE.unless_stopping(write)
}

/// Whether a signal is being handled, set under a lock that whatever must not be cut
/// short by the stop holds while it runs.
struct Gate {
    stopping: AtomicBool,
    held: Mutex<()>,
}

impl Gate {
    const fn new() -> Gate {
        Gate {
            stopping: AtomicBool::new(false),
            held: Mutex::new(()),
        }
    }

    fn stopping(&self) -> bool {
        self.stopping.load(Ordering::SeqCst)
    }

    /// Marks the stop, once whatever holds the gate is done.
    fn stop(&self) {
        let _held = self
            .held
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.stopping.store(true, Ordering::SeqCst);
    }

    fn unless_stopping<T>(&self, run: impl FnOnce() -> T) -> Option<T> {
        let _held = self
            .held
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if self.stopping() {
            return None;
        }
        Some(run())
    }
}

fn live() -> std::sync::MutexGuard<'static, Vec<PathBuf>> {
    LIVE.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// The directory of the `n`th node of process `pid`: `stealth-harness-<pid>-<n>`.
fn datadir_name(pid: u32, n: usize) -> String {
    format!("{DATADIR_PREFIX}{pid}-{n}")
}

/// The pid that owns a directory named by [`datadir_name`]; none for another name.
fn owner_pid(name: &str) -> Option<i32> {
    let rest = name.strip_prefix(DATADIR_PREFIX)?;
    let (pid, n) = rest.split_once('-')?;
    if n.is_empty() || !n.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    pid.parse().ok()
}

/// Whether a process with `pid` exists: signal 0 checks without sending. A process of
/// another user answers EPERM, which still means it exists.
fn alive(pid: i32) -> bool {
    // SAFETY: signal 0 delivers nothing; kill only checks the pid.
    if unsafe { libc::kill(pid, 0) } == 0 {
        return true;
    }
    std::io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
}

/// The pid the node in `datadir` wrote to its pid file, while it runs: a clean shutdown
/// removes the file.
fn node_pid(datadir: &Path) -> Option<i32> {
    let text = std::fs::read_to_string(datadir.join("regtest").join("bitcoind.pid")).ok()?;
    text.trim().parse().ok().filter(|pid| *pid > 1)
}

/// How long the stop on a signal keeps watching for a node being spawned after the last
/// one it saw: a node started a moment before the signal is still being spawned.
#[cfg(target_os = "linux")]
const SPAWN_SETTLE: Duration = Duration::from_millis(300);

/// The arguments a node of `datadir` is started with: `-datadir=<dir>`, as given and,
/// when its parent canonicalises to another path, under that parent. The directory itself
/// is never resolved: a symlink in its place must not stand for its target.
#[cfg(target_os = "linux")]
fn datadir_args(datadir: &Path) -> Vec<Vec<u8>> {
    use std::os::unix::ffi::OsStrExt;
    let arg = |dir: &Path| [b"-datadir=".as_slice(), dir.as_os_str().as_bytes()].concat();
    let mut args = vec![arg(datadir)];
    let under_canonical_parent = datadir
        .parent()
        .zip(datadir.file_name())
        .and_then(|(parent, name)| Some(parent.canonicalize().ok()?.join(name)));
    if let Some(dir) = under_canonical_parent.filter(|dir| dir != datadir) {
        args.push(arg(&dir));
    }
    args
}

/// Whether `pid` runs and is no zombie, from its state in /proc.
#[cfg(target_os = "linux")]
fn running(pid: i32) -> bool {
    let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
        return false;
    };
    // The state follows the name, which is in parentheses and may hold any byte.
    let state = stat
        .rfind(')')
        .and_then(|end| stat[end + 1..].split_whitespace().next());
    !matches!(state, None | Some("Z") | Some("X"))
}

/// The pids /proc lists, but this process's.
#[cfg(target_os = "linux")]
fn pids() -> Vec<i32> {
    let own = std::process::id() as i32;
    std::fs::read_dir("/proc")
        .map(|entries| {
            entries
                .flatten()
                .filter_map(|e| e.file_name().to_str()?.parse::<i32>().ok())
                .filter(|pid| *pid > 1 && *pid != own)
                .collect()
        })
        .unwrap_or_default()
}

/// Whether the running process `pid` was started with one of `args` as an argument.
#[cfg(target_os = "linux")]
fn has_arg(pid: i32, args: &[Vec<u8>]) -> bool {
    std::fs::read(format!("/proc/{pid}/cmdline"))
        .map(|line| line.split(|b| *b == 0).any(|a| args.iter().any(|w| w == a)))
        .unwrap_or(false)
        && running(pid)
}

/// The running processes that are the node of one of `datadirs`: started with the exact
/// argument `-datadir=<dir>`, which only the harness gives, and only for a directory it
/// named. Nothing else is ever signalled, whatever a pid file says.
#[cfg(target_os = "linux")]
fn nodes_of(datadirs: &[PathBuf]) -> Vec<i32> {
    let args: Vec<Vec<u8>> = datadirs.iter().flat_map(|d| datadir_args(d)).collect();
    pids()
        .into_iter()
        .filter(|pid| has_arg(*pid, &args))
        .collect()
}

/// Whether a running child of this process is not a node: one being spawned, before it
/// becomes bitcoind.
#[cfg(target_os = "linux")]
fn child_being_spawned(nodes: &[i32]) -> bool {
    let own = std::process::id().to_string();
    pids().into_iter().any(|pid| {
        !nodes.contains(&pid)
            && running(pid)
            && std::fs::read_to_string(format!("/proc/{pid}/stat"))
                .ok()
                .and_then(|stat| {
                    let rest = &stat[stat.rfind(')')? + 1..];
                    rest.split_whitespace().nth(1).map(|ppid| ppid == own)
                })
                .unwrap_or(false)
    })
}

/// Stops what `find` names until it names nothing and has named nothing for `settle`:
/// each process gets SIGTERM, then [`SHUTDOWN_GRACE`] to exit, then SIGKILL. `find`
/// answers the pids to stop and whether to keep watching for one to come.
#[cfg(target_os = "linux")]
fn stop_all(find: impl Fn() -> (Vec<i32>, bool), settle: Duration) {
    let started = Instant::now();
    let mut quiet_since = Instant::now();
    let mut termed: HashMap<i32, Instant> = HashMap::new();
    loop {
        let (pids, pending) = find();
        if pids.is_empty() && !pending {
            if quiet_since.elapsed() >= settle {
                return;
            }
        } else {
            quiet_since = Instant::now();
        }
        for pid in pids {
            match termed.get(&pid) {
                None => {
                    // SAFETY: `find` names only a node of the harness's own directories.
                    unsafe { libc::kill(pid, libc::SIGTERM) };
                    termed.insert(pid, Instant::now());
                }
                Some(at) if at.elapsed() >= SHUTDOWN_GRACE => {
                    // SAFETY: as above.
                    unsafe { libc::kill(pid, libc::SIGKILL) };
                }
                Some(_) => {}
            }
        }
        if started.elapsed() >= SHUTDOWN_GRACE * 2 {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Stops the nodes this process runs in `datadirs`, on a signal. On Linux a node is
/// found by its `-datadir` argument, so one still starting, with no pid file yet, is
/// found too, and a child still being spawned is waited for and stopped once it is
/// bitcoind.
#[cfg(target_os = "linux")]
fn stop_nodes(datadirs: &[PathBuf]) {
    stop_all(
        || {
            let nodes = nodes_of(datadirs);
            let pending = child_being_spawned(&nodes);
            (nodes, pending)
        },
        SPAWN_SETTLE,
    );
}

/// Stops the nodes this process runs in `datadirs`, on a signal, by the pids in their pid
/// files: where /proc is missing, a node still starting cannot be found.
#[cfg(not(target_os = "linux"))]
fn stop_nodes(datadirs: &[PathBuf]) {
    for datadir in datadirs {
        let Some(pid) = node_pid(datadir).filter(|pid| alive(*pid)) else {
            continue;
        };
        let pid_file = datadir.join("regtest").join("bitcoind.pid");
        // SAFETY: the pid was read from the pid file of a node this process started.
        unsafe { libc::kill(pid, libc::SIGTERM) };
        let deadline = Instant::now() + SHUTDOWN_GRACE;
        while pid_file.exists() && alive(pid) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(50));
        }
        if pid_file.exists() && alive(pid) {
            // SAFETY: as above.
            unsafe { libc::kill(pid, libc::SIGKILL) };
        }
    }
}

/// Stops the node still running in the stale directory `datadir`, if any, and says
/// whether the directory may go. On Linux only a process started with `-datadir=<that
/// directory>` is the node and is signalled; a live pid in the pid file that is not the
/// node took a reused pid, is left alone and logged. The directory stays while a
/// process still runs it.
#[cfg(target_os = "linux")]
fn stop_stale_node(datadir: &Path) -> bool {
    let dirs = [datadir.to_path_buf()];
    if let Some(pid) = node_pid(datadir).filter(|pid| alive(*pid)) {
        if !nodes_of(&dirs).contains(&pid) {
            println!(
                "left pid {pid} alone: it does not run {}",
                datadir.display()
            );
        }
    }
    stop_all(|| (nodes_of(&dirs), false), Duration::ZERO);
    let left = nodes_of(&dirs);
    if !left.is_empty() {
        println!("left {}: still run by {left:?}", datadir.display());
    }
    left.is_empty()
}

/// Where /proc is missing a process cannot be told to be the node, so nothing is
/// signalled and a directory whose pid file names a live pid is left.
#[cfg(not(target_os = "linux"))]
fn stop_stale_node(datadir: &Path) -> bool {
    match node_pid(datadir).filter(|pid| alive(*pid)) {
        Some(pid) => {
            println!("left {}: pid {pid} may be its node", datadir.display());
            false
        }
        None => true,
    }
}

/// Whether `path` is itself a directory, not a symlink to one, owned by `uid`.
fn own_dir(path: &Path, uid: u32) -> bool {
    use std::os::unix::fs::MetadataExt;
    std::fs::symlink_metadata(path).is_ok_and(|meta| meta.is_dir() && meta.uid() == uid)
}

/// Removes the node directories under `root` whose owning process is gone, stopping the
/// node still running in one (see [`stop_stale_node`]): what a run that was killed, or
/// that died some other way, left behind. Only a real directory this user owns is
/// swept; a symlink is never followed. Prints each directory it removes or leaves.
pub fn sweep(root: &Path) {
    // SAFETY: geteuid only reads the effective uid.
    sweep_owned_by(root, unsafe { libc::geteuid() });
}

/// [`sweep`] as the user `me`: a directory another user owns is never swept.
fn sweep_owned_by(root: &Path, me: u32) {
    let Ok(entries) = std::fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(pid) = name.to_str().and_then(owner_pid) else {
            continue;
        };
        if alive(pid) {
            continue;
        }
        // The temp dir is world-writable: an entry that is a symlink, or a directory of
        // another user, was not left by the harness and is never followed or swept.
        if !entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            continue;
        }
        let path = root.join(&name);
        if !own_dir(&path, me) {
            continue;
        }
        if !stop_stale_node(&path) {
            continue;
        }
        match std::fs::remove_dir_all(&path) {
            Ok(()) => println!("swept {}", path.display()),
            Err(e) => println!("could not sweep {}: {e}", path.display()),
        }
    }
}

/// The signal handler: writes the signal's number to the pipe, nothing else (only
/// async-signal-safe calls are allowed here); the thread started by
/// [`watch_signals`] does the work.
extern "C" fn on_signal(signal: libc::c_int) {
    let byte = signal as u8;
    let fd = SIGNAL_PIPE.load(Ordering::SeqCst);
    // SAFETY: write is async-signal-safe; the fd is the pipe's write end and the byte
    // outlives the call.
    unsafe { libc::write(fd, std::ptr::addr_of!(byte).cast(), 1) };
}

/// The pipe the signal handler writes to, as `[read end, write end]`. Both ends are
/// close-on-exec, which keeps them out of the node a stage spawns, and the write end does
/// not block, so the handler never waits. Plain `pipe` and `fcntl`, which every unix has
/// (`pipe2` does not exist on Apple targets).
fn signal_pipe() -> std::io::Result<[libc::c_int; 2]> {
    let mut fds = [-1 as libc::c_int; 2];
    // SAFETY: pipe fills the two-element array it is given.
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: fcntl on the two descriptors pipe just opened, with integer arguments.
    let ok = unsafe {
        let write_flags = libc::fcntl(fds[1], libc::F_GETFL);
        libc::fcntl(fds[0], libc::F_SETFD, libc::FD_CLOEXEC) == 0
            && libc::fcntl(fds[1], libc::F_SETFD, libc::FD_CLOEXEC) == 0
            && write_flags >= 0
            && libc::fcntl(fds[1], libc::F_SETFL, write_flags | libc::O_NONBLOCK) == 0
    };
    if !ok {
        let error = std::io::Error::last_os_error();
        // SAFETY: closes the two descriptors pipe opened, once each.
        unsafe {
            libc::close(fds[0]);
            libc::close(fds[1]);
        }
        return Err(error);
    }
    Ok(fds)
}

/// Installs, once per process, a handler for SIGTERM and SIGINT that stops every node
/// this process is running, one still starting included (see [`stop_nodes`]), removes
/// its directory and ends the process with the conventional status (128 plus the
/// signal), so a stopped run leaves nothing behind. A report being written is finished
/// first (see [`unless_stopping`]).
fn watch_signals() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let fds = match signal_pipe() {
            Ok(fds) => fds,
            Err(e) => {
                println!("no signal handling: {e}");
                return;
            }
        };
        SIGNAL_PIPE.store(fds[1], Ordering::SeqCst);
        let read_end = fds[0];
        std::thread::spawn(move || {
            let mut byte = 0u8;
            // SAFETY: read fills the one byte it is given from the pipe's read end.
            let got = unsafe { libc::read(read_end, std::ptr::addr_of_mut!(byte).cast(), 1) };
            if got != 1 {
                return;
            }
            GATE.stop();
            let dirs = live().clone();
            stop_nodes(&dirs);
            for dir in &dirs {
                let _ = std::fs::remove_dir_all(dir);
            }
            println!(
                "stopped by signal {byte}: {} node directories removed",
                dirs.len()
            );
            // SAFETY: _exit ends the process at once, which is the point: the test
            // thread may be parked in a Stage's drop, waiting for this.
            unsafe { libc::_exit(128 + i32::from(byte)) };
        });
        for signal in [libc::SIGTERM, libc::SIGINT] {
            // SAFETY: a zeroed sigaction with the handler and an empty mask is a valid
            // argument; the old action is not wanted.
            unsafe {
                let mut action: libc::sigaction = std::mem::zeroed();
                action.sa_sigaction = on_signal as extern "C" fn(libc::c_int) as usize;
                libc::sigemptyset(&mut action.sa_mask);
                action.sa_flags = libc::SA_RESTART;
                libc::sigaction(signal, &action, std::ptr::null_mut());
            }
        }
    });
}

/// A coin of the miner's, spendable now.
struct MinerCoin {
    outpoint: OutPoint,
    sats: u64,
}

/// One story being realised.
struct Run<'a> {
    stage: &'a Stage,
    story: &'a Story,
    harness: &'a Client,
    others: &'a Client,
    /// In-memory address to the real one.
    addresses: HashMap<Addr, Address>,
    /// In-memory outpoint to the real one and its value; phantom outpoints included.
    coins: HashMap<OutPoint, (OutPoint, u64)>,
    txids: HashMap<Txid, Txid>,
}

impl Run<'_> {
    fn node(&self) -> &Client {
        &self.stage.node.client
    }

    fn address_strings(&self) -> HashMap<String, String> {
        self.addresses
            .iter()
            .map(|(memory, real)| (memory.assume_checked_ref().to_string(), real.to_string()))
            .collect()
    }

    fn is_own(&self, address: &Addr) -> bool {
        self.story.history.derived_addresses.contains(address)
    }

    /// The real address for an in-memory one, made on first use by the wallet that owns
    /// it, of the same script type and, for the wallet's own, of the same chain.
    fn real(&mut self, address: &Addr) -> Outcome<Address> {
        if let Some(real) = self.addresses.get(address) {
            return Ok(real.clone());
        }
        let script = address.assume_checked_ref().script_pubkey();
        let real = if self.is_own(address) {
            if self.story.history.internal_addresses.contains(address) {
                let text: String = self
                    .harness
                    .call("getrawchangeaddress", &[json!("bech32")])
                    .map_err(|e| format!("getrawchangeaddress: {e}"))?;
                text.parse::<Address<_>>()
                    .map_err(|e| format!("change address: {e}"))?
                    .assume_checked()
            } else if script.is_p2tr() {
                self.harness
                    .new_address_with_type(AddressType::Bech32m)
                    .map_err(|e| format!("taproot address: {e}"))?
            } else {
                self.harness
                    .new_address_with_type(AddressType::Bech32)
                    .map_err(|e| format!("receive address: {e}"))?
            }
        } else {
            let kind = if script.is_p2pkh() {
                AddressType::Legacy
            } else {
                AddressType::Bech32
            };
            self.others
                .new_address_with_type(kind)
                .map_err(|e| format!("address of others: {e}"))?
        };
        self.addresses.insert(address.clone(), real.clone());
        Ok(real)
    }

    fn memory_tx(&self, txid: &Txid) -> Option<&DecodedTransaction> {
        self.story.history.transactions.get(txid)
    }

    /// Whether the in-memory input spends a transaction the story never made.
    fn is_phantom(&self, input: &stealth_engine::gateway::TxInputRef) -> bool {
        self.memory_tx(&input.previous_txid).is_none()
    }

    /// Plants the story: its transactions by level of confirmations, oldest first, each
    /// level's phantom payers funded by the miner just before it.
    fn plant(&mut self) -> Outcome<()> {
        let mut levels: BTreeMap<u32, Vec<Txid>> = BTreeMap::new();
        for txid in self.story.txids_in_order() {
            if let Some(tx) = self.memory_tx(&txid) {
                levels.entry(tx.confirmations).or_default().push(txid);
            }
        }
        let levels: Vec<(u32, Vec<Txid>)> = levels.into_iter().rev().collect();
        if levels.is_empty() {
            return Ok(());
        }
        let last = levels.len() - 1;
        for (i, (confirmations, txids)) in levels.iter().enumerate() {
            let phantoms = self.phantoms_of(txids)?;
            self.fund(&phantoms)?;
            // The first level's funding gets a block of its own; a later level's rides
            // in the gap that ages the level before it.
            let gap = if i == 0 {
                1
            } else {
                levels[i - 1].0 - confirmations
            };
            self.stage.mine(gap)?;
            for txid in txids {
                self.realize_tx(txid)?;
            }
        }
        self.stage.mine(levels[last].0)?;
        self.node()
            .call::<Value>("syncwithvalidationinterfacequeue", &[])
            .map_err(|e| format!("sync: {e}"))?;
        Ok(())
    }

    /// The phantom inputs of `txids` and what each must carry: its transaction's outputs
    /// and fee, less what the real inputs bring.
    fn phantoms_of(&self, txids: &[Txid]) -> Outcome<Vec<(OutPoint, u64)>> {
        let mut phantoms = Vec::new();
        for txid in txids {
            let tx = self.memory_tx(txid).ok_or("a level tx is in the story")?;
            let missing: Vec<OutPoint> = tx
                .vin
                .iter()
                .filter(|input| self.is_phantom(input))
                .map(|input| OutPoint::new(input.previous_txid, input.previous_vout))
                .collect();
            if missing.is_empty() {
                continue;
            }
            let real_in: u64 = tx
                .vin
                .iter()
                .filter(|input| !self.is_phantom(input))
                .map(|input| {
                    self.memory_tx(&input.previous_txid)
                        .and_then(|t| t.vout.get(input.previous_vout as usize))
                        .map(|o| o.value.to_sat())
                        .unwrap_or(0)
                })
                .sum();
            let out: u64 = tx.vout.iter().map(|o| o.value.to_sat()).sum();
            let need = (out + FUND_FEE).saturating_sub(real_in).max(MIN_PHANTOM);
            let each = need / missing.len() as u64;
            let first = need - each * (missing.len() as u64 - 1);
            for (n, outpoint) in missing.into_iter().enumerate() {
                phantoms.push((outpoint, if n == 0 { first } else { each }));
            }
        }
        Ok(phantoms)
    }

    /// One transaction of the miner's paying a fresh coin of others' per phantom input,
    /// which is mapped to its coin.
    fn fund(&mut self, phantoms: &[(OutPoint, u64)]) -> Outcome<()> {
        if phantoms.is_empty() {
            return Ok(());
        }
        let total: u64 = phantoms.iter().map(|(_, sats)| sats).sum();
        let fee = FUND_FEE + 1_000 * phantoms.len() as u64;
        let mut inputs = Vec::new();
        let mut gathered = 0;
        for coin in self.miner_coins()? {
            if gathered >= total + fee {
                break;
            }
            gathered += coin.sats;
            inputs.push(coin.outpoint);
        }
        if gathered < total + fee {
            return Err(format!("the miner holds {gathered} sats, {total} needed"));
        }
        let mut output = Vec::new();
        for (_, sats) in phantoms {
            let address = self
                .others
                .new_address_with_type(AddressType::Bech32)
                .map_err(|e| format!("payer address: {e}"))?;
            output.push(TxOut {
                value: Amount::from_sat(*sats),
                script_pubkey: address.script_pubkey(),
            });
        }
        output.push(TxOut {
            value: Amount::from_sat(gathered - total - fee),
            script_pubkey: self.stage.miner_address.script_pubkey(),
        });
        let tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: inputs
                .into_iter()
                .map(|previous_output| TxIn {
                    previous_output,
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::MAX,
                    witness: Witness::new(),
                })
                .collect(),
            output,
        };
        let signed = sign(self.node(), &tx)?;
        let txid = self.stage.send(&signed)?;
        for (vout, (phantom, sats)) in phantoms.iter().enumerate() {
            self.coins
                .insert(*phantom, (OutPoint::new(txid, vout as u32), *sats));
        }
        Ok(())
    }

    /// The miner's confirmed coins, largest first.
    fn miner_coins(&self) -> Outcome<Vec<MinerCoin>> {
        let listed: Value = self
            .node()
            .call("listunspent", &[json!(1)])
            .map_err(|e| format!("listunspent: {e}"))?;
        let mut coins: Vec<MinerCoin> = listed
            .as_array()
            .into_iter()
            .flatten()
            .filter(|u| u["spendable"].as_bool().unwrap_or(false))
            .filter_map(|u| {
                let txid = u["txid"].as_str()?.parse().ok()?;
                let vout = u["vout"].as_u64()? as u32;
                let sats = Amount::from_btc(u["amount"].as_f64()?).ok()?.to_sat();
                Some(MinerCoin {
                    outpoint: OutPoint::new(txid, vout),
                    sats,
                })
            })
            .collect();
        coins.sort_by_key(|c| std::cmp::Reverse(c.sats));
        Ok(coins)
    }

    /// Broadcasts the in-memory transaction `txid` for real, signed by the wallets whose
    /// coins it spends.
    fn realize_tx(&mut self, txid: &Txid) -> Outcome<()> {
        let memory = self
            .memory_tx(txid)
            .ok_or("a level tx is in the story")?
            .clone();
        let mut input = Vec::new();
        let mut own_inputs = false;
        let mut foreign_inputs = false;
        for i in &memory.vin {
            let outpoint = OutPoint::new(i.previous_txid, i.previous_vout);
            let (real, _) = self
                .coins
                .get(&outpoint)
                .ok_or_else(|| format!("{outpoint} was spent before it was made"))?;
            let own = self
                .memory_tx(&i.previous_txid)
                .and_then(|t| t.vout.get(i.previous_vout as usize))
                .and_then(|o| o.address.as_ref())
                .is_some_and(|a| self.is_own(a));
            own_inputs |= own;
            foreign_inputs |= !own;
            input.push(TxIn {
                previous_output: *real,
                script_sig: ScriptBuf::new(),
                sequence: Sequence(i.sequence),
                witness: Witness::new(),
            });
        }
        let mut output = Vec::new();
        for o in &memory.vout {
            let address = o
                .address
                .as_ref()
                .ok_or("every story output has an address")?;
            let real = self.real(address)?;
            output.push(TxOut {
                value: o.value,
                script_pubkey: real.script_pubkey(),
            });
        }
        // The in-memory locktime is a far-off height; a set locktime becomes the tip.
        let lock_time = if memory.locktime > 0 {
            LockTime::from_height(self.stage.height()?).map_err(|e| e.to_string())?
        } else {
            LockTime::ZERO
        };
        let mut tx = Transaction {
            version: Version::TWO,
            lock_time,
            input,
            output,
        };
        if own_inputs {
            tx = sign(self.harness, &tx)?;
        }
        if foreign_inputs {
            tx = sign(self.others, &tx)?;
        }
        let real_txid = self.stage.send(&tx)?;
        self.txids.insert(*txid, real_txid);
        for (vout, o) in memory.vout.iter().enumerate() {
            self.coins.insert(
                OutPoint::new(*txid, vout as u32),
                (OutPoint::new(real_txid, vout as u32), o.value.to_sat()),
            );
        }
        Ok(())
    }

    /// Scans the harness wallet's receive descriptors (the engine pairs each with its
    /// change path) through the gateway, with the story's risky transactions known.
    fn scan(&self, translated: &Story) -> Outcome<Report> {
        let listed: Value = self
            .harness
            .call("listdescriptors", &[])
            .map_err(|e| format!("listdescriptors: {e}"))?;
        let descriptors: Vec<String> = listed["descriptors"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|d| d["internal"] == false)
            .filter_map(|d| d["desc"].as_str())
            .filter(|desc| desc.starts_with("wpkh(") || desc.starts_with("tr("))
            .map(str::to_owned)
            .collect();
        if descriptors.len() != 2 {
            return Err(format!(
                "expected a wpkh and a tr descriptor: {descriptors:?}"
            ));
        }
        let gateway = self.stage.gateway()?;
        let risky: HashSet<Txid> = translated.risky.iter().copied().collect();
        let settings = EngineSettings {
            known_risky_txids: Some(risky),
            ..EngineSettings::default()
        };
        AnalysisEngine::new(&gateway, settings)
            .analyze(ScanTarget::Descriptors(descriptors))
            .map_err(|e| format!("scan: {e}"))
    }
}

/// The prefix of the fingerprint detector's fee-rate pattern.
const FEE_RATE_PATTERN: &str = "Very consistent fee rate";

/// The report as this tier judges it: without a BEHAVIORAL_FINGERPRINT whose only
/// pattern is the fee rate. The in-memory story plans a fee rate per send and fakes
/// the vsize that realises it; on regtest the vsize is real and the fee is the
/// difference of amounts the pieces chose (coins, payments, change, some with margins
/// of a hundred sats that the linkage pieces hold), so every send pays about the same
/// 10 000 sats over a similar size and the rates align by accident. Honouring the plan
/// would mean moving an amount a piece chose, or adding an output the detectors count.
/// The habit stays judged in memory; here the sends keep the planned rates, which never
/// align, and a finding made of the fee rate alone is left out. A fingerprint with any
/// other pattern is judged in full.
pub fn judged(report: &Report) -> Report {
    let fee_rate_only = |f: &stealth_engine::types::Finding| {
        f.vulnerability_type == stealth_engine::types::VulnerabilityType::BehavioralFingerprint
            && f.details
                .as_ref()
                .and_then(|d| d["patterns"].as_array())
                .is_some_and(|patterns| {
                    !patterns.is_empty()
                        && patterns
                            .iter()
                            .all(|p| p.as_str().is_some_and(|p| p.starts_with(FEE_RATE_PATTERN)))
                })
    };
    let mut judged = report.clone();
    judged.findings.retain(|f| !fee_rate_only(f));
    judged.warnings.retain(|f| !fee_rate_only(f));
    judged
}

/// `tx` signed by `wallet` for the inputs it holds the keys of; the rest stay as they were.
fn sign(wallet: &Client, tx: &Transaction) -> Outcome<Transaction> {
    let signed: Value = wallet
        .call("signrawtransactionwithwallet", &[json!(serialize_hex(tx))])
        .map_err(|e| format!("signrawtransactionwithwallet: {e}"))?;
    let hex = signed["hex"].as_str().ok_or("signing returned no hex")?;
    deserialize_hex(hex).map_err(|e| format!("signed tx: {e}"))
}

// ─── tests ──────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::{
        datadir_name, judged, own_dir, owner_pid, signal_pipe, sweep, sweep_owned_by, Gate,
        FEE_RATE_PATTERN,
    };
    use serde_json::json;
    use stealth_engine::types::{Finding, Report, Severity, Stats, VulnerabilityType};

    /// A pid past any pid_max, so no process has it.
    const GONE: i32 = 2_000_000_000;

    #[test]
    fn a_node_directory_names_its_owner() {
        assert_eq!(datadir_name(4242, 1), "stealth-harness-4242-1");
        assert_eq!(owner_pid("stealth-harness-4242-1"), Some(4242));
        assert_eq!(owner_pid("stealth-harness-4242-"), None);
        assert_eq!(owner_pid("stealth-harness-4242"), None);
        assert_eq!(owner_pid("stealth-harness-x-1"), None);
        assert_eq!(owner_pid("stealth-bitcoincore-cookie-file-4242-1"), None);
        assert_eq!(owner_pid(".tmpAbc123"), None);
    }

    #[test]
    fn the_sweep_removes_the_directories_of_gone_processes_and_keeps_the_rest() {
        let root =
            std::env::temp_dir().join(format!("stealth-harness-sweep-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let gone = root.join(datadir_name(GONE as u32, 0));
        let mine = root.join(datadir_name(std::process::id(), 3));
        let other = root.join("stealth-bitcoincore-cookie-file-1-0");
        for dir in [&gone, &mine, &other] {
            std::fs::create_dir_all(dir.join("regtest")).expect("a scratch directory");
        }
        // The node of the gone process left a pid file of a pid that is gone too.
        std::fs::write(gone.join("regtest/bitcoind.pid"), format!("{}\n", GONE + 1))
            .expect("a pid file");
        sweep(&root);
        assert!(!gone.exists(), "the directory of a gone process is removed");
        assert!(mine.exists(), "the directory of a live process stays");
        assert!(other.exists(), "another name is not touched");
        std::fs::remove_dir_all(&root).expect("the scratch root is removed");
    }

    #[test]
    fn the_sweep_never_signals_a_live_pid_that_does_not_run_the_directory() {
        let root = std::env::temp_dir().join(format!(
            "stealth-harness-sweep-other-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let gone = root.join(datadir_name(GONE as u32, 1));
        std::fs::create_dir_all(gone.join("regtest")).expect("a scratch directory");
        // The pid file names a live process that does not run the directory, as a
        // reused pid would: this test binary. A signal sent to it would end the run.
        std::fs::write(
            gone.join("regtest/bitcoind.pid"),
            format!("{}\n", std::process::id()),
        )
        .expect("a pid file");
        sweep(&root);
        // On Linux the pid is seen not to run the directory, so the node is gone and its
        // directory with it; elsewhere the sweep cannot tell and leaves the directory.
        assert_eq!(gone.exists(), !cfg!(target_os = "linux"));
        std::fs::remove_dir_all(&root).expect("the scratch root is removed");
    }

    /// A harmless process that claims `datadir`: a shell looping on short sleeps, given
    /// `-datadir=<datadir>` as a node is and isolated into `root` like any process a test
    /// starts. The loop is passed inline rather than written to a script: executing a file
    /// this process just wrote fails with "Text file busy" while a child forked by a
    /// parallel test still holds the write descriptor.
    #[cfg(target_os = "linux")]
    fn fake_node(root: &std::path::Path, datadir: &std::path::Path) -> std::process::Child {
        crate::common::command_in(root, "/bin/sh")
            .args(["-c", "while :; do sleep 0.1; done", "bitcoind"])
            .arg(format!("-datadir={}", datadir.display()))
            .spawn()
            .expect("the fake node starts")
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_sweep_stops_only_a_process_that_runs_the_swept_directory() {
        let root = std::env::temp_dir().join(format!(
            "stealth-harness-sweep-claim-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let stale = root.join(datadir_name(GONE as u32, 2));
        let elsewhere = root.join("elsewhere");
        for dir in [&stale, &elsewhere] {
            std::fs::create_dir_all(dir.join("regtest")).expect("a scratch directory");
        }
        // A bitcoind of another datadir took the pid the stale pid file names, as a
        // reused pid would; the stale directory's own node runs without a pid file.
        let mut stranger = fake_node(&root, &elsewhere);
        let mut node = fake_node(&root, &stale);
        std::fs::write(
            stale.join("regtest/bitcoind.pid"),
            format!("{}\n", stranger.id()),
        )
        .expect("a pid file");
        // Give the shells time to start, so /proc shows their arguments.
        std::thread::sleep(std::time::Duration::from_millis(200));
        sweep(&root);
        let stranger_ran = stranger
            .try_wait()
            .expect("the stranger's status")
            .is_none();
        let node_ran = node.try_wait().expect("the node's status").is_none();
        let _ = stranger.kill();
        let _ = stranger.wait();
        let _ = node.kill();
        let _ = node.wait();
        assert!(
            stranger_ran,
            "a bitcoind of another datadir is left running"
        );
        assert!(!node_ran, "the node of the swept directory is stopped");
        assert!(!stale.exists(), "the swept directory is removed");
        std::fs::remove_dir_all(&root).expect("the scratch root is removed");
    }

    #[test]
    fn only_a_real_directory_of_this_user_is_its_own() {
        let root = std::env::temp_dir().join(format!(
            "stealth-harness-sweep-own-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let dir = root.join("dir");
        std::fs::create_dir_all(&dir).expect("a scratch directory");
        let link = root.join("link");
        std::os::unix::fs::symlink(&dir, &link).expect("a symlink");
        // SAFETY: geteuid only reads the effective uid.
        let me = unsafe { libc::geteuid() };
        assert!(own_dir(&dir, me), "a directory this user owns");
        assert!(
            !own_dir(&dir, me.wrapping_add(1)),
            "another user's directory"
        );
        assert!(!own_dir(&link, me), "a symlink, even to an own directory");
        assert!(!own_dir(&root.join("missing"), me), "nothing at all");
        std::fs::remove_dir_all(&root).expect("the scratch root is removed");
    }

    /// A symlink named as a stale node directory, pointing at the directory another
    /// process runs with: anyone can plant one in a world-writable temp dir.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_sweep_never_follows_a_symlink_to_a_running_directory() {
        let root = std::env::temp_dir().join(format!(
            "stealth-harness-sweep-link-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let target = root.join("target");
        std::fs::create_dir_all(target.join("regtest")).expect("a scratch directory");
        let link = root.join(datadir_name(GONE as u32, 4));
        std::os::unix::fs::symlink(&target, &link).expect("a symlink");
        let mut victim = fake_node(&root, &target);
        std::thread::sleep(std::time::Duration::from_millis(200));
        sweep(&root);
        let victim_ran = victim.try_wait().expect("the victim's status").is_none();
        let _ = victim.kill();
        let _ = victim.wait();
        assert!(victim_ran, "the process behind the symlink is left running");
        assert!(target.exists(), "the symlink's target is not removed");
        assert!(
            std::fs::symlink_metadata(&link).is_ok(),
            "the symlink itself is left"
        );
        std::fs::remove_dir_all(&root).expect("the scratch root is removed");
    }

    #[test]
    fn the_sweep_leaves_a_directory_of_another_user() {
        let root = std::env::temp_dir().join(format!(
            "stealth-harness-sweep-user-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let gone = root.join(datadir_name(GONE as u32, 5));
        std::fs::create_dir_all(gone.join("regtest")).expect("a scratch directory");
        // SAFETY: geteuid only reads the effective uid.
        let me = unsafe { libc::geteuid() };
        sweep_owned_by(&root, me.wrapping_add(1));
        assert!(gone.exists(), "a directory of another user is never swept");
        sweep_owned_by(&root, me);
        assert!(!gone.exists(), "the same directory of this user is");
        std::fs::remove_dir_all(&root).expect("the scratch root is removed");
    }

    #[test]
    fn a_stop_waits_for_the_write_the_gate_holds_and_bars_the_next() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;
        use std::time::Duration;
        let gate = Arc::new(Gate::new());
        let done = Arc::new(AtomicBool::new(false));
        let (entered, wait_entered) = std::sync::mpsc::channel();
        let writer = {
            let (gate, done) = (Arc::clone(&gate), Arc::clone(&done));
            std::thread::spawn(move || {
                gate.unless_stopping(|| {
                    entered.send(()).expect("the test listens");
                    std::thread::sleep(Duration::from_millis(300));
                    done.store(true, Ordering::SeqCst);
                })
            })
        };
        wait_entered.recv().expect("the write starts");
        gate.stop();
        assert!(
            done.load(Ordering::SeqCst),
            "the stop is marked only once the write is done"
        );
        assert_eq!(writer.join().expect("the writer ends"), Some(()));
        assert_eq!(gate.unless_stopping(|| ()), None, "no write after the stop");
    }

    #[test]
    fn the_signal_pipe_stays_out_of_children_and_never_blocks_the_handler() {
        let [read_end, write_end] = signal_pipe().expect("a pipe");
        // SAFETY: fcntl queries and close on the two descriptors just opened.
        unsafe {
            for fd in [read_end, write_end] {
                assert_eq!(
                    libc::fcntl(fd, libc::F_GETFD) & libc::FD_CLOEXEC,
                    libc::FD_CLOEXEC
                );
            }
            assert_ne!(libc::fcntl(write_end, libc::F_GETFL) & libc::O_NONBLOCK, 0);
            libc::close(read_end);
            libc::close(write_end);
        }
    }

    fn fingerprint(patterns: &[&str]) -> Finding {
        Finding {
            vulnerability_type: VulnerabilityType::BehavioralFingerprint,
            severity: Severity::Medium,
            description: format!("{} pattern(s)", patterns.len()),
            details: Some(json!({ "send_tx_count": 3, "patterns": patterns })),
            correction: None,
        }
    }

    fn report(findings: Vec<Finding>) -> Report {
        let stats: Stats = serde_json::from_value(json!({
            "transactions_analyzed": 3, "addresses_seen": 3, "utxos_current": 0
        }))
        .expect("a Stats from its three counts");
        Report::new(stats, findings, Vec::new())
    }

    #[test]
    fn a_fingerprint_made_of_the_fee_rate_alone_is_not_judged() {
        let fee_only = fingerprint(&[&format!("{FEE_RATE_PATTERN}: avg 59.4 sat/vB")]);
        assert!(judged(&report(vec![fee_only])).findings.is_empty());
    }

    #[test]
    fn a_fingerprint_with_another_pattern_is_judged_in_full() {
        let two = fingerprint(&[
            &format!("{FEE_RATE_PATTERN}: avg 59.4 sat/vB"),
            "Always 2 outputs",
        ]);
        let other = fingerprint(&["Round amounts in 67% of payments"]);
        let mut cioh = fingerprint(&[]);
        cioh.vulnerability_type = VulnerabilityType::Cioh;
        let out = judged(&report(vec![two.clone(), other.clone(), cioh.clone()]));
        assert_eq!(out.findings, vec![two, other, cioh]);
    }
}
