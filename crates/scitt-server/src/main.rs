// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The program `scitt-server`: see the README of the crate.

mod arguments;
mod signer_command;

use std::collections::HashSet;
use std::ffi::OsString;
use std::fmt::{Display, Formatter, Write as _};
use std::fs::{DirBuilder, File, Permissions};
use std::io::{Read as _, Write as _};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener};
use std::num::{NonZeroU32, NonZeroUsize};
use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::str::FromStr;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use clap::{Args, Parser, Subcommand, ValueEnum};
use rustix::process::{Signal, getpid, kill_process};
use scitt::certificate::{self, TrustAnchor};
use scitt::checkpoint::KeyLine;
use scitt::key::{Algorithm, KeyType, PublicKey};
use scitt::statement::{HashAlgorithm, Hasher};
use scitt_server::witness::{self, EvidenceKind, Witness, WitnessOptions};
use scitt_server::{
    Change, ClientLimits, Error, ErrorKind, Filter, Found, KeyChanges, KeyState, MadeCertificates,
    Network, PolicyChanges, PublicLog, ReceiptKey, Service, Setup, TRIAL_NAME, Tls, Watch,
    WitnessAccess,
};
use signer_command::KeyOptions;
use tokio::signal::unix::{SignalKind, signal};

#[cfg(target_env = "musl")]
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

const MISSING: &str = "\
A log has no witnesses unless its policy names them (--witnesses): without \
them nothing shows that everybody sees the same log. This version cannot remove \
a statement.";

const AFTER_INIT: &str = "\
Example, a log with one issuer, whose key scitt-client keygen --out issuer.pem makes:
  scitt-server init --data ./log --url https://log.example.com \\
    --issuer https://issuer.example issuer.pem.pub

The address, the name and the kind of keys stay for ever. Afterwards take operator-key.pem off
this machine. Only to try it: scitt-server try ./try
More: https://scitt-server.com/docs/first-statement/";

const AFTER_SERVE: &str = "\
Example, a service for others, with a certificate for its name:
  scitt-server serve --data ./log --listen 0.0.0.0:443 \\
    --tls-cert cert.pem --tls-key key.pem --metrics 127.0.0.1:9090

SIGTERM or Ctrl-C ends it, and SIGHUP reads the certificates again.
More: https://scitt-server.com/docs/server/ and https://scitt-server.com/docs/systemd/";

const AFTER_BACKUP: &str = "\
Example, for a timer that runs each night, with the copies of the last 7 runs:
  scitt-server backup --data ./log --out ./backups --keep 7

Keep a copy on another machine too, and the private keys once, in a place of their own.
More: https://scitt-server.com/docs/backup/";

/// Why a start without TLS is refused, and what to do. After it comes one of the
/// two below.
const NO_CERTIFICATE: &str = "\
there is no certificate for TLS, and plain HTTP is off by default, on this machine too: while the \
server is down, any local program can take its port and answer in its place.
For a first try, make a certificate, and add it to this command:
  scitt-server cert create --name localhost --dir ./tls
  --tls-cert ./tls/cert.pem --tls-key ./tls/key.pem
";

const FOR_A_PROXY_HERE: &str = "\
Behind a proxy with TLS on this machine, add this instead, with the port that the proxy uses. The \
default port was 8080 in 0.1.0, and is 8443 now:
  --plain-http --listen 127.0.0.1:8080";

const FOR_A_PROXY_ELSEWHERE: &str = "\
Behind a proxy with TLS that reaches this address over a network, add this instead. Anybody on the \
way to it can read and change everything:
  --insecure-plain-http-on-network";

const WITNESS_LIMITS: &str = "\
A witness that the operator of the log runs adds nothing. A witness does not \
judge what is in a log. Never start one from a backup of its directory: it \
could sign a second version of a log.";

/// A SCITT transparency service: a tamper-evident log for signed statements,
/// with receipts anyone can check offline.
#[derive(Debug, Parser)]
#[command(version, after_help = MISSING)]
struct Arguments {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Try it: make a log with everything that it needs in a new directory, run it
    /// on this machine only, and say what to do next. Not for use: all keys are in
    /// that one directory. The same command starts it again.
    Try {
        /// The directory. Remove it, and everything is gone.
        #[arg(value_name = "DIRECTORY")]
        directory: PathBuf,
        /// The port on this machine, for a new directory. It is in the address of the
        /// log and stays.
        #[arg(long, default_value_t = 8443, value_parser = clap::value_parser!(u16).range(1024..))]
        port: u16,
    },
    /// Make a new log: database, keys, and a policy that names the issuers.
    #[command(after_help = AFTER_INIT)]
    Init {
        /// The directory of the log. It must be empty or not exist.
        #[arg(long)]
        data: PathBuf,
        #[arg(
            long,
            help = "The address at which clients reach the service, for example \
                https://localhost:8443. It is in its answers and cannot be changed"
        )]
        url: String,
        /// Take an http URL, for localhost and loopback addresses only.
        #[arg(long)]
        allow_http: bool,
        /// The name of the log in its receipts, a URI, for ever [default: the URL]
        #[arg(long, value_parser = name_of_a_log)]
        name: Option<String>,
        /// Where to keep the anchor file, best on another disk: it shows at a
        /// start that the log is not an older copy [default: beside the
        /// directory of the log, with .anchor added to its name]
        #[arg(long, value_name = "FILE")]
        anchor: Option<PathBuf>,
        /// The algorithm of FIPS 204 that signs the receipts and the statements
        /// of the operator.
        #[arg(long, value_enum, default_value = "ml-dsa-65")]
        algorithm: SigningAlgorithm,
        /// A file with the public key of one more operator, for ML-DSA in PEM.
        /// Each operator can sign changes of the policy and of the keys. With
        /// only one key nobody can change them any more if it is lost. Can be
        /// repeated.
        #[arg(long, value_name = "KEY_FILE")]
        operator_key: Vec<PathBuf>,
        /// Make a receipt key for ES256 too, for clients that do not know
        /// ML-DSA. It signs only for those that ask for it. Whoever trusts that
        /// key trusts a classical signature.
        #[arg(long)]
        classical_receipt_key: bool,
        /// Sign checkpoints with Ed25519 too, for readers and witnesses that do
        /// not know ML-DSA-44. Whoever trusts that key trusts a classical
        /// signature.
        #[arg(long)]
        classical_checkpoint_key: bool,
        /// Announce in the policy that statements may be removed one day, which
        /// a law or a court can ask for. Without this no statement of the log
        /// can ever be removed: a later policy cannot turn it on, only off.
        /// This version cannot remove any: the option keeps the way open.
        #[arg(long)]
        allow_removal: bool,
        /// Take the clock of this machine for right, after you have looked at it.
        /// No log is made otherwise if it is more than ten years after this program.
        #[arg(long)]
        confirm_clock: bool,
        #[command(flatten)]
        issuers: Issuers,
        #[command(flatten)]
        witnesses: WitnessFile,
    },
    /// Run the service.
    #[command(after_help = AFTER_SERVE)]
    Serve(ServeOptions),
    /// Check every entry of a log and its tree: the log in a directory without
    /// a network, or one that others run. The exit code is 0 for a good log, 3
    /// if a checkpoint shows that entries are lost, 4 if it shows a fork, and 1
    /// for any other fault.
    Verify {
        /// The directory of the log.
        #[arg(long, required_unless_present = "from", conflicts_with = "from")]
        data: Option<PathBuf>,
        #[command(flatten)]
        from: VerifyFrom,
        /// A file with a checkpoint that you kept or got from somebody else.
        /// The log must continue it. Can be repeated.
        #[arg(long, value_name = "FILE")]
        checkpoint: Vec<PathBuf>,
    },
    /// Copy the log to a new directory while the service runs. The private
    /// keys are not in the copy.
    #[command(after_help = AFTER_BACKUP)]
    Backup {
        /// The directory of the log.
        #[arg(long)]
        data: PathBuf,
        /// The directory of the copy. It must be empty or not exist. With --keep it
        /// is the directory for all copies, and each gets a name by its time.
        #[arg(long)]
        out: PathBuf,
        /// Check the new copy, and then delete those with the fewest entries, so that this many
        /// are there. It deletes only copies that it made with --keep, and only if
        /// the new one has all their entries. It does not compare signatures of
        /// witnesses.
        #[arg(long, value_name = "N")]
        keep: Option<NonZeroUsize>,
    },
    /// Keep a copy of a log, and check every entry on the way. Run it again
    /// for the entries that came since, for example with a timer. The exit code
    /// is 0 if all is well, 3 if the log shows an older state than the copy, 4
    /// if it shows a fork, 5 if there are entries that --watch-issuer or
    /// --watch-subject name, and 1 for any other fault.
    Follow(FollowOptions),
    /// Look in a copy that `follow` keeps, without a network. Prints one line
    /// of JSON for each entry that fits all options.
    Search(SearchOptions),
    /// Write a log, or a copy that `follow` keeps, as files that any web server
    /// can serve. The service can run meanwhile. Run it again for the entries
    /// that came since. If the policy of the log names witnesses, entries that
    /// too few of them have signed are left out.
    Export {
        /// The directory of the log or of the copy.
        #[arg(long)]
        data: PathBuf,
        /// The directory of the export: a new one, or one with an older export
        /// of the same log.
        #[arg(long)]
        out: PathBuf,
    },
    /// Give a log the entries back that it lacks, from a copy, an export or
    /// another service that has them. The service must be stopped. The exit
    /// code is 3 if the anchor file or a checkpoint shows that entries are still
    /// missing, and 4 if it shows a fork.
    #[command(after_help = RESTORE_LIMITS)]
    Restore(RestoreOptions),
    /// Change who may register, in three steps: next, sign, apply.
    #[command(subcommand)]
    Policy(PolicyCommand),
    /// Change the keys that sign receipts and checkpoints, in the steps make,
    /// next, sign, apply.
    #[command(subcommand)]
    Keys(KeysCommand),
    /// Let a log go on although no anchor file confirms that it is the newest
    /// state, in three steps: next, sign, apply. If the log ever had more
    /// entries, it then contradicts receipts that are out.
    #[command(subcommand)]
    Override(OverrideCommand),
    /// Be a witness for the logs of other operators: sign a checkpoint only if
    /// it extends the last one signed for the same log.
    #[command(after_help = WITNESS_LIMITS, subcommand)]
    Witness(WitnessCommand),
    /// Make a certificate for TLS, for a first try or a private network.
    #[command(subcommand)]
    Cert(CertCommand),
}

#[derive(Debug, Subcommand)]
enum CertCommand {
    /// Write two certificates for --tls-cert and --tls-key, and ca.pem, which
    /// clients take with --ca. One is post-quantum, with ML-DSA-65 of FIPS 204
    /// (ml-dsa-cert.pem, ml-dsa-key.pem), and one is classical, with ECDSA and
    /// P-256 (cert.pem, key.pem), for clients that have no ML-DSA in TLS. Nobody
    /// else trusts them: a public service needs one of a public certificate
    /// authority. The keys that signed them are not kept.
    Create {
        /// The name or the IP address of the host in the URL of the service.
        /// Can be repeated. With localhost the certificate is for the loopback
        /// addresses too, of IPv4 and IPv6.
        #[arg(long, required = true)]
        name: Vec<String>,
        /// The directory for the files. It is made if it is not there. If it is,
        /// nobody else may write in it. A
        /// file in it is never written over.
        #[arg(long)]
        dir: PathBuf,
        /// For how many days the certificate is good, at most 397.
        #[arg(long, default_value_t = 90)]
        days: u16,
        /// Which certificates to make. A client that has no ML-DSA in TLS cannot
        /// connect to a service that has only the one with it.
        #[arg(long, value_enum, default_value_t = CertificateAlgorithm::Both)]
        algorithm: CertificateAlgorithm,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum CertificateAlgorithm {
    /// One of each.
    Both,
    /// Post-quantum: FIPS 204.
    #[value(name = "ml-dsa-65")]
    MlDsa65,
    /// Classical: ECDSA with P-256.
    Es256,
}

impl From<CertificateAlgorithm> for MadeCertificates {
    fn from(algorithm: CertificateAlgorithm) -> Self {
        match algorithm {
            CertificateAlgorithm::Both => Self::Both,
            CertificateAlgorithm::MlDsa65 => Self::MlDsa,
            CertificateAlgorithm::Es256 => Self::Classical,
        }
    }
}

const RESTORE_LIMITS: &str = "\
This does not make a log the newest one. Its next start compares it with the \
anchor file as always, and refuses to write if entries are still missing.";

/// The log that is read, for a command that needs one.
#[derive(Debug, Args)]
struct LogSource {
    /// The log: the address of a service, a directory that `export` wrote, or
    /// one that `follow` keeps.
    #[arg(long, value_name = "URL_OR_DIRECTORY")]
    from: String,
    #[command(flatten)]
    trust: Trust,
}

#[derive(Debug, Args)]
struct VerifyFrom {
    /// Check a log from what everybody can read: the address of a service, a
    /// directory that `export` wrote, or one that `follow` keeps.
    #[arg(long, value_name = "URL_OR_DIRECTORY")]
    from: Option<String>,
    #[command(flatten)]
    trust: Trust,
}

/// Whom to believe that it is this log.
#[derive(Debug, Args)]
struct Trust {
    /// The file checkpoint-public-keys.txt of the log, got from its operator
    /// another way than through the service. Without it the key in the log is
    /// taken: that shows only that the log agrees with itself.
    #[arg(long, value_name = "FILE")]
    checkpoint_key: Option<PathBuf>,
    /// Trust only the certificate authorities in this PEM file, and not those
    /// of the system.
    #[arg(long, value_name = "PEM")]
    ca: Option<PathBuf>,
    /// Ask the log over TLS without ML-KEM too, and over TLS 1.2.
    #[arg(long)]
    allow_classical_tls_to_log: bool,
    /// Take only certificates with ML-DSA (FIPS 204) from the log: the server's own
    /// and those that vouch for it. The connection fails before anything is sent
    /// if there is a classical signature. As far as we know no public authority
    /// issues such certificates, so this goes with --ca.
    #[arg(long)]
    require_post_quantum_certificate_of_log: bool,
    /// Ask a log with an http URL too, on a loopback address only.
    #[arg(long)]
    allow_http_to_log: bool,
}

#[derive(Debug, Args)]
struct FollowOptions {
    #[command(flatten)]
    from: LogSource,
    /// The directory of the copy. The first run makes it.
    #[arg(long)]
    data: PathBuf,
    /// Print a line of JSON for each new entry of this issuer. Can be repeated.
    #[arg(long, value_name = "NAME")]
    watch_issuer: Vec<String>,
    /// The same for each new entry about this subject. With * at its end it
    /// stands for all subjects that begin so. Can be repeated.
    #[arg(long, value_name = "SUBJECT")]
    watch_subject: Vec<String>,
}

#[derive(Debug, Args)]
struct SearchOptions {
    /// The directory of the copy.
    #[arg(long)]
    data: PathBuf,
    /// Entries of this issuer.
    #[arg(long, value_name = "NAME")]
    issuer: Option<String>,
    /// Entries about this subject. With * at its end it stands for all
    /// subjects that begin so.
    #[arg(long)]
    subject: Option<String>,
    /// Entries about this file. Its digest is compared, and the file is only read.
    #[arg(long, value_name = "FILE", conflicts_with = "digest")]
    file: Option<PathBuf>,
    /// Entries about what has this digest: sha-256:HEX, or with sha-384 or
    /// sha-512.
    #[arg(long, value_name = "HASH:HEX")]
    digest: Option<GivenDigest>,
    /// The entry with this identifier, 64 hexadecimal digits.
    #[arg(long, value_name = "ID")]
    entry: Option<String>,
}

/// The bytes of a digest that somebody typed, or that another program printed.
#[derive(Debug, Clone)]
struct GivenDigest(Vec<u8>);

/// Reads `sha-256:HEX`, and `sha256:HEX` as container registries write it.
impl FromStr for GivenDigest {
    type Err = &'static str;

    fn from_str(text: &str) -> Result<Self, &'static str> {
        let (name, digits) = text.split_once(':').ok_or("it has no colon, as in sha-256:HEX")?;
        let hash = match name {
            "sha-256" | "sha256" => HashAlgorithm::Sha256,
            "sha-384" | "sha384" => HashAlgorithm::Sha384,
            "sha-512" | "sha512" => HashAlgorithm::Sha512,
            _ => return Err("the hash is not sha-256, sha-384 or sha-512"),
        };
        let digest = read_hex(digits).filter(|digest| digest.len() == hash.digest_len());
        digest.map(Self).ok_or("it does not have the hexadecimal digits of its hash")
    }
}

#[derive(Debug, Args)]
struct RestoreOptions {
    /// The directory of the log, with its keys.
    #[arg(long)]
    data: PathBuf,
    #[command(flatten)]
    from: LogSource,
    /// The address at which clients reach the service, if the database is gone
    /// and has to be made again.
    #[arg(long)]
    url: Option<String>,
    /// The anchor file, if it is not beside the directory of the log or not
    /// where it was at `init`.
    #[arg(long, value_name = "FILE")]
    anchor: Option<PathBuf>,
    /// A file with a checkpoint that you kept or got from somebody else. The
    /// log must have its entries. Can be repeated.
    #[arg(long, value_name = "FILE")]
    checkpoint: Vec<PathBuf>,
}

#[derive(Debug, Args)]
struct ServeOptions {
    /// The directory of the log.
    #[arg(long)]
    data: PathBuf,
    #[command(flatten)]
    network: Doors,
    #[command(flatten)]
    limits: Limits,
    #[command(flatten)]
    connections: Connections,
    /// The anchor file, if it is not where it was at `init`.
    #[arg(long, value_name = "FILE")]
    anchor: Option<PathBuf>,
    /// Register nothing while less space than this is free on the disk of
    /// the log, in MiB. Receipts are given all the same.
    #[arg(long, value_name = "MIB", default_value_t = 256)]
    min_free_disk: u32,
    /// Compare every entry with the tree before the service starts, and not only
    /// the newest 65,536. Without this the older ones are compared while it
    /// runs, and it stops if one is wrong.
    #[arg(long)]
    check_all: bool,
    /// Take the clock of this machine for right, after you have looked at it. While
    /// it is more than 31 days ahead of the last good time that the log knows,
    /// nothing is registered otherwise. Once is enough: leave it out at the next
    /// start.
    #[arg(long)]
    confirm_clock: bool,
    /// Register although the newest entry is more than an hour ahead of the clock of
    /// this machine. Each new entry gets the time of that one, which is wrong.
    #[arg(long)]
    allow_wrong_times: bool,
    #[command(flatten)]
    witnesses: WitnessConnection,
    /// Send a checkpoint to a witness of the policy at most once in this time.
    #[arg(long, value_name = "SECONDS", default_value_t = 10,
        value_parser = clap::value_parser!(u32).range(1..))]
    witness_interval: u32,
    /// Warn if no checkpoint is signed by enough witnesses for longer than this
    /// while the log has newer entries.
    #[arg(long, value_name = "SECONDS", default_value_t = 600,
        value_parser = clap::value_parser!(u32).range(1..))]
    quorum_warning: u32,
}

/// Who signs the checkpoints of the log.
#[derive(Debug, Args)]
struct WitnessFile {
    /// A file with the witnesses that sign the checkpoints of the log, and how
    /// many are needed: `witness`, `group` and `quorum` lines as in
    /// c2sp.org/tlog-policy, each witness with its URL. The policy then has
    /// these and no others; `quorum none` alone takes all out.
    #[arg(long, value_name = "FILE")]
    witnesses: Option<PathBuf>,
    /// Whether a statement gets its receipt only once enough witnesses have
    /// signed a checkpoint with its entry. While they do not, no new statement
    /// gets one. Without this option it stays as it is, and is false at first.
    #[arg(long, value_name = "true|false")]
    receipt_after_quorum: Option<bool>,
}

impl WitnessFile {
    fn read(&self) -> Result<Option<String>, String> {
        let text = |path: &PathBuf| {
            let text = String::from_utf8(read(path)?);
            text.map_err(|_| format!("{}: it is no text", path.display()))
        };
        self.witnesses.as_ref().map(text).transpose()
    }
}

/// How the witnesses that the policy names are reached.
#[derive(Debug, Args)]
struct WitnessConnection {
    /// Trust only the certificate authorities in this PEM file when a witness
    /// is asked, and not those of the system.
    #[arg(long, value_name = "PEM")]
    witness_ca: Option<PathBuf>,
    /// Ask witnesses over TLS without ML-KEM too, and over TLS 1.2.
    #[arg(long)]
    allow_classical_tls_to_witnesses: bool,
    /// Take only certificates with ML-DSA (FIPS 204) from witnesses: the server's own
    /// and those that vouch for it. The connection fails before anything is sent
    /// if there is a classical signature. As far as we know no public authority
    /// issues such certificates, so this goes with --witness-ca.
    #[arg(long)]
    require_post_quantum_certificate_of_witnesses: bool,
    /// Ask witnesses that have an http URL with a loopback address too.
    #[arg(long)]
    allow_http_to_witnesses: bool,
    /// The witness with the first URL in the policy shows the checkpoints that it
    /// signed at the second one. Can be repeated.
    #[arg(long, num_args = 2, value_names = ["URL", "MONITORING_URL"])]
    witness_monitoring: Vec<String>,
}

impl WitnessConnection {
    fn access(&self) -> WitnessAccess {
        let mut access = WitnessAccess::default();
        if let Some(file) = &self.witness_ca {
            access = access.authorities(file);
        }
        if self.allow_classical_tls_to_witnesses {
            access = access.allow_classical_tls();
        }
        if self.require_post_quantum_certificate_of_witnesses {
            access = access.require_post_quantum_certificate();
        }
        if self.allow_http_to_witnesses {
            access = access.allow_http();
        }
        for [submission, monitoring] in self.witness_monitoring.as_chunks::<2>().0 {
            access = access.monitoring(submission, monitoring);
        }
        access
    }
}

/// What one client can take from the others.
#[derive(Debug, Args)]
struct Limits {
    /// Answer this many requests from one address, or `none` for no limit. The
    /// others get 429. All can come at once. An IPv6 address counts together with
    /// its /64. Programs on this machine have no limit. With a network, such as
    /// 192.0.2.0/24=none, it is for each address of that. Can be repeated.
    /// [default: 12000]
    #[arg(long, value_name = "[NETWORK=]NUMBER")]
    requests_per_minute: Vec<LimitOf>,
    /// Register this many new entries of one issuer, or `none` for no limit. With
    /// a name, such as `https://ci.example=none`, it is for that issuer.
    /// Can be repeated. [default: 6000]
    #[arg(long, value_name = "[ISSUER=]NUMBER")]
    entries_per_minute: Vec<LimitOf>,
}

/// How many connections a client of a log or a witness can have.
#[derive(Debug, Args)]
struct Connections {
    /// Let one address have this many connections at a time, or `none` for no
    /// limit. [default: a quarter of all]
    #[arg(long, value_name = "NUMBER")]
    connections_per_address: Option<Limit>,
    /// The address of a proxy in front of this program, or a network in which only
    /// proxies are. Their connections are not limited. For a log, their requests
    /// count for the client that they add at the end of X-Forwarded-For. Can be
    /// repeated.
    #[arg(long, value_name = "ADDRESS[/PREFIX]")]
    trusted_proxy: Vec<Network>,
}

/// A number that is not 0, or `none`.
#[derive(Debug, Clone, Copy)]
struct Limit(Option<NonZeroU32>);

impl FromStr for Limit {
    type Err = &'static str;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        if text == "none" {
            return Ok(Self(None));
        }
        let number =
            text.parse().map_err(|_| "a limit is a number from 1 to 4294967295, or none")?;
        Ok(Self(Some(number)))
    }
}

impl Display for Limit {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            Some(number) => number.fmt(f),
            None => f.write_str("none"),
        }
    }
}

/// A limit for all, or for those that are named before the last `=`.
#[derive(Debug, Clone)]
struct LimitOf {
    whom: Option<String>,
    limit: Limit,
}

impl FromStr for LimitOf {
    type Err = &'static str;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let (whom, limit) = match text.rsplit_once('=') {
            Some((whom, limit)) => (Some(whom.to_owned()), limit),
            None => (None, text),
        };
        Ok(Self { whom, limit: limit.parse()? })
    }
}

/// Where a log or a witness listens, and how.
#[derive(Debug, Args)]
struct Doors {
    /// The address and port to listen on.
    #[arg(long, default_value = "127.0.0.1:8443")]
    listen: SocketAddr,
    /// A PEM file with the certificate of the service, and those between it
    /// and the root. `scitt-server cert create` makes one for a first try. The
    /// service does not start without one, unless --plain-http or
    /// --insecure-plain-http-on-network is there. It is read again at a SIGHUP.
    /// With a second one, one of them has a key for ML-DSA (FIPS 204) and one a
    /// classical key. Every client that offers ML-DSA gets that one, and any other
    /// the classical one. So give the clients the authority of the one with ML-DSA
    /// (their --ca) before the service gets it: without that they cannot connect.
    /// One file can also have both, each followed by those between it and its root,
    /// if the file of --tls-key has both keys.
    #[arg(long, value_name = "FILE", requires = "tls_key")]
    tls_cert: Vec<PathBuf>,
    /// A PEM file with the private key of the certificate. With two certificates,
    /// the keys are in the same order.
    #[arg(long, value_name = "FILE", requires = "tls_cert")]
    tls_key: Vec<PathBuf>,
    /// Let TLS clients in that have no post-quantum key exchange (ML-KEM), and
    /// TLS 1.2. Whoever records such a connection now can read it once a
    /// quantum computer can break elliptic curves.
    #[arg(long, requires = "tls_cert")]
    allow_classical_tls: bool,
    /// Serve numbers about the service at /metrics on this loopback address,
    /// over plain HTTP. No statement and no key is in them.
    #[arg(long, value_name = "ADDRESS")]
    metrics: Option<SocketAddr>,
    /// The most connections at a time. More clients wait until one is free. The
    /// limit of open files of the process is raised for them as far as the
    /// system lets it.
    #[arg(long, value_name = "NUMBER", default_value = "4096")]
    max_connections: NonZeroU32,
    /// The most requests at a time that use the storage or wait for it. More get
    /// the status 503.
    #[arg(long, value_name = "NUMBER", default_value = "4096")]
    max_waiting: NonZeroU32,
    /// Listen without TLS on a loopback address, for a proxy with TLS on this
    /// machine. While the service is down, any local program can take its port
    /// and answer in its place.
    #[arg(long, conflicts_with = "tls_cert")]
    plain_http: bool,
    /// Listen without TLS on any address: anybody on the way can read and
    /// change every request and every answer.
    #[arg(long, conflicts_with_all = ["tls_cert", "plain_http"])]
    insecure_plain_http_on_network: bool,
}

#[derive(Debug, Subcommand)]
enum WitnessCommand {
    /// Make a new witness: its keys, and an empty state.
    Init {
        /// The directory of the witness. It must be empty or not exist. Do not
        /// restore it from a backup later: make a new witness instead.
        #[arg(long)]
        data: PathBuf,
        /// The name of the witness for ever, such as witness.example/w1: a
        /// domain name of yours, without https://
        #[arg(long)]
        name: String,
        /// Sign with Ed25519 too, for logs and users that do not know
        /// ML-DSA-44. Whoever trusts that key trusts a classical signature.
        #[arg(long)]
        classical_witness_key: bool,
    },
    /// Run the witness.
    #[command(after_help = WITNESS_LIMITS)]
    Serve(WitnessServeOptions),
    /// Print what the witness keeps of logs that showed two versions of
    /// themselves, and checkpoints that came with a wrong proof. The witness can
    /// run meanwhile.
    Evidence {
        /// The directory of the witness.
        #[arg(long)]
        data: PathBuf,
        /// Only that of the log with this name.
        #[arg(long, value_name = "NAME")]
        log: Option<String>,
    },
}

#[derive(Debug, Args)]
struct WitnessServeOptions {
    /// The directory of the witness.
    #[arg(long)]
    data: PathBuf,
    /// A file with the logs that the witness knows, at most 32 lines: `log`,
    /// the key line of the log and its URL, as in c2sp.org/tlog-policy. At each
    /// start a log with a URL is asked for its checkpoint, and nothing is signed
    /// for it before it has answered.
    #[arg(long, value_name = "FILE")]
    logs: PathBuf,
    #[command(flatten)]
    network: Doors,
    #[command(flatten)]
    connections: Connections,
    #[command(flatten)]
    asked: LogConnection,
    /// Take the clock of this machine for right, after you have looked at it.
    /// Needed once if a log was silent for more than 366 days.
    #[arg(long)]
    confirm_clock: bool,
}

/// How the logs are asked for their checkpoints.
#[derive(Debug, Args)]
struct LogConnection {
    /// Trust only the certificate authorities in this PEM file when a log is
    /// asked, and not those of the system.
    #[arg(long, value_name = "PEM")]
    ca: Option<PathBuf>,
    /// Ask logs over TLS without ML-KEM too, and over TLS 1.2.
    #[arg(long)]
    allow_classical_tls_to_logs: bool,
    /// Take only certificates with ML-DSA (FIPS 204) from logs: the server's own
    /// and those that vouch for it. The connection fails before anything is sent
    /// if there is a classical signature. As far as we know no public authority
    /// issues such certificates, so this goes with --ca.
    #[arg(long)]
    require_post_quantum_certificate_of_logs: bool,
    /// Ask logs with an http URL too, on a loopback address only.
    #[arg(long)]
    allow_http_to_logs: bool,
}

#[derive(Debug, Subcommand)]
enum PolicyCommand {
    /// Print the policy in force as JSON, with the number of the next one, to
    /// be edited.
    Next {
        /// The directory of the log.
        #[arg(long)]
        data: PathBuf,
        #[command(flatten)]
        issuers: Issuers,
        /// Take an issuer out, with all its keys. Can be repeated.
        #[arg(long, value_name = "NAME")]
        remove_issuer: Vec<String>,
        #[command(flatten)]
        witnesses: WitnessFile,
    },
    /// Sign the JSON of a policy, and show what it says. This needs neither
    /// the log nor a network: do it where the operator key is.
    Sign(SignOptions),
    /// Log a signed policy. It is in force from the next statement on. The
    /// service must be stopped.
    Apply(ApplyOptions),
    /// Print the public keys of the operators in force, in PEM. Give them to
    /// those who check which keys of the service were withdrawn. The service
    /// can run meanwhile.
    OperatorKeys {
        /// The directory of the log.
        #[arg(long)]
        data: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum KeysCommand {
    /// Make a private key, and beside it a file with the public one, with .pub
    /// added to its name.
    Make {
        /// What the key signs with.
        #[arg(long, value_enum, default_value = "ml-dsa-65")]
        algorithm: NewKeyAlgorithm,
        /// Where to write the private key. The service finds it in the directory
        /// of the log, under a name such as receipt-key-2.pem: it begins with
        /// receipt-key, or with checkpoint-key for one of checkpoints, and ends
        /// with .pem. An existing file is not written over.
        #[arg(long, value_name = "FILE")]
        out: PathBuf,
    },
    /// Print the keys in force as JSON, with the number of the next statement,
    /// to be edited.
    Next(NextKeys),
    /// Sign the JSON of the keys, and show what it says. This needs neither the
    /// log nor a network: do it where the operator key is.
    Sign(SignOptions),
    /// Log the signed keys. The service must be stopped, and signs with them
    /// from its next start on. Nothing is written if a private key is missing.
    Apply(ApplyOptions),
}

#[derive(Debug, Args)]
struct NextKeys {
    /// The directory of the log.
    #[arg(long)]
    data: PathBuf,
    /// A file with a new public key for ML-DSA in PEM. It signs the receipts
    /// from then on. Can be repeated.
    #[arg(long, value_name = "KEY_FILE")]
    add: Vec<PathBuf>,
    /// The same for a classical key, for clients that do not know ML-DSA. It
    /// signs only for those that ask for its algorithm. Whoever trusts that key
    /// trusts a classical signature.
    #[arg(long, value_name = "KEY_FILE")]
    classical_receipt_key: Vec<PathBuf>,
    /// Sign no more receipts with the key that has this thumbprint, which `init`
    /// and `serve` print. Its receipts stay good. Can be repeated.
    #[arg(long, value_name = "THUMBPRINT")]
    retire: Vec<String>,
    /// Say that a key was stolen or may have been: its thumbprint, since when in
    /// seconds since 1970, and why. Its receipts prove nothing by themselves any
    /// more, and this cannot be taken back. Can be repeated.
    #[arg(long, num_args = 3, value_names = ["THUMBPRINT", "SECONDS", "REASON"])]
    withdraw: Vec<String>,
    /// A file with a public Ed25519 key in PEM that signs checkpoints too, in
    /// place of the one that the log has. For readers and witnesses that do not
    /// know ML-DSA-44.
    #[arg(long, value_name = "KEY_FILE")]
    classical_checkpoint_key: Option<PathBuf>,
    /// Sign checkpoints with ML-DSA-44 only.
    #[arg(long, conflicts_with = "classical_checkpoint_key")]
    no_classical_checkpoint_key: bool,
}

#[derive(Debug, Subcommand)]
enum OverrideCommand {
    /// Print the JSON for the state that the log has now, and why nothing
    /// confirms it. The service must be stopped.
    Next {
        /// The directory of the log.
        #[arg(long)]
        data: PathBuf,
        /// The anchor file, if it is not where it was at `init`.
        #[arg(long, value_name = "FILE")]
        anchor: Option<PathBuf>,
        #[command(flatten)]
        witnesses: WitnessConnection,
    },
    /// Sign the JSON of an override, and show what it says. This needs neither
    /// the log nor a network: do it where the operator key is.
    Sign(SignOptions),
    /// Log a signed override, and start a new anchor file. The service must be
    /// stopped.
    Apply(ApplyOptions),
}

#[derive(Debug, Args)]
struct SignOptions {
    #[command(flatten)]
    key: KeyOptions,
    /// Where to write the signed statement. An existing file is not written
    /// over.
    #[arg(long)]
    out: PathBuf,
    /// The file with the JSON.
    json: PathBuf,
}

#[derive(Debug, Args)]
struct ApplyOptions {
    /// The directory of the log.
    #[arg(long)]
    data: PathBuf,
    /// The anchor file, if it is not where it was at `init`.
    #[arg(long, value_name = "FILE")]
    anchor: Option<PathBuf>,
    #[command(flatten)]
    witnesses: WitnessConnection,
    /// Log the change although the newest entry is more than an hour ahead of the
    /// clock of this machine. It gets the time of that one, which is wrong.
    #[arg(long)]
    allow_wrong_times: bool,
    /// The file with the signed statement.
    statement: PathBuf,
}

/// Who may register.
#[derive(Debug, Args)]
struct Issuers {
    /// Who may register: the issuer's name (`iss`) and a file with its public
    /// key for ML-DSA in PEM. Can be repeated, also for one more key.
    #[arg(long, num_args = 2, value_names = ["NAME", "KEY_FILE"])]
    issuer: Vec<String>,
    /// The same for an issuer that cannot use ML-DSA yet: ECDSA, Ed25519 or
    /// RSA. Its signatures are not post-quantum, and the signed policy in the
    /// log says so.
    #[arg(long, num_args = 2, value_names = ["NAME", "KEY_FILE"])]
    classical_issuer: Vec<String>,
    /// Who may register by certificate: the issuer's name (`iss`) and a PEM file
    /// with the certificate, of a root or of an issuing authority, under which
    /// the issuer's own certificate is. That has the name as a URI. Can be
    /// repeated.
    #[arg(long, num_args = 2, value_names = ["NAME", "CERTIFICATE_FILE"])]
    issuer_root: Vec<String>,
    /// The same with a classical root, and with classical keys of the issuer.
    /// These signatures are not post-quantum, and the signed policy in the log
    /// says so.
    #[arg(long, num_args = 2, value_names = ["NAME", "CERTIFICATE_FILE"])]
    classical_issuer_root: Vec<String>,
    /// How the subjects of an issuer have to begin: its name (`iss`) and the
    /// start, for example urn:example: with a separator at the end. Can be
    /// repeated, and one of them is enough. An issuer without any may use every
    /// subject.
    #[arg(long, num_args = 2, value_names = ["NAME", "PREFIX"])]
    subject_prefix: Vec<String>,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum SigningAlgorithm {
    /// Security category 3 of NIST.
    #[value(name = "ml-dsa-65")]
    MlDsa65,
    /// Security category 5 of NIST, with larger receipts.
    #[value(name = "ml-dsa-87")]
    MlDsa87,
}

impl From<SigningAlgorithm> for Algorithm {
    fn from(algorithm: SigningAlgorithm) -> Self {
        match algorithm {
            SigningAlgorithm::MlDsa65 => Self::MlDsa65,
            SigningAlgorithm::MlDsa87 => Self::MlDsa87,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum NewKeyAlgorithm {
    /// For receipts and for an operator: security category 3 of NIST.
    #[value(name = "ml-dsa-65")]
    MlDsa65,
    /// The same with security category 5 of NIST.
    #[value(name = "ml-dsa-87")]
    MlDsa87,
    /// For receipts, a classical one: for clients that do not know ML-DSA.
    #[value(name = "es256")]
    Es256,
    /// For checkpoints, a classical one: for readers that do not know ML-DSA-44.
    #[value(name = "ed25519")]
    Ed25519,
}

/// Exit codes besides 0, 1 for an error, and 2 for wrong options.
const ENTRIES_LOST: u8 = 3;
const FORK: u8 = 4;
const WATCHED: u8 = 5;

/// Whether [`scitt_server::serve`] handles the signals now.
static IS_READY: AtomicBool = AtomicBool::new(false);

/// The line that says where the service listens.
static LISTENING: OnceLock<String> = OnceLock::new();

/// What the commands say of a log to try.
const IS_TRIAL: &str = "This is a log to try. It proves nothing to others";

/// The page that says what to do about an error. The site keeps the address: programs
/// that are out print it.
const HELP: &str = "https://scitt-server.com/docs/errors/";

/// The issuer of a log to try.
const TRIAL_ISSUER: &str = "https://issuer.example";

/// What `try` says after that line.
static NEXT: OnceLock<String> = OnceLock::new();

/// Ends the program at SIGINT and SIGTERM until the service is ready, which can take
/// long: the first start of a backup checks the whole log. The first process of a container gets
/// neither signal without a handler. If a service is started, a SIGHUP does nothing
/// meanwhile: the certificate is read after the check.
fn watch_signals(starts_service: bool) -> std::io::Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_io().build()?;
    let entered = runtime.enter();
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;
    if starts_service {
        // The handler stays for as long as the process runs.
        drop(signal(SignalKind::hangup())?);
    }
    drop(entered);
    std::thread::spawn(move || {
        let (code, signal) = runtime.block_on(async {
            tokio::select! {
                _ = interrupt.recv() => (130, Signal::INT),
                _ = terminate.recv() => (143, Signal::TERM),
            }
        });
        if IS_READY.load(Ordering::SeqCst) {
            // It can have come before the service handled the signals, if this thread
            // had to wait for a processor. So the service gets it again. One that
            // has it already does nothing more.
            let _ = kill_process(getpid(), signal);
            return;
        }
        if starts_service {
            eprintln!("scitt-server: ended by a signal before it had started");
        }
        std::process::exit(if starts_service { 0 } else { code });
    });
    Ok(())
}

/// The service is ready, and says so. A unit of systemd with `Type=notify` is told,
/// too.
fn say_ready() {
    IS_READY.store(true, Ordering::SeqCst);
    if let Some(line) = LISTENING.get()
        && let Err(error) = print_line(format_args!("{line}"))
    {
        eprintln!("scitt-server: standard output: {error}");
    }
    if let Some(text) = NEXT.get() {
        let _ = print_line(format_args!("{text}"));
    }
    let Some(socket) = std::env::var_os("NOTIFY_SOCKET") else { return };
    let sent = UnixDatagram::unbound().and_then(|from| from.send_to(b"READY=1", &socket));
    if let Err(error) = sent {
        eprintln!("scitt-server: systemd does not know that the service is ready: {error}");
    }
}

fn main() -> ExitCode {
    let arguments: Arguments = arguments::read();
    let starts_service = matches!(
        arguments.command,
        Command::Try { .. } | Command::Serve(_) | Command::Witness(WitnessCommand::Serve(_))
    );
    if let Err(error) = watch_signals(starts_service) {
        eprintln!("scitt-server: signals: {error}");
        return ExitCode::FAILURE;
    }
    let done = match arguments.command {
        Command::Try { directory, port } => try_out(&directory, port),
        Command::Init {
            data,
            url,
            allow_http,
            name,
            anchor,
            algorithm,
            operator_key,
            classical_receipt_key,
            classical_checkpoint_key,
            allow_removal,
            confirm_clock,
            issuers,
            witnesses,
        } => {
            let mut setup = Setup::new(&url).algorithm(algorithm.into());
            if allow_http {
                setup = setup.allow_http();
            }
            if classical_receipt_key {
                setup = setup.classical_receipt_key();
            }
            if classical_checkpoint_key {
                setup = setup.classical_checkpoint_key();
            }
            if confirm_clock {
                setup = setup.confirm_clock();
            }
            if allow_removal {
                setup = setup.allow_removal();
            }
            if let Some(name) = name {
                setup = setup.name(&name);
            }
            if let Some(anchor) = anchor {
                setup = setup.anchor(&anchor);
            }
            init(&data, setup, &operator_key, &issuers, &witnesses)
        }
        Command::Serve(options) => serve(&options),
        Command::Verify { data, from, checkpoint } => verify(data.as_deref(), &from, &checkpoint),
        Command::Follow(options) => match follow(&options) {
            Ok(true) => return WATCHED.into(),
            done => done.map(|_| ()),
        },
        Command::Search(options) => search(&options),
        Command::Export { data, out } => export(&data, &out),
        Command::Restore(options) => restore(&options),
        Command::Cert(CertCommand::Create { name, dir, days, algorithm }) => {
            create_certificate(&dir, &name, days, algorithm)
        }
        Command::Backup { data, out, keep } => backup(&data, &out, keep),
        Command::Policy(PolicyCommand::Next { data, issuers, remove_issuer, witnesses }) => {
            next_policy(&data, &issuers, &remove_issuer, &witnesses)
        }
        Command::Policy(PolicyCommand::Sign(options)) => sign(Change::Policy, &options),
        Command::Policy(PolicyCommand::Apply(options)) => apply(Change::Policy, &options),
        Command::Policy(PolicyCommand::OperatorKeys { data }) => print_operator_keys(&data),
        Command::Keys(KeysCommand::Make { algorithm, out }) => make_key(algorithm, &out),
        Command::Keys(KeysCommand::Next(options)) => next_keys(&options),
        Command::Keys(KeysCommand::Sign(options)) => sign(Change::Keys, &options),
        Command::Keys(KeysCommand::Apply(options)) => apply(Change::Keys, &options),
        Command::Override(OverrideCommand::Next { data, anchor, witnesses }) => {
            next_override(&data, anchor.as_deref(), &witnesses)
        }
        Command::Override(OverrideCommand::Sign(options)) => sign(Change::Override, &options),
        Command::Override(OverrideCommand::Apply(options)) => apply(Change::Override, &options),
        Command::Witness(WitnessCommand::Init { data, name, classical_witness_key }) => {
            init_witness(&data, &name, classical_witness_key)
        }
        Command::Witness(WitnessCommand::Serve(options)) => serve_witness(&options),
        Command::Witness(WitnessCommand::Evidence { data, log }) => {
            print_evidence(&data, log.as_deref())
        }
    };
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("scitt-server: {}\nWhat to do: {HELP}", printable(&error.to_string()));
            match error.downcast_ref().map(scitt_server::Error::kind) {
                Some(ErrorKind::EntriesLost) => ENTRIES_LOST.into(),
                Some(ErrorKind::Fork) => FORK.into(),
                _ => ExitCode::FAILURE,
            }
        }
    }
}

type Outcome = Result<(), Box<dyn std::error::Error>>;

/// Like `println!`, which panics when it cannot write.
macro_rules! say {
    ($($text:tt)*) => { print_line(format_args!($($text)*))? };
}

/// Prints a line on standard output. That nobody reads it any more, as after
/// `| head -n 1`, is no error: it changes nothing about what the command does.
fn print_line(line: std::fmt::Arguments<'_>) -> std::io::Result<()> {
    match writeln!(std::io::stdout(), "{line}") {
        Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => Ok(()),
        done => done,
    }
}

fn init(
    data: &Path,
    mut setup: Setup,
    operators: &[PathBuf],
    issuers: &Issuers,
    witnesses: &WitnessFile,
) -> Outcome {
    if let Some(text) = witnesses.read()? {
        setup = setup.witnesses(&text);
    }
    if witnesses.receipt_after_quorum == Some(true) {
        setup = setup.receipt_after_quorum();
    }
    for file in operators {
        setup = setup.operator(read_public_key(file)?);
    }
    for (name, key) in read_pairs(&issuers.issuer, read_public_key)? {
        setup = setup.issuer(&name, key);
    }
    for (name, key) in read_pairs(&issuers.classical_issuer, read_public_key)? {
        setup = setup.classical_issuer(&name, key);
    }
    for (name, root) in read_pairs(&issuers.issuer_root, read_root)? {
        setup = setup.issuer_root(&name, root);
    }
    for (name, root) in read_pairs(&issuers.classical_issuer_root, read_root)? {
        setup = setup.classical_issuer_root(&name, root);
    }
    for [name, prefix] in issuers.subject_prefix.as_chunks::<2>().0 {
        setup = setup.subject_prefix(name, prefix);
    }
    scitt_server::init(data, &setup)?;
    let service = Service::open(data)?;
    let data = data.display();
    warn(&service);
    if operators.is_empty() {
        eprintln!(
            "ONE OPERATOR KEY: if it is lost, nobody can change the policy or the keys of this log \
             any more. Keep a copy of it, or make the log with the key of one more operator \
             (--operator-key)."
        );
    }
    say!("log:         {}", service.name());
    say!("receipt key: {}", hex(&service.receipt_key().thumbprint()));
    say!("first entry: {}, by the clock of this machine", service.newest_time());
    say!(
        "If that time is wrong, remove {data} and the anchor file, and make the log again: no \
         time can be changed later."
    );
    say!("Give {data}/receipt-public-key.pem to those who check receipts,");
    say!("{data}/operator-public-key.pem too, to check which keys were withdrawn, and");
    say!("{data}/checkpoint-public-keys.txt to those who follow the log.");
    if service.receipt_keys().iter().any(ReceiptKey::is_classical) {
        say!(
            "Give {data}/receipt-public-key-classical.pem only to those whose programs do not know \
             ML-DSA."
        );
    }
    say!(
        "Move {data}/operator-key.pem off this machine and keep it. The service does not need it;\n\
         whoever has it can speak for the log."
    );
    let listen = listen_option(service.url());
    if is_http(&service) {
        eprintln!("PLAIN HTTP: {} is the address of this log for ever.", service.url());
        say!("Start the service with: scitt-server serve --data {data} --plain-http{listen}");
    } else {
        say!(
            "Start the service with its certificate and the key of that:\n\
             scitt-server serve --data {data} --tls-cert FILE --tls-key FILE{listen}\n\
             For a first try, scitt-server cert create makes both files and says their names."
        );
    }
    Ok(())
}

/// A log with all that belongs to it in one directory, and the service for it.
fn try_out(directory: &Path, port: u16) -> Outcome {
    let (log, tls) = (directory.join("log"), directory.join("tls"));
    let shown = directory.display();
    let there = match directory.read_dir() {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        files => {
            let names = files.and_then(|files| files.map(|file| Ok(file?.file_name())).collect());
            names.map_err(|error| format!("{shown}: {error}"))?
        }
    };
    if there.is_empty() {
        make_trial(directory, &log, port)?;
    } else if log.symlink_metadata().is_err() {
        let is_ours = |name: &OsString| name == "issuer.pem" || name == "issuer.pem.pub";
        let text = if there.iter().all(is_ours) {
            "try was interrupted when it made this directory. Remove it, and start again"
        } else {
            "the directory is not empty, and try did not make it. Take a new one"
        };
        return Err(format!("{shown}: {text}").into());
    }
    let (name, url) = {
        // As long as it is open, no other one runs with the certificates.
        let service = Service::open(&log)?;
        if !is_trial(service.name()) {
            let text = "has a log that is not one to try. Take a new directory";
            return Err(format!("{shown} {text}").into());
        }
        // New ones at each start, so that they are always good.
        if tls.symlink_metadata().is_ok() {
            std::fs::remove_dir_all(&tls).map_err(|error| format!("{}: {error}", tls.display()))?;
        }
        let names = ["localhost".to_owned()];
        scitt_server::make_certificate(&tls, &names, 397, MadeCertificates::Both)?;
        (service.name().to_owned(), service.url().to_owned())
    };

    let place = in_a_shell(directory);
    let next = format!(
        "
A LOG TO TRY, on this machine only. Its receipts are worth nothing to others.

  name of the log    {name}
  address            {url}
  files              {place}: keys, certificate, log. Delete it when you are done.

In a second terminal, in this directory, with scitt-client:

  1. Sign a file:
     echo hello > hello.txt
     scitt-client sign --key {place}/issuer.pem --issuer {TRIAL_ISSUER} \\
       --subject urn:example:hello --out hello.statement hello.txt

  2. Register it, and get a receipt:
     scitt-client register --text --url {url} --ca {place}/tls/ca.pem \\
       --service-key {place}/log/receipt-public-key.pem \\
       --out hello.receipt hello.statement

  3. Check both, without the service:
     scitt-client verify --text --statement hello.statement --file hello.txt \\
       --issuer-key {place}/issuer.pem.pub --receipt hello.receipt \\
       --service-key {place}/log/receipt-public-key.pem

Then change hello.txt and do 3 again.
A log for others, and scitt-client: https://scitt-server.com/docs/getting-started/
It runs until Ctrl-C. The same command starts it again."
    );
    let _ = NEXT.set(next);
    let port = url.rsplit(':').next().unwrap_or_default();
    let mut options = vec!["scitt-server".into(), "serve".into(), "--data".into(), log.into()];
    options.extend(["--listen".into(), OsString::from(format!("127.0.0.1:{port}"))]);
    for name in ["ml-dsa-", ""] {
        for (option, end) in [("--tls-cert", "cert.pem"), ("--tls-key", "key.pem")] {
            options.extend([option.into(), tls.join(format!("{name}{end}")).into()]);
        }
    }
    match Arguments::try_parse_from(options)?.command {
        Command::Serve(options) => serve(&options),
        _ => unreachable!("the command is serve"),
    }
}

/// Makes the directory of [`try_out`]. The log comes last.
fn make_trial(directory: &Path, log: &Path, port: u16) -> Outcome {
    let address = |port| SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    // Before the port is in the address of the log for ever.
    if let Err(error) = listen(address(port)) {
        let free = TcpListener::bind(address(0)).and_then(|listener| listener.local_addr());
        let free = free.map(|free| format!(". This one is free: --port {}", free.port()));
        return Err((error + &free.unwrap_or_default()).into());
    }
    let made = if directory.is_dir() {
        std::fs::set_permissions(directory, Permissions::from_mode(0o700))
    } else {
        DirBuilder::new().mode(0o700).create(directory)
    };
    made.map_err(|error| format!("{}: {error}", directory.display()))?;
    let key = scitt_server::make_key(&directory.join("issuer.pem"), KeyType::MlDsa65)?;
    let random = hex(&scitt::signer::random()?);
    // A UUID of version 4 (RFC 9562).
    let name = format!(
        "{TRIAL_NAME}{}-{}-4{}-a{}-{}",
        &random[..8],
        &random[8..12],
        &random[13..16],
        &random[17..20],
        &random[20..32]
    );
    let setup = Setup::new(&format!("https://localhost:{port}")).name(&name);
    scitt_server::init(log, &setup.issuer(TRIAL_ISSUER, key))?;
    Ok(())
}

/// Whether this is the name of a log that `try` made.
fn is_trial(name: &str) -> bool {
    name.get(..TRIAL_NAME.len()).is_some_and(|start| start.eq_ignore_ascii_case(TRIAL_NAME))
}

/// The option `--name`.
fn name_of_a_log(name: &str) -> Result<String, &'static str> {
    if is_trial(name) {
        return Err("this is the name of a log to try, which scitt-server try makes");
    }
    Ok(name.to_owned())
}

/// Keeps a log to try on this machine.
fn check_trial(options: &ServeOptions) -> Result<(), String> {
    let network = &options.network;
    let is_open = !network.listen.ip().is_loopback()
        || network.plain_http
        || network.insecure_plain_http_on_network
        || !options.connections.trusted_proxy.is_empty();
    if is_open {
        return Err("this is a log to try, and it is served on this machine only, with TLS and \
                    without a proxy. Make one for others with init"
            .to_owned());
    }
    Ok(())
}

/// The path as a word of a shell.
fn in_a_shell(path: &Path) -> String {
    let path = path.display().to_string();
    let is_plain = |c: char| c.is_ascii_alphanumeric() || "/._-".contains(c);
    if path.chars().all(is_plain) { path } else { format!("'{}'", path.replace('\'', "'\\''")) }
}

/// The option `--listen` for a service on this machine, if it has to be there.
fn listen_option(url: &str) -> String {
    let (scheme, rest) = url.split_once("://").unwrap_or_default();
    let authority = rest.split('/').next().unwrap_or_default();
    let usual = if scheme == "https" { ":443" } else { ":80" };
    let numbers = match authority.strip_prefix("localhost") {
        Some(port) => format!("127.0.0.1{port}"),
        None => authority.to_owned(),
    };
    let address: Option<SocketAddr> =
        numbers.parse().or_else(|_| format!("{numbers}{usual}").parse()).ok();
    match address {
        Some(address) if address.ip().is_loopback() && address.port() != 8443 => {
            format!(" --listen {address}")
        }
        _ => String::new(),
    }
}

/// True if the clients are told to come over plain HTTP.
fn is_http(service: &Service) -> bool {
    service.url().starts_with("http://")
}

fn create_certificate(
    directory: &Path,
    names: &[String],
    days: u16,
    algorithm: CertificateAlgorithm,
) -> Outcome {
    let end = scitt_server::make_certificate(directory, names, days, algorithm.into())?;
    let directory = directory.display();
    let is_ipv6 = names[0].parse::<Ipv6Addr>().is_ok();
    let host = if is_ipv6 { format!("[{}]", names[0]) } else { names[0].clone() };
    let classical = format!(" --tls-cert {directory}/cert.pem --tls-key {directory}/key.pem");
    let ml_dsa =
        format!(" --tls-cert {directory}/ml-dsa-cert.pem --tls-key {directory}/ml-dsa-key.pem");
    let (start, keys) = match algorithm {
        CertificateAlgorithm::Es256 => (classical, "key.pem"),
        CertificateAlgorithm::MlDsa65 => (ml_dsa, "ml-dsa-key.pem"),
        CertificateAlgorithm::Both => (ml_dsa + &classical, "key.pem and ml-dsa-key.pem"),
    };
    say!("Good until {end}, for {}.", names.join(", "));
    say!("Start:  scitt-server serve{start} ...");
    say!("Client: scitt-client ... --url https://{host}:8443 --ca {directory}/ca.pem");
    say!("Give ca.pem to the clients, and {keys} to nobody.");
    say!(
        "Renew:  before {end}, run this again with a new directory. Add its ca.pem to the file of\n\
         --ca of each client. Then copy the other new files over the old ones, and send the\n\
         service a SIGHUP."
    );
    say!(
        "{}",
        match algorithm {
            CertificateAlgorithm::Es256 =>
                "It is a classical certificate (ECDSA with P-256). The key exchange is post-quantum \
                 all the same (ML-KEM, FIPS 203).",
            CertificateAlgorithm::MlDsa65 =>
                "It is a post-quantum certificate (ML-DSA-65, FIPS 204). A client that has no \
                 ML-DSA in TLS cannot connect.",
            CertificateAlgorithm::Both =>
                "A client gets the post-quantum certificate (ML-DSA-65, FIPS 204) if it can check \
                 it, and the classical one (ECDSA with P-256) if not. ca.pem trusts both: only a \
                 client with --require-post-quantum-certificate keeps out somebody who can break \
                 ECDSA.",
        }
    );
    Ok(())
}

/// Reads pairs of a name and a file, and the file with `read`.
fn read_pairs<T>(
    pairs: &[String],
    read: impl Fn(&Path) -> Result<T, String>,
) -> Result<Vec<(String, T)>, String> {
    let read = |[name, file]: &[String; 2]| Ok((name.clone(), read(Path::new(file))?));
    pairs.as_chunks::<2>().0.iter().map(read).collect()
}

fn read_public_key(file: &Path) -> Result<PublicKey, String> {
    let pem =
        std::fs::read_to_string(file).map_err(|error| Error::file(file)(error).to_string())?;
    PublicKey::from_pem(&pem).map_err(|error| format!("{}: {error}", file.display()))
}

/// Reads the one certificate in a PEM file.
fn read_root(file: &Path) -> Result<TrustAnchor, String> {
    let of_file = |error: String| format!("{}: {error}", file.display());
    let pem =
        std::fs::read_to_string(file).map_err(|error| Error::file(file)(error).to_string())?;
    let found = certificate::read_pem(&pem).map_err(|error| of_file(error.to_string()))?;
    let [der] = found.as_slice() else {
        return Err(of_file("there is more than one certificate in it".to_owned()));
    };
    TrustAnchor::from_der(der).map_err(|error| of_file(error.to_string()))
}

fn read(path: &Path) -> Result<Vec<u8>, String> {
    std::fs::read(path).map_err(|error| Error::file(path)(error).to_string())
}

fn next_policy(
    data: &Path,
    issuers: &Issuers,
    remove: &[String],
    witnesses: &WitnessFile,
) -> Outcome {
    let mut changes = PolicyChanges::default();
    if let Some(text) = witnesses.read()? {
        changes = changes.witnesses(&text);
    }
    if let Some(waits) = witnesses.receipt_after_quorum {
        changes = changes.receipt_after_quorum(waits);
    }
    for name in remove {
        changes = changes.without_issuer(name);
    }
    for (name, key) in read_pairs(&issuers.issuer, read_public_key)? {
        changes = changes.issuer(&name, key);
    }
    for (name, key) in read_pairs(&issuers.classical_issuer, read_public_key)? {
        changes = changes.classical_issuer(&name, key);
    }
    for (name, root) in read_pairs(&issuers.issuer_root, read_root)? {
        changes = changes.issuer_root(&name, root);
    }
    for (name, root) in read_pairs(&issuers.classical_issuer_root, read_root)? {
        changes = changes.classical_issuer_root(&name, root);
    }
    for [name, prefix] in issuers.subject_prefix.as_chunks::<2>().0 {
        changes = changes.subject_prefix(name, prefix);
    }
    let json = scitt_server::next_policy(data, &changes)?;
    let classical = scitt_server::classical_issuers(json.as_bytes())?;
    warn_about_classical(classical.iter().map(String::as_str));
    say!("{json}");
    Ok(())
}

fn print_operator_keys(data: &Path) -> Outcome {
    let keys = scitt_server::operator_keys(data)?;
    let pem: String = keys.iter().map(PublicKey::to_pem).collect();
    say!("{}", pem.trim_end());
    Ok(())
}

fn make_key(algorithm: NewKeyAlgorithm, out: &Path) -> Outcome {
    let (key_type, what) = match algorithm {
        NewKeyAlgorithm::MlDsa65 => (KeyType::MlDsa65, "post-quantum, ML-DSA (FIPS 204)"),
        NewKeyAlgorithm::MlDsa87 => (KeyType::MlDsa87, "post-quantum, ML-DSA (FIPS 204)"),
        NewKeyAlgorithm::Es256 => {
            (KeyType::P256, "CLASSICAL: for receipts for clients that do not know ML-DSA")
        }
        NewKeyAlgorithm::Ed25519 => {
            (KeyType::Ed25519, "CLASSICAL: for checkpoints for readers that do not know ML-DSA-44")
        }
    };
    let key = scitt_server::make_key(out, key_type)?;
    say!("key:     {}, {what}", hex(&key.thumbprint()));
    say!("private: {}", out.display());
    say!("public:  {}.pub", out.display());
    Ok(())
}

fn next_keys(options: &NextKeys) -> Outcome {
    let mut changes = KeyChanges::default();
    for file in &options.add {
        changes = changes.receipt_key(read_public_key(file)?);
    }
    for file in &options.classical_receipt_key {
        changes = changes.classical_receipt_key(read_public_key(file)?);
    }
    for id in &options.retire {
        changes = changes.retire(id);
    }
    for [id, at, reason] in options.withdraw.as_chunks::<3>().0 {
        let at = at.parse().map_err(|_| format!("{at}: not a number of seconds since 1970"))?;
        changes = changes.withdraw(id, at, reason);
    }
    if let Some(file) = &options.classical_checkpoint_key {
        changes = changes.classical_checkpoint_key(read_public_key(file)?);
    }
    if options.no_classical_checkpoint_key {
        changes = changes.without_classical_checkpoint_key();
    }
    let draft = scitt_server::next_keys(&options.data, &changes)?;
    warn_about_keys(draft.receipt_keys());
    if let Some(key) = draft.dropped_checkpoint_key() {
        warn_about_dropped(key);
    }
    say!("{}", draft.json());
    Ok(())
}

fn next_override(data: &Path, anchor: Option<&Path>, witnesses: &WitnessConnection) -> Outcome {
    let service = Service::open_with_anchor(data, anchor)?.witness_access(&witnesses.access())?;
    warn_about_witnesses(&service);
    service.ask_witnesses()?;
    let json = service.next_override()?;
    eprintln!("The log is not confirmed: {}.", service.read_only().unwrap_or_default());
    eprintln!("Go on only if you are sure that it never had more entries than now.");
    say!("{json}");
    Ok(())
}

/// Text from somewhere else, with everything that is not plain written out, so
/// that it cannot control the terminal.
fn printable(text: &str) -> String {
    let plain = |c| matches!(c, '\n' | '"' | '\'' | '\\');
    text.chars().fold(String::new(), |mut out, c| {
        if plain(c) {
            out.push(c);
        } else {
            out.extend(c.escape_debug());
        }
        out
    })
}

fn sign(change: Change, options: &SignOptions) -> Outcome {
    let read_private = |file: &Path| scitt_server::read_private_key(file).map_err(Into::into);
    let key = options.key.open(read_private, |file| read_public_key(file).map_err(Into::into));
    let key = key.map_err(|error: Box<dyn std::error::Error>| error)?;
    let signed = scitt_server::sign_change(change, &read(&options.json)?, &key)?;
    let place = |error| format!("{}: {error}", options.out.display());
    let mut file = File::create_new(&options.out).map_err(place)?;
    file.write_all(signed.statement()).and_then(|()| file.sync_all()).map_err(place)?;
    say!("{}", printable(signed.summary()));
    say!("signed: {}", options.out.display());
    Ok(())
}

fn apply(change: Change, options: &ApplyOptions) -> Outcome {
    let statement = read(&options.statement)?;
    let anchor = options.anchor.as_deref();
    let access = options.witnesses.access();
    if options.witnesses.allow_classical_tls_to_witnesses {
        eprintln!("CLASSICAL TLS TO WITNESSES ALLOWED: they are asked without ML-KEM too.");
    }
    if options.witnesses.allow_http_to_witnesses {
        eprintln!("HTTP TO WITNESSES ALLOWED: those on this machine are asked without TLS too.");
    }
    let apply = if options.allow_wrong_times {
        scitt_server::apply_with_wrong_times
    } else {
        scitt_server::apply
    };
    let applied = apply(&options.data, anchor, &access, change, &statement)?;
    warn_about_classical(applied.classical_issuers());
    say!("in the log as entry {}, and in force from the next one on", applied.entry());
    if change == Change::Keys {
        warn_about_keys(applied.receipt_keys());
        if let Some((key, signed)) = applied.dropped_checkpoint_key() {
            warn_about_dropped(key);
            if !signed {
                eprintln!(
                    "Its private key is not there, so it did not sign the checkpoint of this \
                     change: readers who know the log only by that key see no checkpoint of the \
                     change."
                );
            }
        }
        say!("The service signs with these keys from its next start on.");
        say!("When it runs, delete the private keys that are no longer active.");
    }
    Ok(())
}

fn backup(data: &Path, out: &Path, keep: Option<NonZeroUsize>) -> Outcome {
    let done = match keep {
        None => scitt_server::backup(data, out).map(|()| None)?,
        Some(keep) => Some(scitt_server::backup_and_keep(data, out, keep)?),
    };
    let made = done.as_ref().map_or(out, |done| done.made());
    say!("copied to {}; the private keys are not in the copy", made.display());
    let Some(done) = done else { return Ok(()) };
    for old in done.deleted() {
        say!("deleted {}", old.display());
    }
    for left in done.left() {
        eprintln!(
            "LEFT ALONE: {} was not made with --keep, has other files too, cannot be read, or has \
             entries that the new copy does not have. Look at it, and delete it yourself if you do not need it.",
            left.display()
        );
    }
    Ok(())
}

fn warn_about_classical<'a>(issuers: impl Iterator<Item = &'a str>) {
    for name in issuers {
        eprintln!(
            "CLASSICAL ISSUER: the policy lets {} sign without ML-DSA.",
            printable(&format!("{name:?}"))
        );
    }
}

fn warn_about_keys(keys: &[ReceiptKey]) {
    for key in keys {
        let id = hex(&key.key().thumbprint());
        match key.state() {
            KeyState::Active if key.is_classical() => eprintln!(
                "CLASSICAL RECEIPT KEY: {id} signs without ML-DSA. It is for clients that do not \
                 know ML-DSA, and signs only if one asks for it (?alg={}).",
                key.algorithm().number()
            ),
            KeyState::Withdrawn { at, reason } => eprintln!(
                "WITHDRAWN RECEIPT KEY: {id}, in doubt since {at} (seconds since 1970): {}",
                printable(&format!("{reason:?}"))
            ),
            _ => {}
        }
    }
}

fn warn_about_dropped(key: &KeyLine) {
    eprintln!(
        "CHECKPOINT KEY DROPPED: {}, Ed25519, signs no checkpoint after that of this change. \
         Whoever knows the log by that key alone, such as a witness, sees another log.",
        hex(&key.key().thumbprint())
    );
}

fn warn_about_witnesses(service: &Service) {
    for warning in service.witness_warnings() {
        eprintln!("{}", printable(warning));
    }
}

fn warn(service: &Service) {
    warn_about_classical(service.classical_issuers());
    warn_about_keys(service.receipt_keys());
    warn_about_witnesses(service);
    if service.anchor_is_beside_log() {
        eprintln!(
            "The anchor file is on the same file system as the log. If a snapshot of it is \
             restored, nothing shows that the log is older: keep the file elsewhere (--anchor)."
        );
    }
}

fn listen(address: SocketAddr) -> Result<TcpListener, String> {
    TcpListener::bind(address).map_err(|error| format!("{address}: {error}"))
}

/// Refuses a network without protection that nobody asked for, and warns about
/// one that somebody did ask for. Returns the files for TLS.
fn check_network(network: &Doors) -> Result<Option<Tls>, String> {
    let address = network.listen;
    if network.tls_cert.len() != network.tls_key.len() {
        return Err("each --tls-cert needs its --tls-key, in the same order".to_owned());
    }
    let mut pairs = network.tls_cert.iter().zip(&network.tls_key);
    let tls = pairs.next().map(|(cert, key)| Tls::new(cert, key));
    let tls = tls.map(|tls| pairs.fold(tls, |tls, (cert, key)| tls.and(cert, key)));
    let tls = if network.allow_classical_tls { tls.map(Tls::allow_classical) } else { tls };
    if tls.is_none() {
        let is_loopback = address.ip().is_loopback();
        if !(network.plain_http || network.insecure_plain_http_on_network) {
            let proxy = if is_loopback { FOR_A_PROXY_HERE } else { FOR_A_PROXY_ELSEWHERE };
            return Err(format!("{NO_CERTIFICATE}{proxy}"));
        }
        if network.plain_http && !is_loopback {
            let text = "is not a loopback address, and --plain-http is for a proxy on this \
                machine. Use TLS (--tls-cert, --tls-key), or accept that anybody on the way can \
                read and change everything, with --insecure-plain-http-on-network";
            return Err(format!("{address} {text}"));
        }
        if !is_loopback {
            eprintln!(
                "INSECURE: plain HTTP on {address}: anybody on the way can change everything."
            );
        }
        eprintln!(
            "Plain HTTP: a proxy in front of the service has to require a post-quantum key \
             exchange (TLS 1.3 with ML-KEM). The service cannot see whether it does. While it is \
             down, any program on this machine can take its port."
        );
    }
    if network.allow_classical_tls {
        eprintln!(
            "CLASSICAL TLS ALLOWED: clients without a post-quantum key exchange are let in. \
             Their traffic can be recorded now and read later."
        );
    }
    Ok(tls)
}

/// Opens the ports, and runs `serve` on them. [`say_ready`] says where it listens: a
/// certificate that cannot be read ends the start before.
fn run(
    network: &Doors,
    tls: Option<Tls>,
    serve: impl FnOnce(TcpListener, scitt_server::Options) -> Result<(), scitt_server::Error>,
) -> Outcome {
    let mut more = scitt_server::Options::default()
        .max_connections(network.max_connections)
        .max_waiting(network.max_waiting)
        .ready(say_ready);
    if network.plain_http {
        more = more.plain_http();
    }
    if network.insecure_plain_http_on_network {
        more = more.insecure_plain_http_on_network();
    }
    let scheme = if tls.is_some() { "https" } else { "http" };
    if let Some(tls) = tls {
        more = more.tls(tls);
    }
    if let Some(address) = network.metrics {
        if !address.ip().is_loopback() {
            return Err(format!("{address}: metrics are served on a loopback address only").into());
        }
        let listener = listen(address)?;
        say!("metrics on {}", listener.local_addr()?);
        more = more.metrics(listener);
    }
    let listener = listen(network.listen)?;
    let _ = LISTENING.set(format!("listening on {}, {scheme}", listener.local_addr()?));
    Ok(serve(listener, more)?)
}

/// The limit for all, and those for some.
type Split<'a> = (Limit, Vec<(&'a str, Limit)>);

/// Nobody can have two limits.
fn split<'a>(option: &str, limits: &'a [LimitOf], usual: NonZeroU32) -> Result<Split<'a>, String> {
    let mut seen = HashSet::new();
    let (mut all, mut some) = (Limit(Some(usual)), Vec::new());
    for LimitOf { whom, limit } in limits {
        if !seen.insert(whom) {
            let whom = whom.as_deref().unwrap_or("all");
            return Err(format!("{option}: there are two limits for {}", printable(whom)));
        }
        match whom {
            Some(whom) => some.push((whom.as_str(), *limit)),
            None => all = *limit,
        }
    }
    Ok((all, some))
}

impl Connections {
    /// Puts them into `limits`, and says which limit holds. Warns if there may be
    /// a proxy that nobody named, and it matters.
    fn add_to(
        &self,
        mut limits: ClientLimits,
        has_rates: bool,
    ) -> Result<ClientLimits, std::io::Error> {
        if let Some(limit) = self.connections_per_address {
            limits = limits.connections_per_address(limit.0);
        }
        for proxies in &self.trusted_proxy {
            limits = limits.trusted_proxy(*proxies);
        }
        let options = scitt_server::Options::default().client_limits(limits.clone());
        let number = Limit(options.connections_per_address());
        say!("limit:       {number} connections of one address at a time");
        if (has_rates || number.0.is_some()) && self.trusted_proxy.is_empty() {
            eprintln!(
                "CLIENT LIMITS: no proxy is named with --trusted-proxy. If there is one, its \
                 clients are not told apart: on this machine, none of them is limited by its \
                 address, and elsewhere they all share one limit."
            );
        }
        Ok(limits)
    }
}

/// Reads the limits for the clients of a log, and says which they are. Warns about
/// those that have no effect.
fn client_limits(
    options: &ServeOptions,
    service: &Service,
) -> Result<ClientLimits, Box<dyn std::error::Error>> {
    let Limits { requests_per_minute, entries_per_minute } = &options.limits;
    let option = "--requests-per-minute";
    let (requests, networks) =
        split(option, requests_per_minute, ClientLimits::REQUESTS_PER_MINUTE)?;
    let (entries, issuers) =
        split("--entries-per-minute", entries_per_minute, ClientLimits::ENTRIES_PER_MINUTE)?;
    let mut limits =
        ClientLimits::default().requests_per_minute(requests.0).entries_per_minute(entries.0);
    say!("limit:       {requests} requests a minute from one address");
    say!("limit:       {entries} new entries a minute of one issuer");
    for (text, limit) in &networks {
        let wrong = |error| format!("{option} {}: {error}", printable(text));
        let network: Network = text.parse().map_err(wrong)?;
        limits = limits.requests_per_minute_from(network, limit.0).map_err(wrong)?;
        // That of a proxy holds for requests without the address of a client.
        let proxies = &options.connections.trusted_proxy;
        if network.is_loopback() && !proxies.iter().any(Network::is_loopback) {
            eprintln!("NO EFFECT: {option} {network}: programs on this machine have no limit.");
        }
        say!("limit:       {limit} requests a minute from each address of {network}");
    }
    for (name, limit) in issuers {
        let name_shown = printable(name);
        if !service.has_issuer(name) {
            eprintln!("NO EFFECT: --entries-per-minute: the policy has no issuer {name_shown}.");
        }
        limits = limits.entries_per_minute_of(name, limit.0);
        say!("limit:       {limit} new entries a minute of {name_shown}");
    }
    let has_rates = requests.0.is_some() || networks.iter().any(|(_, limit)| limit.0.is_some());
    Ok(options.connections.add_to(limits, has_rates)?)
}

fn serve(options: &ServeOptions) -> Outcome {
    let tls = check_network(&options.network)?;
    let access = (options.witnesses.access())
        .interval(Duration::from_secs(options.witness_interval.into()))
        .quorum_limit(Duration::from_secs(options.quorum_warning.into()));
    let open = if options.check_all { Service::open_checked } else { Service::open_with_anchor };
    let service = open(&options.data, options.anchor.as_deref())?.witness_access(&access)?;
    let is_trial = is_trial(service.name());
    if is_trial {
        check_trial(options)?;
        // Nobody relies on its times, and it can rest for a long time.
        service.confirm_clock()?;
        service.allow_wrong_times()?;
    }
    let is_behind = !is_trial && options.allow_wrong_times && service.allow_wrong_times()?;
    if options.allow_wrong_times && !is_trial && !is_behind {
        eprintln!(
            "NOT NEEDED: --allow-wrong-times: no entry is an hour ahead of the clock. Leave it \
             out: with it, the log goes on when the clock is wrong."
        );
    }
    if options.confirm_clock && !is_trial {
        let (time, is_needed) = service.confirm_clock()?;
        if !options.allow_wrong_times && service.clock_behind()? > 3600 {
            eprintln!(
                "NO EFFECT: --confirm-clock: the newest entry of the log is ahead of the clock. The \
                 line with CLOCK says what helps."
            );
        } else if is_needed {
            eprintln!(
                "CLOCK CONFIRMED: {time} is taken for the right time, however long the log was \
                 silent. Leave --confirm-clock out at the next start."
            );
        } else {
            eprintln!(
                "NOT NEEDED: --confirm-clock: the log takes the time {time} without it. Leave it \
                 out: with it, every start takes the clock for right, also a wrong one."
            );
        }
    }
    if let Some(why) = service.read_only().filter(|_| !service.waits_for_witnesses()) {
        eprintln!("READ-ONLY: {why}. {}", service.what_read_only_means());
    }
    warn(&service);
    if tls.is_some() && is_http(&service) {
        eprintln!(
            "WRONG ADDRESS: this log was made with the address {}, which is in its answers. Clients \
             that come over TLS refuse it. Start with --plain-http, or make a new log with an \
             https URL.",
            service.url()
        );
    }
    if let Some(warning) = service.clock_warning()? {
        eprintln!("{warning}");
    }
    let service = service.min_free_disk(u64::from(options.min_free_disk) << 20);
    say!("log:         {}, {} entries", service.name(), service.size()?);
    match service.unchecked() {
        0 => say!("checked:     every entry"),
        older => {
            say!("checked:     all but the oldest {older} entries, which follow while it runs");
        }
    }
    say!("receipt key: {}", hex(&service.receipt_key().thumbprint()));
    let limits = client_limits(options, &service)?;
    run(&options.network, tls, |listener, more| {
        scitt_server::serve(service, listener, more.client_limits(limits))
    })
}

fn init_witness(data: &Path, name: &str, with_classical: bool) -> Outcome {
    let keys = witness::init(data, name, with_classical)?;
    if with_classical {
        eprintln!(
            "CLASSICAL WITNESS KEY: this witness signs with Ed25519 too. Whoever trusts that key \
             trusts a classical signature."
        );
    }
    let data = data.display();
    for key in keys {
        say!("key: {key}");
    }
    say!(
        "Give {data}/witness-public-keys.txt to the logs and to those who check their checkpoints."
    );
    say!("Never start this witness from a backup of {data}: make a new one, with another name.");
    say!(
        "Start it with:\n\
         scitt-server witness serve --data {data} --logs FILE --tls-cert cert.pem --tls-key key.pem"
    );
    Ok(())
}

fn serve_witness(options: &WitnessServeOptions) -> Outcome {
    let tls = check_network(&options.network)?;
    let mut more = WitnessOptions::default();
    if options.confirm_clock {
        more = more.confirm_clock();
    }
    if let Some(file) = &options.asked.ca {
        more = more.authorities(file);
    }
    if options.asked.allow_classical_tls_to_logs {
        more = more.allow_classical_tls();
    }
    if options.asked.require_post_quantum_certificate_of_logs {
        more = more.require_post_quantum_certificate();
    }
    if options.asked.allow_http_to_logs {
        more = more.allow_http();
    }
    let witness = Witness::open(&options.data, &options.logs, &more)?;
    for warning in witness.warnings() {
        eprintln!("{}", printable(warning));
    }
    for key in witness.keys() {
        say!("key: {key}");
    }
    for (origin, size) in witness.logs()? {
        let origin = printable(origin);
        match size {
            Some(size) => say!("log: {origin}, last signed with {size} entries"),
            None => say!("log: {origin}, not signed yet"),
        }
    }
    let limits = options.connections.add_to(ClientLimits::default(), false)?;
    run(&options.network, tls, |listener, more| {
        scitt_server::serve_witness(witness, listener, more.client_limits(limits))
    })
}

fn print_evidence(data: &Path, log: Option<&str>) -> Outcome {
    let mut is_empty = true;
    for found in witness::evidence(data)? {
        if log.is_some_and(|log| log != found.origin) {
            continue;
        }
        is_empty = false;
        let origin = printable(&found.origin);
        match found.kind {
            EvidenceKind::Fork => say!(
                "FORK: {origin} signed these two checkpoints of one size with different roots. It\n\
                 showed two versions of itself. The first is the one that this witness signed."
            ),
            EvidenceKind::OldCopy => say!(
                "OLD COPY: this witness signed the first of these checkpoints of {origin}, and its\n\
                 state has only the one after it, or none. This says nothing against the log."
            ),
            _ => say!(
                "NO PROOF: {origin} signed this checkpoint, and it came with a wrong proof. Anybody\n\
                 can send a good checkpoint so. Ask the log for a right proof."
            ),
        }
        for note in found.notes {
            say!("\n{}", printable(&note));
        }
    }
    if is_empty {
        say!("nothing is kept");
    }
    Ok(())
}

fn read_all(files: &[PathBuf]) -> Result<Vec<Vec<u8>>, String> {
    files.iter().map(|path| read(path)).collect()
}

fn public_log(from: &str, trust: &Trust) -> Result<PublicLog, Box<dyn std::error::Error>> {
    let mut log = PublicLog::new(from);
    if let Some(file) = &trust.checkpoint_key {
        let lines = String::from_utf8(read(file)?);
        let log_with_key = log.checkpoint_keys(&lines?);
        log = log_with_key.map_err(|error| format!("{}: {error}", file.display()))?;
    }
    if let Some(file) = &trust.ca {
        log = log.authorities(file);
    }
    if trust.allow_classical_tls_to_log {
        log = log.allow_classical_tls();
    }
    if trust.require_post_quantum_certificate_of_log {
        log = log.require_post_quantum_certificate();
    }
    if trust.allow_http_to_log {
        // With https and with a directory the option changes nothing.
        if from.get(..5).is_some_and(|start| start.eq_ignore_ascii_case("http:")) {
            eprintln!(
                "PLAIN HTTP TO A LOG: while the log is down, any program on this machine can take \
                 its port and answer in its place (--allow-http-to-log)."
            );
        }
        log = log.allow_http();
    }
    Ok(log)
}

fn warn_about_key(log: &PublicLog) {
    if !log.has_key() {
        eprintln!(
            "NO CHECKPOINT KEY: the key comes from the log itself. That shows only that the log \
             agrees with itself: whoever answers in its place can show another log. Give the \
             operator's file checkpoint-public-keys.txt (--checkpoint-key)."
        );
    }
}

/// Returns whether there were entries to report.
fn follow(options: &FollowOptions) -> Result<bool, Box<dyn std::error::Error>> {
    let log = public_log(&options.from.from, &options.from.trust)?;
    let watch =
        options.watch_issuer.iter().fold(Watch::default(), |watch, name| watch.issuer(name));
    let watch = options.watch_subject.iter().fold(watch, |watch, subject| watch.subject(subject));
    let mut out = std::io::stdout().lock();
    let done = scitt_server::follow(&log, &options.data, &watch, |found| {
        // An error here is one: the line would be lost.
        writeln!(out, "{}", line_of(found))?;
        out.flush()
    })?;
    eprintln!("the copy has {} entries, {} of them new", done.size(), done.size() - done.before());
    if is_trial(&scitt_server::name_of(&options.data)?) {
        eprintln!("{IS_TRIAL}");
    }
    if !done.key_is_given() {
        warn_about_key(&log);
    }
    Ok(done.reported() != 0)
}

fn search(options: &SearchOptions) -> Outcome {
    let mut filter = Filter::default();
    if let Some(name) = &options.issuer {
        filter = filter.issuer(name);
    }
    if let Some(subject) = &options.subject {
        filter = filter.subject(subject);
    }
    if let Some(id) = &options.entry {
        filter = filter.id(read_id(id).ok_or("--entry: an identifier is 64 hexadecimal digits")?);
    }
    let digests = match (&options.digest, &options.file) {
        (Some(GivenDigest(digest)), _) => vec![digest.clone()],
        (None, Some(file)) => digests_of(file)?,
        (None, None) => Vec::new(),
    };
    // A statement has one digest, so no entry is found twice.
    let (last, others) = match digests.split_last() {
        None => (filter, Vec::new()),
        Some((last, others)) => {
            let others = others.iter().map(|digest| filter.clone().digest(digest)).collect();
            (filter.digest(last), others)
        }
    };
    let search = |filter: &Filter| {
        scitt_server::search(&options.data, filter, |found| {
            print_line(format_args!("{}", line_of(found)))
        })
    };
    for filter in &others {
        search(filter)?;
    }
    let copy = search(&last)?;
    eprintln!(
        "searched {} entries, up to the checkpoint of {} (seconds since 1970). What came later is \
         not in the copy",
        copy.size(),
        copy.time()
    );
    Ok(())
}

/// The digests of a file under every hash that a statement can have.
fn digests_of(path: &Path) -> Result<Vec<Vec<u8>>, String> {
    let failed = |error: std::io::Error| format!("{}: {error}", path.display());
    let mut file = File::open(path).map_err(failed)?;
    let hashes = [HashAlgorithm::Sha256, HashAlgorithm::Sha384, HashAlgorithm::Sha512];
    let mut running = hashes.map(HashAlgorithm::hasher);
    let mut buffer = vec![0; 65_536];
    loop {
        match file.read(&mut buffer) {
            Ok(0) => return Ok(running.map(Hasher::finish).into()),
            Ok(len) => {
                for hasher in &mut running {
                    hasher.update(&buffer[..len]);
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => return Err(failed(error)),
        }
    }
}

fn read_id(text: &str) -> Option<[u8; 32]> {
    read_hex(text)?.try_into().ok()
}

fn read_hex(text: &str) -> Option<Vec<u8>> {
    let (digits, []) = text.as_bytes().as_chunks::<2>() else { return None };
    let byte = |digits: &[u8; 2]| {
        let digit = |digit: u8| char::from(digit).to_digit(16);
        u8::try_from(digit(digits[0])? * 16 + digit(digits[1])?).ok()
    };
    digits.iter().map(byte).collect()
}

/// An entry as one line of JSON.
fn line_of(found: &Found) -> String {
    let line = serde_json::json!({
        "number": found.number,
        "entry": hex(&found.id),
        "time": found.time,
        "issuer": found.issuer,
        "subject": found.subject,
    });
    // JSON lets characters through that change how a terminal shows a line.
    line.to_string().chars().fold(String::new(), |mut out, c| {
        if (c.is_ascii() && !c.is_ascii_control()) || c.escape_debug().len() == 1 {
            out.push(c);
        } else {
            let mut units = [0; 2];
            for unit in c.encode_utf16(&mut units) {
                // Writing to a string does not fail.
                let _ = write!(out, "\\u{unit:04x}");
            }
        }
        out
    })
}

fn export(data: &Path, out: &Path) -> Outcome {
    let size = scitt_server::export(data, out)?;
    say!(
        "{} has {size} entries. It holds nothing secret: any web server can serve it",
        out.display()
    );
    if is_trial(&scitt_server::name_of(data)?) {
        say!("{IS_TRIAL}");
    }
    Ok(())
}

fn restore(options: &RestoreOptions) -> Outcome {
    let log = public_log(&options.from.from, &options.from.trust)?;
    if options.url.is_some() {
        warn_about_key(&log);
    }
    let known = read_all(&options.checkpoint)?;
    let (url, anchor) = (options.url.as_deref(), options.anchor.as_deref());
    let done = scitt_server::restore(&options.data, &log, url, anchor, &known)?;
    say!("the log has {} entries, {} of them restored", done.size(), done.size() - done.before());
    if done.is_known_to_anchor() {
        say!("The anchor file ends with the same state: the log can go on.");
    } else {
        eprintln!(
            "NOT CONFIRMED: no anchor file ends with this state, so somebody can hold a newer one. \
             The service starts read-only. Ask the witnesses and followers of the log for their \
             newest checkpoint before you let it go on (scitt-server override)."
        );
    }
    Ok(())
}

fn verify(data: Option<&Path>, from: &VerifyFrom, checkpoints: &[PathBuf]) -> Outcome {
    let known = read_all(checkpoints)?;
    let verified = match (data, &from.from) {
        (Some(data), _) => scitt_server::verify(data, &known)?,
        (None, from_log) => {
            let log = public_log(from_log.as_deref().unwrap_or_default(), &from.trust)?;
            warn_about_key(&log);
            scitt_server::verify_public(&log, &known)?
        }
    };
    say!("ok: {}, {} entries", verified.name(), verified.size());
    if is_trial(verified.name()) {
        say!("{IS_TRIAL}");
    }
    say!("checkpoints: {}, all signed by the log", verified.checkpoints());
    if let Some(newest) = verified.newest() {
        say!(
            "newest checkpoint: {} (seconds since 1970). What came later is not checked",
            newest.time
        );
        for (name, time) in &newest.witnesses {
            say!("witness: {} signed it at {time}", printable(name));
        }
        match newest.has_quorum {
            Some(true) => say!("quorum: the witnesses that the policy asks for have signed it"),
            Some(false) => say!(
                "NO QUORUM: the witnesses that the policy asks for have not all signed it. They \
                 sign after the log: try again in a minute"
            ),
            None => say!("quorum: the policy asks for none"),
        }
    }
    if let Some((first, entries)) = verified.ahead_of_clock() {
        say!(
            "TIMES: {entries} entries from number {first} on are more than an hour ahead of the \
             clock of this machine. One of the two is wrong"
        );
    }
    let mut all = true;
    for (issuer, entries) in verified.classical() {
        all = false;
        let issuer = printable(&format!("{issuer:?}"));
        say!("CLASSICAL: {entries} entries of {issuer} are signed without ML-DSA");
    }
    if all {
        say!("signatures: post-quantum, every statement is signed with ML-DSA (FIPS 204)");
    }
    say!("root: {}", hex(verified.root()));
    if known.is_empty() {
        say!(
            "Every entry follows the policy and is in the tree. This does not show that others\n\
             saw the same log: compare it with a checkpoint that somebody kept (--checkpoint)."
        );
    } else {
        say!("The log continues each of the {} checkpoints given.", known.len());
    }
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut text, byte| {
        // Writing to a string does not fail.
        let _ = write!(text, "{byte:02x}");
        text
    })
}
