//! Configuration, 5-persona domain routing, seat prefixing, and topic filtering
//! for `catmos bridge`.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::{Path, PathBuf};
use std::str::FromStr;

/// The five persistent `swan.place` bird personas hosted by `catmos bridge`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PersonaKind {
    /// Apple / iOS / macOS (`wren.swan.place`).
    Wren,
    /// Rust / MLS / Partridge / Infra (`corvid.swan.place`).
    Corvid,
    /// Android / Web (`pipit.swan.place`).
    Pipit,
    /// QA / Review / Verifier / Intel (`kestrel.swan.place`).
    Kestrel,
    /// Ops / Questions / Summaries / Room Index / Bridge Authority (`ctl.swan.place`).
    Ctl,
}

impl PersonaKind {
    /// All five personas in canonical order.
    pub const ALL: [PersonaKind; 5] = [
        PersonaKind::Wren,
        PersonaKind::Corvid,
        PersonaKind::Pipit,
        PersonaKind::Kestrel,
        PersonaKind::Ctl,
    ];

    /// Lowercase wire/config identifier (`"wren"`, `"corvid"`, `"pipit"`, `"kestrel"`, `"ctl"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            PersonaKind::Wren => "wren",
            PersonaKind::Corvid => "corvid",
            PersonaKind::Pipit => "pipit",
            PersonaKind::Kestrel => "kestrel",
            PersonaKind::Ctl => "ctl",
        }
    }

    /// Default `catmos --profile <name>` profile identifier.
    pub const fn default_profile(self) -> &'static str {
        self.as_str()
    }

    /// Default production handle on `swan.place`.
    pub const fn default_handle(self) -> &'static str {
        match self {
            PersonaKind::Wren => "wren.swan.place",
            PersonaKind::Corvid => "corvid.swan.place",
            PersonaKind::Pipit => "pipit.swan.place",
            PersonaKind::Kestrel => "kestrel.swan.place",
            PersonaKind::Ctl => "ctl.swan.place",
        }
    }

    /// Returns `true` for the four domain bird seats (`wren`, `corvid`, `pipit`, `kestrel`).
    pub const fn is_bird_seat(self) -> bool {
        matches!(
            self,
            PersonaKind::Wren | PersonaKind::Corvid | PersonaKind::Pipit | PersonaKind::Kestrel
        )
    }

    /// Parse a persona name (case-insensitive; ignores a leading `@`).
    pub fn parse(raw: &str) -> Option<Self> {
        let cleaned = raw.trim().trim_start_matches('@').to_ascii_lowercase();
        match cleaned.as_str() {
            "wren" | "wren.swan.place" => Some(PersonaKind::Wren),
            "corvid" | "corvid.swan.place" => Some(PersonaKind::Corvid),
            "pipit" | "pipit.swan.place" => Some(PersonaKind::Pipit),
            "kestrel" | "kestrel.swan.place" => Some(PersonaKind::Kestrel),
            "ctl" | "ctl.swan.place" => Some(PersonaKind::Ctl),
            _ => None,
        }
    }
}

impl fmt::Display for PersonaKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for PersonaKind {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        PersonaKind::parse(s).ok_or_else(|| anyhow::anyhow!("unknown bridge persona: {s:?}"))
    }
}

/// Configuration for a single hosted persona profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersonaConfig {
    pub kind: PersonaKind,
    /// Local `catmos --profile <name>` profile identifier.
    pub profile: String,
    /// ATProto handle (e.g. `wren.swan.place`).
    pub handle: String,
    /// Optional known DID (`did:plc:...`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub did: Option<String>,
}

impl PersonaConfig {
    pub fn default_for(kind: PersonaKind) -> Self {
        Self {
            kind,
            profile: kind.default_profile().to_string(),
            handle: kind.default_handle().to_string(),
            did: None,
        }
    }
}

/// Ordered routing rule mapping `(agent, topic, claim_paths)` to a [`PersonaKind`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoutingRule {
    pub persona: PersonaKind,
    /// Case-insensitive token/substring patterns matched against the `ctl` agent name.
    #[serde(default)]
    pub agent_patterns: Vec<String>,
    /// Case-insensitive token/substring patterns matched against the `ctl` topic name.
    #[serde(default)]
    pub topic_patterns: Vec<String>,
    /// Case-insensitive path-segment/token patterns matched against active `ctl` claim paths.
    #[serde(default)]
    pub path_patterns: Vec<String>,
}

impl RoutingRule {
    /// Returns `true` if any configured pattern list matches the given `(agent, topic, claim_paths)`.
    pub fn matches(&self, agent: &str, topic: &str, claim_paths: &[String]) -> bool {
        if self.agent_patterns.iter().any(|p| contains_token(agent, p)) {
            return true;
        }
        if self.topic_patterns.iter().any(|p| contains_token(topic, p)) {
            return true;
        }
        if claim_paths
            .iter()
            .any(|path| self.path_patterns.iter().any(|p| path_matches(path, p)))
        {
            return true;
        }
        false
    }
}

/// Default configuration directory (`~/.config/catmos`).
pub fn default_config_dir() -> PathBuf {
    dirs::home_dir()
        .map(|h| h.join(".config").join("catmos"))
        .or_else(|| dirs::config_dir().map(|d| d.join("catmos")))
        .unwrap_or_else(|| PathBuf::from(".config/catmos"))
}

/// Default bridge config file path (`~/.config/catmos/bridge.toml`).
pub fn default_config_path() -> PathBuf {
    default_config_dir().join("bridge.toml")
}

/// Default bridge SQLite WAL state DB path (`~/.config/catmos/bridge_state.db`).
pub fn default_state_db_path() -> PathBuf {
    default_config_dir().join("bridge_state.db")
}

/// Default bridge read-only IPC socket path (`~/.config/catmos/bridge.sock`).
pub fn default_ipc_socket_path() -> PathBuf {
    default_config_dir().join("bridge.sock")
}

/// Default local `ctl` Unix socket path (`$CTL_HOME/ctl.sock` or `~/.ctl/ctl.sock`).
pub fn default_ctl_socket_path() -> PathBuf {
    if let Some(ctl_home) = std::env::var_os("CTL_HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(ctl_home).join("ctl.sock");
    }
    dirs::home_dir()
        .map(|h| h.join(".ctl").join("ctl.sock"))
        .unwrap_or_else(|| PathBuf::from(".ctl/ctl.sock"))
}

const fn default_summary_wait_secs() -> u64 {
    6
}

const fn default_burst_limit_per_min() -> usize {
    6
}

/// Default five `swan.place` persona definitions.
pub fn default_personas() -> Vec<PersonaConfig> {
    PersonaKind::ALL
        .into_iter()
        .map(PersonaConfig::default_for)
        .collect()
}

/// Default ordered routing rules implementing the five-bird domain ownership table.
///
/// Order matters:
/// 1. `Pipit` (Android/Web) runs before `Wren` so `android/Catbird` and `catbird-mls-web`
///    route to Pipit rather than Apple `Catbird` or Rust `catbird-mls`.
/// 2. `Kestrel` (QA/Review/Verifier/Intel/Sim) runs before `Corvid`/`Wren` so `catbird-intel`,
///    `catbird-sim`, `dot-ribbert`, and `*-verifier` agents route to Kestrel.
/// 3. `Corvid` (Rust/MLS/Partridge/Infra) runs before `Wren` so `catbird-mls`, `catbird-firehose`,
///    and `Petrel/rust` route to Corvid.
/// 4. `Wren` (Apple/iOS/macOS) catches `Catbird`, `CatbirdMLSCore`, `ATProtoDrive`, `Swan`,
///    `CtlBar`, `Petrel` Swift, `ios`, `macos`, `apple`, `xcode`, `swift`, `stitch`.
/// 5. Unmatched traffic falls back to `Ctl`.
pub fn default_routing_rules() -> Vec<RoutingRule> {
    let s = |items: &[&str]| -> Vec<String> { items.iter().map(|v| (*v).to_string()).collect() };
    vec![
        RoutingRule {
            persona: PersonaKind::Pipit,
            agent_patterns: s(&[
                "android",
                "kotlin",
                "gradle",
                "catbird-mls-web",
                "wasm",
                "website",
                "tidder",
                "web",
                "board-ui",
                "pipit",
            ]),
            topic_patterns: s(&[
                "android",
                "kotlin",
                "gradle",
                "catbird-mls-web",
                "wasm",
                "website",
                "tidder",
                "web",
                "board-ui",
            ]),
            path_patterns: s(&[
                "android",
                "kotlin",
                "catbird-mls-web",
                "wasm",
                "website",
                "tidder",
                "board-ui",
            ]),
        },
        RoutingRule {
            persona: PersonaKind::Kestrel,
            agent_patterns: s(&[
                "verifier",
                "review",
                "polish",
                "qa",
                "triage",
                "intel",
                "spam",
                "dot-ribbert",
                "audit",
                "sim",
                "kestrel",
            ]),
            topic_patterns: s(&[
                "verifier",
                "review",
                "polish",
                "qa",
                "triage",
                "intel",
                "spam",
                "dot-ribbert",
                "audit",
                "sim",
            ]),
            path_patterns: s(&["catbird-intel", "catbird-sim", "intel", "sim"]),
        },
        RoutingRule {
            persona: PersonaKind::Corvid,
            agent_patterns: s(&[
                "catbird-mls",
                "labyrinth",
                "partridge",
                "mls-ds",
                "nest",
                "catmos",
                "ctl",
                "firehose",
                "netcup",
                "rust",
                "cargo",
                "infra",
                "mls",
                "corvid",
            ]),
            topic_patterns: s(&[
                "catbird-mls",
                "labyrinth",
                "partridge",
                "mls-ds",
                "nest",
                "catmos",
                "ctl",
                "firehose",
                "netcup",
                "rust",
                "cargo",
                "infra",
                "mls",
            ]),
            path_patterns: s(&[
                "catbird-mls",
                "catbird-firehose",
                "catbird-atproto",
                "labyrinth",
                "mls-ds",
                "nest",
                "catmos-cli",
                "catmos",
                "ctl",
                "firehose",
                "rust",
            ]),
        },
        RoutingRule {
            persona: PersonaKind::Wren,
            agent_patterns: s(&[
                "catbirdmlscore",
                "atprotodrive",
                "swan",
                "ctlbar",
                "ios",
                "macos",
                "apple",
                "xcode",
                "swift",
                "stitch",
                "wren",
            ]),
            topic_patterns: s(&[
                "catbird-ios",
                "catbirdmlscore",
                "atprotodrive",
                "swan",
                "ctlbar",
                "ios",
                "macos",
                "apple",
                "xcode",
                "swift",
                "stitch",
            ]),
            path_patterns: s(&[
                "catbird",
                "catbirdmlscore",
                "petrel",
                "petrelcatbird",
                "atprotodrive",
                "swan",
                "ctlbar",
                "bluemojikit",
                "ios",
                "macos",
                "swift",
            ]),
        },
    ]
}

/// Configuration for a trusted remote server-side MLS peer agent (e.g. `owl.swan.place`).
///
/// Remote peers may post to local `ctl` board topics strictly as `sender_kind = "agent"`
/// (NEVER `"human"` and NEVER answering `#questions`) and are auto-invited into dynamic
/// `#<topic>` MLS groups.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemotePeerConfig {
    pub name: String,
    pub handle: String,
    pub did: String,
}

/// Canonical Atmosphere Group workspace category layout for `catmos bridge` (`W1-8`, Spec §4.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeWorkspaceCategorySpec {
    pub name: String,
    pub order: i64,
    pub collapsed_by_default: bool,
}

/// Desired Atmosphere Group workspace member role specification (`W1-8`, Spec §4.3).
///
/// - `@josh.uno` (`owner_did`): `admin` steward (`bot = false`)
/// - `ctl.swan.place`: `admin` steward (`bot = true`)
/// - `wren`, `corvid`, `pipit`, `kestrel` (and remote peers): `member` (`bot = true`)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeWorkspaceMemberSpec {
    pub did: String,
    pub handle: String,
    pub role: String,
    pub bot: bool,
}

/// Canonical bridge workspace channel bootstrap descriptor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BridgeWorkspaceChannelBootstrap {
    pub topic: &'static str,
    pub lane: &'static str,
    pub name: &'static str,
    pub category_name: &'static str,
    pub order: i64,
    pub muted: bool,
    pub description: &'static str,
}

/// Top-level configuration loaded from `~/.config/catmos/bridge.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeConfig {
    /// Exact ATProto DID (`did:plc:...`) of the human owner (`@josh.uno`).
    /// Only MLS messages verified from this DID may inject `sender_kind = "human"` into `ctl`.
    pub owner_did: String,
    /// Optional Atmosphere Group DID (`did:plc:...` or `did:web:...`) enabling Space-backed
    /// workspace channel mode (`blue.catbird.chat.{workspace,channels,channel}`).
    ///
    /// When `None`, `catmos bridge` preserves 100% existing flat MLS group behavior.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_did: Option<String>,
    /// When `true` alongside `workspace_did = Some(...)`, bootstrap the workspace's
    /// `Core` / `Streams` / `Topics` categories and canonical `#coord`, `#questions`,
    /// `#coord-raw` channels on startup if not yet bound.
    #[serde(default)]
    pub workspace_bootstrap: bool,
    /// Optional explicit Atmosphere Group host origin (e.g. `https://groups.swan.place`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_host: Option<String>,
    /// Optional explicit Atmosphere Group host service DID (e.g. `did:web:groups.swan.place`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_host_did: Option<String>,
    /// Enable Wave 4 `OD-1C` delegation-token enforcement for workspace channels (strips static
    /// `inviteSecret` and uses linkless `join_channel_od1c` across bridge personas).
    /// Defaults to `false` (`OD-1A` backward-compatible mode).
    #[serde(default)]
    pub workspace_od1c: bool,
    /// Optional standalone Partridge v2 Archive Indexer DID (e.g. `did:web:archive.catbird.blue`)
    /// configured on workspace channels for 1-request scrollback & batch flush.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archive_indexer_did: Option<String>,
    /// Optional standalone Partridge v2 Archive Indexer HTTPS endpoint override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archive_indexer_endpoint: Option<String>,
    /// Path to local `ctl` Unix socket (`~/.ctl/ctl.sock`).
    #[serde(default = "default_ctl_socket_path")]
    pub ctl_socket: PathBuf,
    /// Path to persistent SQLite WAL bridge state store (`~/.config/catmos/bridge_state.db`).
    #[serde(default = "default_state_db_path")]
    pub state_db: PathBuf,
    /// Path to read-only diagnostic IPC socket (`~/.config/catmos/bridge.sock`).
    #[serde(default = "default_ipc_socket_path")]
    pub ipc_socket: PathBuf,
    /// Maximum seconds `#coord` / `#<topic>` waits for `ctl-translate` plain English before fallback.
    #[serde(default = "default_summary_wait_secs")]
    pub summary_wait_secs: u64,
    /// Routine `coord` posts per minute before `#coord` coalesces into a digest (`@josh` never coalesces).
    #[serde(default = "default_burst_limit_per_min")]
    pub burst_limit_per_min: usize,
    /// Hosted persona profile configurations.
    #[serde(default = "default_personas")]
    pub personas: Vec<PersonaConfig>,
    /// Ordered domain routing rules.
    #[serde(default = "default_routing_rules")]
    pub rules: Vec<RoutingRule>,
    /// Optional server-side remote peer agents (e.g. `owl.swan.place`) bridged strictly as `sender_kind = "agent"`.
    #[serde(default)]
    pub remote_peers: Vec<RemotePeerConfig>,
}

impl Default for BridgeConfig {
    fn default() -> Self {
        Self {
            owner_did: String::new(),
            workspace_did: None,
            workspace_bootstrap: false,
            workspace_host: None,
            workspace_host_did: None,
            workspace_od1c: false,
            archive_indexer_did: None,
            archive_indexer_endpoint: None,
            ctl_socket: default_ctl_socket_path(),
            state_db: default_state_db_path(),
            ipc_socket: default_ipc_socket_path(),
            summary_wait_secs: default_summary_wait_secs(),
            burst_limit_per_min: default_burst_limit_per_min(),
            personas: default_personas(),
            rules: default_routing_rules(),
            remote_peers: Vec::new(),
        }
    }
}

impl BridgeConfig {
    /// Load and validate `BridgeConfig` from a TOML file on disk.
    pub fn load(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("read bridge config {}", path.display()))?;
        Self::from_toml_str(&raw).with_context(|| format!("parse bridge config {}", path.display()))
    }

    /// Parse and normalize `BridgeConfig` from a TOML string.
    pub fn from_toml_str(raw: &str) -> Result<Self> {
        let mut cfg: BridgeConfig = toml::from_str(raw)?;
        cfg.owner_did = cfg.owner_did.trim().to_string();
        if cfg.owner_did.is_empty() || !cfg.owner_did.starts_with("did:") {
            anyhow::bail!(
                "bridge config `owner_did` must be a valid ATProto DID (e.g. \"did:plc:...\")"
            );
        }
        cfg.workspace_did = cfg
            .workspace_did
            .take()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        if let Some(ref ws_did) = cfg.workspace_did {
            if !ws_did.starts_with("did:") {
                anyhow::bail!(
                    "bridge config `workspace_did` must be a valid ATProto DID (got {ws_did:?})"
                );
            }
        }
        cfg.workspace_host = cfg
            .workspace_host
            .take()
            .map(|s| s.trim().trim_end_matches('/').to_string())
            .filter(|s| !s.is_empty());
        cfg.workspace_host_did = cfg
            .workspace_host_did
            .take()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        if let Some(ref host_did) = cfg.workspace_host_did {
            if !host_did.starts_with("did:") {
                anyhow::bail!(
                    "bridge config `workspace_host_did` must be a valid ATProto DID (got {host_did:?})"
                );
            }
        }
        cfg.archive_indexer_did = cfg
            .archive_indexer_did
            .take()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        if let Some(ref idx_did) = cfg.archive_indexer_did {
            if !idx_did.starts_with("did:") {
                anyhow::bail!(
                    "bridge config `archive_indexer_did` must be a valid ATProto DID (got {idx_did:?})"
                );
            }
        }
        cfg.archive_indexer_endpoint = cfg
            .archive_indexer_endpoint
            .take()
            .map(|s| s.trim().trim_end_matches('/').to_string())
            .filter(|s| !s.is_empty());
        cfg.ctl_socket = expand_tilde(&cfg.ctl_socket);
        cfg.state_db = expand_tilde(&cfg.state_db);
        cfg.ipc_socket = expand_tilde(&cfg.ipc_socket);
        if cfg.personas.is_empty() {
            cfg.personas = default_personas();
        }
        if cfg.rules.is_empty() {
            cfg.rules = default_routing_rules();
        }
        for peer in &mut cfg.remote_peers {
            peer.name = peer.name.trim().to_string();
            peer.handle = peer.handle.trim().to_string();
            peer.did = peer.did.trim().to_string();
            if peer.name.is_empty() {
                anyhow::bail!("bridge config `remote_peers[].name` must not be empty");
            }
            if peer.did.is_empty() || !peer.did.starts_with("did:") {
                anyhow::bail!(
                    "bridge config `remote_peers[].did` for `{}` must be a valid ATProto DID",
                    peer.name
                );
            }
        }
        Ok(cfg)
    }

    /// Returns `true` when Atmosphere Group workspace channel mode is active (`workspace_did` set).
    pub fn is_workspace_mode(&self) -> bool {
        self.workspace_did.is_some()
    }

    /// Canonical Categories for `catmos bridge` workspace mode (Spec §4.3):
    /// - `Core` (order 100): `#coord`, `#questions`
    /// - `Streams` (order 200): `#coord-raw` (muted)
    /// - `Topics` (order 300): dynamic `#<topic>` channels
    pub fn default_workspace_categories() -> Vec<BridgeWorkspaceCategorySpec> {
        vec![
            BridgeWorkspaceCategorySpec {
                name: "Core".to_string(),
                order: 100,
                collapsed_by_default: false,
            },
            BridgeWorkspaceCategorySpec {
                name: "Streams".to_string(),
                order: 200,
                collapsed_by_default: false,
            },
            BridgeWorkspaceCategorySpec {
                name: "Topics".to_string(),
                order: 300,
                collapsed_by_default: false,
            },
        ]
    }

    /// Canonical channels bootstrapped when `workspace_did` is set and `workspace_bootstrap = true`.
    pub fn canonical_workspace_channels() -> [BridgeWorkspaceChannelBootstrap; 3] {
        [
            BridgeWorkspaceChannelBootstrap {
                topic: "coord",
                lane: "summary",
                name: "coord",
                category_name: "Core",
                order: 100,
                muted: false,
                description: "Catbird agent board plain-English coordination channel",
            },
            BridgeWorkspaceChannelBootstrap {
                topic: "questions",
                lane: "questions",
                name: "questions",
                category_name: "Core",
                order: 110,
                muted: false,
                description: "Catbird agent board human decision queue",
            },
            BridgeWorkspaceChannelBootstrap {
                topic: "coord",
                lane: "raw",
                name: "coord-raw",
                category_name: "Streams",
                order: 200,
                muted: true,
                description: "Catbird agent board raw coordination stream (muted by default)",
            },
        ]
    }

    /// Map a `(topic, lane)` pair to `(category_name, sort_order, muted)` in workspace mode.
    pub fn category_for_room(topic: &str, lane: &str) -> (&'static str, i64, bool) {
        match (topic, lane) {
            ("coord", "raw") => ("Streams", 200, true),
            ("coord", _) => ("Core", 100, false),
            ("questions", _) => ("Core", 110, false),
            _ => ("Topics", 300, false),
        }
    }

    /// Compute the desired Atmosphere Group workspace member roles:
    /// - `@josh.uno` (`owner_did`) and `ctl.swan.place` as `admin` stewards
    /// - `wren`, `corvid`, `pipit`, `kestrel` (and remote peers) as `member` (`bot: true`)
    pub fn workspace_member_specs(
        &self,
        persona_dids: &std::collections::HashMap<PersonaKind, String>,
    ) -> Vec<BridgeWorkspaceMemberSpec> {
        let mut specs = Vec::new();
        let mut seen = std::collections::HashSet::new();

        if !self.owner_did.is_empty() && seen.insert(self.owner_did.clone()) {
            specs.push(BridgeWorkspaceMemberSpec {
                did: self.owner_did.clone(),
                handle: "josh.uno".to_string(),
                role: "admin".to_string(),
                bot: false,
            });
        }

        if let Some(ctl_did) = persona_dids
            .get(&PersonaKind::Ctl)
            .filter(|d| !d.is_empty())
        {
            if seen.insert(ctl_did.clone()) {
                let handle = self
                    .persona(PersonaKind::Ctl)
                    .map(|p| p.handle.clone())
                    .unwrap_or_else(|| PersonaKind::Ctl.default_handle().to_string());
                specs.push(BridgeWorkspaceMemberSpec {
                    did: ctl_did.clone(),
                    handle,
                    role: "admin".to_string(),
                    bot: true,
                });
            }
        }

        for kind in [
            PersonaKind::Wren,
            PersonaKind::Corvid,
            PersonaKind::Pipit,
            PersonaKind::Kestrel,
        ] {
            if let Some(did) = persona_dids.get(&kind).filter(|d| !d.is_empty()) {
                if seen.insert(did.clone()) {
                    let handle = self
                        .persona(kind)
                        .map(|p| p.handle.clone())
                        .unwrap_or_else(|| kind.default_handle().to_string());
                    specs.push(BridgeWorkspaceMemberSpec {
                        did: did.clone(),
                        handle,
                        role: "member".to_string(),
                        bot: true,
                    });
                }
            }
        }

        for peer in &self.remote_peers {
            if !peer.did.is_empty() && seen.insert(peer.did.clone()) {
                specs.push(BridgeWorkspaceMemberSpec {
                    did: peer.did.clone(),
                    handle: peer.handle.clone(),
                    role: "member".to_string(),
                    bot: true,
                });
            }
        }

        specs
    }

    /// Look up a configured remote peer by exact ATProto DID.
    pub fn remote_peer_by_did(&self, did: &str) -> Option<&RemotePeerConfig> {
        let trimmed = did.trim();
        self.remote_peers.iter().find(|p| p.did == trimmed)
    }

    /// Return all configured remote peer DIDs.
    pub fn remote_peer_dids(&self) -> Vec<String> {
        self.remote_peers.iter().map(|p| p.did.clone()).collect()
    }

    /// Look up the configuration entry for a specific [`PersonaKind`].
    pub fn persona(&self, kind: PersonaKind) -> Option<&PersonaConfig> {
        self.personas.iter().find(|p| p.kind == kind)
    }

    /// Route a `ctl` post `(agent, topic, claim_paths)` to one of the five bird personas.
    ///
    /// Falls back to [`PersonaKind::Ctl`] if no domain rule matches.
    pub fn route_persona(&self, agent: &str, topic: &str, claim_paths: &[String]) -> PersonaKind {
        let fallback_rules;
        let rules: &[RoutingRule] = if self.rules.is_empty() {
            fallback_rules = default_routing_rules();
            &fallback_rules
        } else {
            &self.rules
        };
        for rule in rules {
            if rule.matches(agent, topic, claim_paths) {
                return rule.persona;
            }
        }
        PersonaKind::Ctl
    }

    /// Returns `true` if a `ctl` message MUST be excluded from MLS bridging and dynamic `#<topic>` creation.
    ///
    /// Strictly excludes:
    /// - topics `events`, `remote-exec`, `answers`, `mls-debug`
    /// - any body containing `[mls-dogfood]` (case-insensitive)
    /// - messages authored by the bridge itself (`agent == "catmos-bridge"` or `catmos-bridge-*`)
    pub fn is_topic_excluded(topic: &str, body: &str, agent: &str) -> bool {
        let norm_topic = topic.trim().trim_start_matches('#').to_ascii_lowercase();
        if matches!(
            norm_topic.as_str(),
            "events" | "remote-exec" | "answers" | "mls-debug"
        ) {
            return true;
        }
        let norm_agent = agent.trim().to_ascii_lowercase();
        if norm_agent == "catmos-bridge" || norm_agent.starts_with("catmos-bridge-") {
            return true;
        }
        if body.to_ascii_lowercase().contains("[mls-dogfood]") {
            return true;
        }
        false
    }
}

/// Format a compact `[<harness> · <short-name>]` seat prefix for bridged agent messages.
///
/// Examples:
/// - `format_seat_prefix(Some("claude-code"), "claude-fleet-followup")` -> `"[claude · fleet-followup]"`
/// - `format_seat_prefix(Some("antigravity"), "agy-android-ux")` -> `"[agy · android-ux]"`
/// - `format_seat_prefix(None, "codex-stitch-release")` -> `"[codex · stitch-release]"`
/// - `format_seat_prefix(None, "dot-ribbert")` -> `"[dot-ribbert]"`
pub fn format_seat_prefix(harness: Option<&str>, agent: &str) -> String {
    let trimmed_agent = agent.trim();
    if trimmed_agent.is_empty() {
        return match harness.and_then(normalize_harness_label) {
            Some(label) => format!("[{label}]"),
            None => "[agent]".to_string(),
        };
    }

    let inferred = harness
        .and_then(normalize_harness_label)
        .or_else(|| infer_harness_from_agent(trimmed_agent));

    match inferred {
        Some(label) => {
            let short = strip_harness_prefix(&label, trimmed_agent);
            if short.is_empty() || short.eq_ignore_ascii_case(&label) {
                format!("[{label}]")
            } else {
                format!("[{label} · {short}]")
            }
        }
        None => format!("[{trimmed_agent}]"),
    }
}

fn normalize_harness_label(raw: &str) -> Option<String> {
    let lower = raw.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return None;
    }
    let normalized = match lower.as_str() {
        "claude-code" | "claude_code" | "claude-desktop" | "claude_desktop" | "claude" | "cc" => {
            "claude"
        }
        "antigravity" | "agy" => "agy",
        "codex" | "openai-codex" | "codex-cli" => "codex",
        "omp" => "omp",
        "gemini" | "gemini-cli" | "gemini-app" | "gemini-cloud" => "gemini",
        other => return Some(other.to_string()),
    };
    Some(normalized.to_string())
}

fn infer_harness_from_agent(agent: &str) -> Option<String> {
    let lower = agent.to_ascii_lowercase();
    for (prefix, label) in [
        ("claude-code-", "claude"),
        ("claude-desktop-", "claude"),
        ("claude-", "claude"),
        ("antigravity-", "agy"),
        ("agy-", "agy"),
        ("codex-", "codex"),
        ("omp-", "omp"),
        ("gemini-cli-", "gemini"),
        ("gemini-", "gemini"),
    ] {
        if lower.starts_with(prefix) && agent.len() > prefix.len() {
            return Some(label.to_string());
        }
    }
    None
}

fn strip_harness_prefix<'a>(label: &str, agent: &'a str) -> &'a str {
    let lower = agent.to_ascii_lowercase();
    let candidates: &[&str] = match label {
        "claude" => &["claude-code-", "claude-desktop-", "claude-", "cc-"],
        "agy" => &["antigravity-", "agy-"],
        "codex" => &["openai-codex-", "codex-cli-", "codex-"],
        "omp" => &["omp-"],
        "gemini" => &["gemini-cli-", "gemini-app-", "gemini-cloud-", "gemini-"],
        _ => &[],
    };
    for prefix in candidates {
        if lower.starts_with(prefix) {
            let rest = agent[prefix.len()..].trim_start_matches(['-', '_', ' ']);
            if !rest.is_empty() {
                return rest;
            }
        }
    }
    let generic_prefix = format!("{label}-");
    if lower.starts_with(&generic_prefix) {
        let rest = agent[generic_prefix.len()..].trim_start_matches(['-', '_', ' ']);
        if !rest.is_empty() {
            return rest;
        }
    }
    agent
}

fn expand_tilde(path: &Path) -> PathBuf {
    let Some(raw) = path.to_str() else {
        return path.to_path_buf();
    };
    if raw == "~" {
        return dirs::home_dir().unwrap_or_else(|| path.to_path_buf());
    }
    if let Some(rest) = raw.strip_prefix("~/") {
        if let Some(home) = dirs::home_dir() {
            return home.join(rest);
        }
    }
    path.to_path_buf()
}

/// Case-insensitive word/token-boundary match (no regex crate required).
fn contains_token(haystack: &str, pattern: &str) -> bool {
    let pat = pattern.trim().to_ascii_lowercase();
    if pat.is_empty() {
        return false;
    }
    let hay = haystack.to_ascii_lowercase();
    let hay_bytes = hay.as_bytes();
    let pat_len = pat.len();
    let mut start = 0usize;
    while let Some(rel) = hay[start..].find(&pat) {
        let idx = start + rel;
        let before_ok = idx == 0 || !hay_bytes[idx - 1].is_ascii_alphanumeric();
        let after_idx = idx + pat_len;
        let after_ok =
            after_idx == hay_bytes.len() || !hay_bytes[after_idx].is_ascii_alphanumeric();
        if before_ok && after_ok {
            return true;
        }
        start = idx + 1;
        while start < hay.len() && !hay.is_char_boundary(start) {
            start += 1;
        }
    }
    false
}

/// Match a claim path against a path pattern while ignoring the umbrella `Catbird+Petrel` directory.
fn path_matches(path: &str, pattern: &str) -> bool {
    let pat = pattern.trim().to_ascii_lowercase();
    if pat.is_empty() {
        return false;
    }
    if pat.contains('/') {
        return contains_token(path, &pat);
    }
    for segment in path.split(['/', '\\']) {
        if segment.is_empty() {
            continue;
        }
        if segment.eq_ignore_ascii_case("catbird+petrel") {
            continue;
        }
        if contains_token(segment, &pat) {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_persona_matches_five_bird_domains_and_fallback() {
        let cfg = BridgeConfig::default();

        assert_eq!(
            cfg.route_persona("claude-fleet-followup", "coord", &[".../Catbird".into()]),
            PersonaKind::Wren
        );
        assert_eq!(
            cfg.route_persona("codex-mls-fix", "coord", &[".../catbird-mls".into()]),
            PersonaKind::Corvid
        );
        assert_eq!(
            cfg.route_persona("agy-android-ux", "coord", &[".../android/Catbird".into()]),
            PersonaKind::Pipit
        );
        assert_eq!(
            cfg.route_persona("dot-ribbert", "coord", &[]),
            PersonaKind::Kestrel
        );
        assert_eq!(
            cfg.route_persona("unknown-agent", "coord", &[]),
            PersonaKind::Ctl
        );
    }

    #[test]
    fn route_persona_ignores_umbrella_catbird_petrel_workspace_segment() {
        let cfg = BridgeConfig::default();

        assert_eq!(
            cfg.route_persona(
                "worker-1",
                "coord",
                &["/Users/josh/Developer/Catbird+Petrel/catmos-cli".into()]
            ),
            PersonaKind::Corvid
        );
        assert_eq!(
            cfg.route_persona(
                "worker-2",
                "coord",
                &["/Users/josh/Developer/Catbird+Petrel/android/Catbird".into()]
            ),
            PersonaKind::Pipit
        );
        assert_eq!(
            cfg.route_persona(
                "worker-3",
                "coord",
                &["/Users/josh/Developer/Catbird+Petrel/catbird-intel".into()]
            ),
            PersonaKind::Kestrel
        );
        assert_eq!(
            cfg.route_persona(
                "worker-4",
                "coord",
                &["/Users/josh/Developer/Catbird+Petrel".into()]
            ),
            PersonaKind::Ctl
        );
        // Word-boundary check: "simple" must not trigger Kestrel's "sim" token.
        assert_eq!(
            cfg.route_persona("simple-worker", "coord", &[]),
            PersonaKind::Ctl
        );
    }

    #[test]
    fn format_seat_prefix_handles_explicit_and_inferred_harnesses() {
        assert_eq!(
            format_seat_prefix(Some("claude-code"), "claude-fleet-followup"),
            "[claude · fleet-followup]"
        );
        assert_eq!(
            format_seat_prefix(Some("antigravity"), "agy-android-ux"),
            "[agy · android-ux]"
        );
        assert_eq!(
            format_seat_prefix(Some("codex"), "codex-stitch-release"),
            "[codex · stitch-release]"
        );
        assert_eq!(format_seat_prefix(Some("omp"), "omp-sync"), "[omp · sync]");
        assert_eq!(
            format_seat_prefix(None, "claude-fleet-followup"),
            "[claude · fleet-followup]"
        );
        assert_eq!(format_seat_prefix(None, "dot-ribbert"), "[dot-ribbert]");
        assert_eq!(
            format_seat_prefix(Some("claude-code"), "claude"),
            "[claude]"
        );
    }

    #[test]
    fn is_topic_excluded_blocks_noise_and_feedback_loops() {
        assert!(BridgeConfig::is_topic_excluded("events", "claim", "worker"));
        assert!(BridgeConfig::is_topic_excluded(
            "remote-exec",
            "cmd",
            "worker"
        ));
        assert!(BridgeConfig::is_topic_excluded("answers", "q#1", "josh"));
        assert!(BridgeConfig::is_topic_excluded(
            "mls-debug",
            "stale epoch",
            "worker"
        ));
        assert!(BridgeConfig::is_topic_excluded(
            "coord",
            "[mls-dogfood] StaleCoordinates persona=corvid",
            "worker"
        ));
        assert!(BridgeConfig::is_topic_excluded(
            "coord",
            "status update",
            "catmos-bridge"
        ));
        assert!(!BridgeConfig::is_topic_excluded(
            "coord",
            "shipped PR #42",
            "claude-fleet-followup"
        ));
        assert!(!BridgeConfig::is_topic_excluded(
            "catbird-ios",
            "scroll perf fixed",
            "agy-ios"
        ));
    }

    #[test]
    fn load_toml_parses_defaults_and_rejects_invalid_owner_did() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("bridge.toml");
        std::fs::write(
            &cfg_path,
            r#"
owner_did = "did:plc:joshuno123456"
summary_wait_secs = 8
"#,
        )
        .unwrap();

        let cfg = BridgeConfig::load(&cfg_path).unwrap();
        assert_eq!(cfg.owner_did, "did:plc:joshuno123456");
        assert_eq!(cfg.summary_wait_secs, 8);
        assert_eq!(cfg.burst_limit_per_min, 6);
        assert_eq!(cfg.personas.len(), 5);
        assert_eq!(
            cfg.persona(PersonaKind::Ctl).unwrap().handle,
            "ctl.swan.place"
        );
        assert!(cfg.remote_peers.is_empty());

        let with_owl = BridgeConfig::from_toml_str(
            r#"
owner_did = "did:plc:joshuno123456"

[[remote_peers]]
name = "owl"
handle = "owl.swan.place"
did = "did:plc:5vtpgjdbz33ucgqoqmrlxsnf"
"#,
        )
        .unwrap();
        assert_eq!(with_owl.remote_peers.len(), 1);
        let owl = with_owl
            .remote_peer_by_did("did:plc:5vtpgjdbz33ucgqoqmrlxsnf")
            .unwrap();
        assert_eq!(owl.name, "owl");
        assert_eq!(owl.handle, "owl.swan.place");
        assert_eq!(
            with_owl.remote_peer_dids(),
            vec!["did:plc:5vtpgjdbz33ucgqoqmrlxsnf".to_string()]
        );

        assert!(BridgeConfig::from_toml_str("owner_did = \"not-a-did\"").is_err());

        // Workspace mode config parsing & validation.
        assert!(!cfg.is_workspace_mode());
        assert_eq!(cfg.workspace_did, None);
        assert!(!cfg.workspace_bootstrap);

        let ws_cfg = BridgeConfig::from_toml_str(
            r#"
owner_did = "did:plc:joshuno123456"
workspace_did = "did:plc:catbirdagentsws111"
workspace_bootstrap = true
workspace_host = "https://groups.swan.place/"
workspace_host_did = "did:web:groups.swan.place"
"#,
        )
        .unwrap();
        assert!(ws_cfg.is_workspace_mode());
        assert_eq!(
            ws_cfg.workspace_did.as_deref(),
            Some("did:plc:catbirdagentsws111")
        );
        assert!(ws_cfg.workspace_bootstrap);
        assert_eq!(
            ws_cfg.workspace_host.as_deref(),
            Some("https://groups.swan.place")
        );
        assert_eq!(
            ws_cfg.workspace_host_did.as_deref(),
            Some("did:web:groups.swan.place")
        );

        assert!(BridgeConfig::from_toml_str(
            r#"
owner_did = "did:plc:joshuno123456"
workspace_did = "not-a-did"
"#
        )
        .is_err());

        assert_eq!(
            BridgeConfig::category_for_room("coord", "summary"),
            ("Core", 100, false)
        );
        assert_eq!(
            BridgeConfig::category_for_room("questions", "questions"),
            ("Core", 110, false)
        );
        assert_eq!(
            BridgeConfig::category_for_room("coord", "raw"),
            ("Streams", 200, true)
        );
        assert_eq!(
            BridgeConfig::category_for_room("catbird-ios", "summary"),
            ("Topics", 300, false)
        );

        let mut pdids = std::collections::HashMap::new();
        for kind in PersonaKind::ALL {
            pdids.insert(kind, format!("did:plc:{}", kind.as_str()));
        }
        let member_specs = ws_cfg.workspace_member_specs(&pdids);
        assert_eq!(member_specs.len(), 6);
        assert_eq!(member_specs[0].role, "admin");
        assert!(!member_specs[0].bot);
        assert_eq!(member_specs[1].handle, "ctl.swan.place");
        assert_eq!(member_specs[1].role, "admin");
        assert!(member_specs[1].bot);
        for spec in &member_specs[2..] {
            assert_eq!(spec.role, "member");
            assert!(spec.bot);
        }
    }
}
