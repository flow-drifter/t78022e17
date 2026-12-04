//! Argument parsing for the Core command line.

use std::path::PathBuf;

use clap::{Parser, Subcommand};

pub const DEFAULT_DATA_DIR: &str = "/var/lib/picket-core";

#[derive(Debug, Parser)]
#[command(
    name = "picket-core",
    version = picket_api::release_version(),
    about = "Picket's management app"
)]
pub struct Cli {
    #[command(subcommand)]
    pub cmd: Cmd,
}

#[derive(Debug, Clone, clap::Args)]
pub struct DataDir {
    /// Directory containing Core configuration and state.
    #[arg(long, env = "PICKET_CORE_DATA_DIR", default_value = DEFAULT_DATA_DIR)]
    pub data_dir: PathBuf,
}

#[derive(Debug, Subcommand)]
pub enum Cmd {
    /// Create an instance: identity, LAN CA, core.db, the first admin password.
    Init {
        #[command(flatten)]
        dir: DataDir,
        /// `web.port` (default 8443).
        #[arg(long)]
        web_port: Option<u16>,
        /// Additional reachable IP literals, comma-separated (default none).
        #[arg(long, value_delimiter = ',')]
        web_addresses: Option<Vec<String>>,
        /// `edge_api.port` (default 7443).
        #[arg(long)]
        edge_port: Option<u16>,
        /// `lanca.zones`, comma-separated (default home.arpa).
        #[arg(long, value_delimiter = ',')]
        lanca_zones: Option<Vec<String>>,
    },
    /// The service entry point; refuses to start without the marker.
    Run {
        #[command(flatten)]
        dir: DataDir,
        /// Tests only: bind every port to 0 instead of the configured ones (the bound addresses
        /// are in the start log line), so parallel test runs never race for a port.
        #[arg(long, hide = true)]
        any_port: bool,
    },
    /// Print core's identity fingerprint, offline.
    Identity {
        #[command(flatten)]
        dir: DataDir,
    },
    /// Connect to a core's edge port and compare its identity (exit 0 match, 3 another identity,
    /// 4 no TLS server certificate seen).
    Probe {
        /// `https://<ip>:7443`
        url: String,
        #[arg(long)]
        expect_identity: String,
    },
    /// Set a new admin password, offline (recovery). Reads it from the terminal (twice) or one
    /// line of stdin.
    Passwd {
        #[command(flatten)]
        dir: DataDir,
        /// Generate a random password and print it.
        #[arg(long)]
        generate: bool,
    },
    /// Manage edges offline.
    Edges {
        #[command(subcommand)]
        cmd: EdgesCmd,
    },
    /// Read a feed offline with the ingestion parser and print its parse summary.
    CheckFeed {
        file: PathBuf,
        /// The input format.
        #[arg(long, default_value = "adblock", value_parser = parse_feed_format)]
        format: picket_rules::formats::Format,
        /// Require IDNA2008 for literal hostnames.
        #[arg(long)]
        strict_hostnames: bool,
    },
    /// Print the UI API's OpenAPI document (as `/api/ui/v1/openapi.json` serves it) to stdout,
    /// without an instance: `ui/scripts/update-openapi.sh` writes `ui/src/api/openapi.json` from it.
    Openapi,
}

#[derive(Debug, Subcommand)]
pub enum EdgesCmd {
    /// Register an edge by name and key (from `picket-edge key`).
    Add {
        #[command(flatten)]
        dir: DataDir,
        #[arg(long)]
        name: String,
        #[arg(long)]
        key: String,
        #[arg(long, default_value = "unifi")]
        platform: String,
    },
}

fn parse_feed_format(name: &str) -> Result<picket_rules::formats::Format, String> {
    serde_json::from_value(serde_json::Value::String(name.into())).map_err(|e| e.to_string())
}
