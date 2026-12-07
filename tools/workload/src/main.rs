//! picket-workload: repeatable end-to-end measurements of picket-core and picket-edge (#165).
//! README.md says what it measures, where the measurement boundaries are, and how to compare
//! two builds.

#![cfg_attr(
    test,
    allow(
        clippy::cast_possible_truncation,
        clippy::cast_possible_wrap,
        clippy::cast_sign_loss,
        reason = "test code may cast freely; non-test code denies lossy casts"
    )
)]

mod api;
mod dns;
mod feedgen;
mod load;
mod procstat;
mod report;
mod scenario;
mod tls;

use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "picket-workload",
    about = "End-to-end workload harness for picket-core and picket-edge"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Runs the scenario `--repeat` times and writes run-N.json, summary.json and summary.md.
    Run(scenario::RunArgs),
    /// Rebuilds summary.json and summary.md from a results directory's run-N.json files.
    Summarize { dir: PathBuf },
    /// Compares two results directories (or summary.json files) and prints a Markdown table.
    Compare {
        base: PathBuf,
        new: PathBuf,
        /// Also write the table here.
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

fn load_summary(p: &std::path::Path) -> Result<scenario::Summary> {
    let meta = std::fs::metadata(p).with_context(|| format!("inspecting {}", p.display()))?;
    let p = if meta.is_dir() {
        p.join("summary.json")
    } else {
        p.to_path_buf()
    };
    let s = std::fs::read_to_string(&p).with_context(|| format!("reading {}", p.display()))?;
    Ok(serde_json::from_str(&s)?)
}

fn main() -> std::process::ExitCode {
    match run_cli() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err((code, msg)) => {
            eprintln!("Error: {msg}");
            std::process::ExitCode::from(code)
        }
    }
}

fn run_cli() -> std::result::Result<(), (u8, String)> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Run(args) => {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .map_err(|e| (1, format!("{e:#}")))?;
            let outcome: std::result::Result<(), (u8, String)> = rt.block_on(async {
                let mut sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
                    .map_err(|e| (1u8, format!("{e:#}")))?;
                let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                    .map_err(|e| (1u8, format!("{e:#}")))?;
                tokio::select! {
                    res = scenario::run(args) => res.map_err(|e| (1u8, format!("{e:#}"))),
                    _ = sigint.recv() => Err((130u8, "interrupted by SIGINT".to_string())),
                    _ = sigterm.recv() => Err((143u8, "terminated by SIGTERM".to_string())),
                }
            });
            drop(rt);
            outcome
        }
        Cmd::Summarize { dir } => scenario::summarize_dir(&dir).map_err(|e| (1, format!("{e:#}"))),
        Cmd::Compare { base, new, out } => {
            run_compare(&base, &new, out.as_deref()).map_err(|e| (1, format!("{e:#}")))
        }
    }
}

fn run_compare(base: &std::path::Path, new: &std::path::Path, out: Option<&std::path::Path>) -> Result<()> {
    let b = load_summary(base)?;
    let n = load_summary(new)?;
    let mut md = format!(
        "# {} → {}\n\nBase: {} ({} runs, profile {}); new: {} ({} runs, profile {}).\n\n",
        b.meta.label,
        n.meta.label,
        b.meta.label,
        b.runs,
        b.meta.profile.name,
        n.meta.label,
        n.runs,
        n.meta.profile.name
    );
    let profiles_differ = serde_json::to_value(&b.meta.profile)? != serde_json::to_value(&n.meta.profile)?;
    if b.meta.harness != n.meta.harness
        || profiles_differ
        || b.meta.inputs != n.meta.inputs
        || (b.meta.settle_s - n.meta.settle_s).abs() > 1e-6
    {
        md.push_str(&format!(
            "**Warning:** the two summaries used different harness versions ({} and {}), effective profiles, inputs, or settle durations ({:.3}s and {:.3}s); differences may not be the build's.\n\n",
            b.meta.harness, n.meta.harness, b.meta.settle_s, n.meta.settle_s
        ));
    }
    for (name, s) in [(&b.meta.label, &b), (&n.meta.label, &n)] {
        if !s.contended.is_empty() {
            md.push_str(&format!(
                "**{name}:** {} phase window(s) ran with other processes using CPU: {}\n\n",
                s.contended.len(),
                s.contended.join(", ")
            ));
        }
    }
    md.push_str(&report::compare(&b.metrics, &n.metrics));
    print!("{md}");
    if let Some(o) = out {
        std::fs::write(o, md)?;
    }
    Ok(())
}
