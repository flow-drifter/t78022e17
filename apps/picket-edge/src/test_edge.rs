//! `picket-test-edge`: the real edge on a simulated UniFi LAN, for integration tests on any host
//! (x86 included). Every `picket-edge` command works as usual; only the kernel's interface and
//! neighbour tables are stood in for ([`picket_edge::testkit`]), and there is no firewall helper.
//! The clients are `127.0.0.1` to `127.0.1.255`. It answers plain DNS at `PICKET_TEST_DNS`
//! (`ip:port`; by default a free port of 127.0.0.1), so that several share a host.
//!
//! `picket-test-edge controller [SUBNET]` serves a UniFi controller that lists that LAN, or the
//! network of SUBNET (`10.77.0.1/24`) for a real edge, until it is stopped. It prints one line of
//! JSON for core's settings: `url`, `api_key`, `pin_sha256` and the `network` to assign a profile to.

use std::process::ExitCode;

use picket_edge::{cli, service::Tuning, testkit};

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    if args.next().is_some_and(|a| a == "controller") {
        return controller(args.next().map(|s| s.to_string_lossy().into_owned()));
    }
    let mut tuning = Tuning::default();
    testkit::simulate(&mut tuning);
    if let Ok(at) = std::env::var("PICKET_TEST_DNS") {
        let Ok(at) = at.parse() else {
            eprintln!("PICKET_TEST_DNS is not ip:port");
            return ExitCode::FAILURE;
        };
        tuning.dns.dns_bind = Some(at);
    }
    cli::main_with(tuning)
}

fn controller(subnet: Option<String>) -> ExitCode {
    let Ok(rt) = tokio::runtime::Runtime::new() else {
        return ExitCode::FAILURE;
    };
    rt.block_on(async {
        let server = match &subnet {
            Some(s) => testkit::controller(&[s]).await,
            None => testkit::controller(&testkit::SUBNETS).await,
        };
        println!("{}", testkit::connection(&server));
        std::future::pending::<ExitCode>().await
    })
}
