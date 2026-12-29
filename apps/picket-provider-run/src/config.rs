//! A run's configuration (`cfg.json`) and what core would give the module from it: the config
//! with its secrets resolved, and the route its requests take (direct, or core's route through
//! the configured proxy) with the trust stores they are checked against.
//!
//! Secrets come from the environment: `PICKET_SECRET_<NAME>`, or the file `PICKET_SECRET_<NAME>_FILE`
//! names. Every value read is remembered for redaction (`picket_provider_sdk::secrets`), as core
//! does with the values it resolves.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use picket_api::DurationStr;
use picket_core::config::credentials::{find_literal, find_secret_in_literal_header};
use picket_core::config::model::{ProxyAuth, ProxyDef, ProxyProtocol, SqsMatch, TrustStoreDef};
use picket_core::config::routes::{ProxyDialer, http_route};
use picket_core::config::shared::ProxyRef;
use picket_core::config::trust::Roots;
use picket_core::config::validate::{
    MAX_SQS_MATCH, is_valid_sqs_access_key_id, is_valid_sqs_min_interval, is_valid_trigger_interval,
    parse_queue_url,
};
use picket_core::feeds::sqs::{self, QueueClient};
use picket_download::client::resolver::{Dialer, Dialers};
use picket_download::client::{Http, HttpOptions, HttpRoute, ProxyTrust};
use picket_provider_sdk::json_match::Condition;
use picket_provider_sdk::lookup::{DnsClientError, DnsServer, DnsServerClient};
use picket_provider_sdk::secrets;
use picket_proxy::{Credentials, Destination, StreamRoute, Tunnel};
use serde::Deserialize;
use serde_json::{Value, json};

/// Reads an environment variable (the process environment; a map in tests).
pub type Env = Arc<dyn Fn(&str) -> Option<OsString> + Send + Sync>;

/// `cfg.json`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunConfig {
    /// The provider's id, as in core: it names staged files. Default: the module's id.
    #[serde(default)]
    pub provider: Option<String>,
    /// The module's config, as a provider's `config` in core, with credentials as
    /// `${secret:name}` references.
    pub config: Value,
    /// Download modules: the files to check and the format each is read as. Default: the module's
    /// own file, or its default files.
    #[serde(default)]
    pub files: Vec<FileSpec>,
    /// The id of the trust store (in `trust_stores`) the provider's servers are checked against,
    /// as a provider's `trust_store` in core. Default: Mozilla's roots.
    #[serde(default)]
    pub trust_store: Option<String>,
    /// The proxy the module's requests go through, as a proxy in core's configuration.
    #[serde(default)]
    pub proxy: Option<ProxyDef>,
    /// Trust stores, as in core's configuration.
    #[serde(default)]
    pub trust_stores: Vec<TrustStoreDef>,
    /// The download size cap in MiB, counted decoded (core's `feeds.max_download_mib`).
    #[serde(default = "default_max_download_mib")]
    pub max_download_mib: u32,
    /// Optional SQS trigger for `collect`.
    #[serde(default)]
    pub sqs: Option<SqsConfig>,
}

fn default_max_download_mib() -> u32 {
    256
}

fn default_sqs_backstop() -> DurationStr {
    DurationStr::hours(1)
}

fn default_sqs_min_interval() -> DurationStr {
    DurationStr::minutes(2)
}

/// Optional SQS trigger configuration for `collect`: Core's SQS queue and trigger fields
/// combined for a single standalone download provider.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SqsConfig {
    /// `https://sqs.<region>.amazonaws.com/<12-digit account>/<queue name>`.
    pub queue_url: String,
    /// An access key id (16 to 128 letters and digits) or `${secret:name}`.
    pub access_key_id: String,
    /// `${secret:name}`.
    pub secret_access_key: String,
    /// Conditions on the message body, all of which must hold for a message to trigger a check
    /// (`{path, is}`). An SNS notification's `Message` is matched in place of its envelope.
    /// Empty: every message triggers a check, unreadable ones included.
    #[serde(rename = "match", default)]
    pub conditions: Vec<SqsMatch>,
    /// Maximum interval between checks when the queue is idle (`1m`–`7d`, default `1h`).
    #[serde(default = "default_sqs_backstop")]
    pub backstop: DurationStr,
    /// Minimum interval between two checks (`1m`–`7d`, default `2m`).
    #[serde(default = "default_sqs_min_interval")]
    pub min_interval: DurationStr,
    /// Optional proxy for SQS requests (no direct fallback). Omit for direct HTTPS.
    #[serde(default)]
    pub proxy: Option<ProxyDef>,
}

/// Files a download check asks about: one by `file`, or those the provider lists that `match` a
/// pattern.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileSpec {
    #[serde(default)]
    pub file: Option<String>,
    /// A pattern, as a provider's `files` entry in core.
    #[serde(rename = "match", default)]
    pub pattern: Option<String>,
    /// The feed format they are read as. Default: the module's default feed's format.
    #[serde(default)]
    pub format: Option<picket_download::FeedFormat>,
}

impl RunConfig {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read(path).with_context(|| format!("cannot read {}", path.display()))?;
        let cfg: Self = serde_json::from_slice(&text)
            .with_context(|| format!("{} isn't a valid config", path.display()))?;
        if !(1..=4096).contains(&cfg.max_download_mib) {
            bail!("max_download_mib must be between 1 and 4096");
        }
        Ok(cfg)
    }

    /// The trust store `id` names, as core resolves it.
    fn roots(&self, id: Option<&str>) -> Result<Roots> {
        let Some(id) = id else {
            return Ok(Roots::default());
        };
        let store = self
            .trust_stores
            .iter()
            .find(|s| s.id == id)
            .ok_or_else(|| anyhow!("trust store {id:?} isn't in trust_stores"))?;
        Ok(Roots::of_store(Some(&store.pem), store.mozilla_roots))
    }
}

/// `PICKET_SECRET_<NAME>` for secret `name`: upper-cased, each character but a letter or a digit
/// as `_`.
pub fn env_name(name: &str) -> String {
    let upper: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect();
    format!("PICKET_SECRET_{upper}")
}

fn check_secret_collisions(names: &[String]) -> Result<()> {
    // Two names that read one variable (`api-key` and `api_key`, or `key_file` and `key`'s
    // `_FILE`) would get one value.
    let mut vars = BTreeMap::new();
    for name in names {
        let var = env_name(name);
        for v in [format!("{var}_FILE"), var] {
            if let Some(other) = vars.insert(v.clone(), name) {
                bail!(
                    "secret references ${{secret:{other}}} and ${{secret:{name}}} both read {v}: rename one"
                );
            }
        }
    }
    Ok(())
}

/// The values of secrets `names` from `env`: `PICKET_SECRET_<NAME>`, else the file
/// `PICKET_SECRET_<NAME>_FILE` names (one trailing line break dropped). A missing one is an error
/// naming the reference, never a value.
pub fn read_secrets(names: &[String], env: &Env) -> Result<BTreeMap<String, String>> {
    check_secret_collisions(names)?;
    let mut out = BTreeMap::new();
    for name in names {
        let var = env_name(name);
        let value = if let Some(v) = env(&var) {
            v.into_string()
                .map_err(|_| anyhow!("{var} isn't UTF-8 (secret reference ${{secret:{name}}})"))?
        } else if let Some(path) = env(&format!("{var}_FILE")) {
            let mut v = std::fs::read_to_string(&path).map_err(|e| {
                anyhow!(
                    "cannot read {var}_FILE ({}) for secret reference ${{secret:{name}}}: {e}",
                    Path::new(&path).display()
                )
            })?;
            if v.ends_with('\n') {
                v.pop();
                if v.ends_with('\r') {
                    v.pop();
                }
            }
            v
        } else {
            bail!("secret reference ${{secret:{name}}} has no value: set {var} or {var}_FILE");
        };
        out.insert(name.clone(), value);
    }
    secrets::remember_values(&out);
    Ok(out)
}

/// What a run gives the module: its config with secrets resolved, and its connections' options.
pub struct Prepared {
    /// The config with secrets resolved.
    pub config: Value,
    /// Options of the module's HTTP client: the base options with the provider's route and roots.
    pub http: HttpOptions,
    /// The route, for the output: `direct`, or the proxy's kind and address.
    pub route: String,
    /// The proxy's id and stream route, through which DNS queries go when there is one.
    dns_proxy: Option<(String, StreamRoute)>,
}

fn validate_proxy_auth(p: &ProxyDef) -> Result<()> {
    // As core's validation: a client certificate authenticates an mTLS relay only, and a
    // username and password any other proxy.
    let certificate = matches!(p.authentication, Some(ProxyAuth::ClientCertificate { .. }));
    let relay = p.protocol == ProxyProtocol::MtlsTunnel;
    if certificate != relay {
        bail!(
            "proxy {}: an mTLS tunnel takes a client certificate and its key, any other proxy a username and password or none",
            p.id
        );
    }
    Ok(())
}

fn proxy_secret_names(proxy: Option<&ProxyDef>) -> Vec<String> {
    proxy
        .and_then(|p| p.authentication.as_ref())
        .map(|a| a.secret_fields().map(|(_, n)| n.clone()).collect())
        .unwrap_or_default()
}

fn provider_secret_names(cfg: &RunConfig, module_config: &Value) -> Result<Vec<String>> {
    let mut names = secrets::referenced_names(module_config).map_err(|e| anyhow!("config: {e}"))?;
    names.extend(proxy_secret_names(cfg.proxy.as_ref()));
    names.sort();
    names.dedup();
    Ok(names)
}

fn resolve_proxy(
    cfg: &RunConfig,
    proxy: &ProxyDef,
    values: &BTreeMap<String, String>,
) -> Result<(HttpRoute, Option<Credentials>, Roots)> {
    let credentials: Option<Credentials> = proxy
        .authentication
        .as_ref()
        .map(|a| a.credentials(|n| values.get(n).cloned()))
        .transpose()
        .map_err(|e| anyhow!("proxy {}: {e}", proxy.id))?;
    let trust = cfg.roots(proxy.trust_store.as_deref())?;
    let proxy_trust = proxy.trust_store.as_ref().map(|_| ProxyTrust {
        pem: trust.pem.clone().unwrap_or_default(),
        mozilla_roots: trust.mozilla_roots,
    });
    let route = http_route(proxy, credentials.clone(), proxy_trust)
        .map_err(|e| anyhow!("proxy {}: {e:#}", proxy.id))?;
    Ok((route, credentials, trust))
}

impl Prepared {
    /// Resolves `cfg`'s secrets (the module config's and the proxy's) from `env` and builds the
    /// route core would build for them, on `base` (the client's timeouts and test overrides).
    pub fn new(cfg: &RunConfig, module_config: &Value, base: &HttpOptions, env: &Env) -> Result<Self> {
        // As core refuses on save: a credential belongs in a secret, not in the config (or the
        // database, which keeps the provider's location).
        if let Some(path) = find_literal(module_config) {
            bail!(
                "config.{path} may hold a credential in clear; store it as a secret and write ${{secret:name}} there"
            );
        }
        // A plain header is sent across redirects, so a secret there would follow one to another
        // host.
        if let Some(path) = find_secret_in_literal_header(module_config) {
            bail!(
                "config.{path} is sent across redirects, so it can't hold a ${{secret:…}} reference; put the secret in another header"
            );
        }
        if let Some(p) = &cfg.proxy {
            validate_proxy_auth(p)?;
        }
        let names = provider_secret_names(cfg, module_config)?;
        let values = read_secrets(&names, env)?;
        let config = secrets::resolve(module_config, &values)
            .map_err(|e| anyhow!("config: {e}"))?
            .config;
        let roots = cfg.roots(cfg.trust_store.as_deref())?;
        let mut http = HttpOptions {
            trust_store: roots.pem,
            mozilla_roots: roots.mozilla_roots,
            ..base.clone()
        };
        let (route, dns_proxy) = match &cfg.proxy {
            None => {
                http.proxy = None;
                ("direct".to_owned(), None)
            }
            Some(proxy) => {
                let (http_proxy, credentials, trust) = resolve_proxy(cfg, proxy, &values)?;
                http.proxy = Some(http_proxy);
                let stream = ProxyDialer::stream_route(
                    &ProxyRef {
                        def: proxy.clone(),
                        trust,
                        // A run reports no reach.
                        epoch: 0,
                    },
                    credentials,
                )
                .map_err(|e| anyhow!("proxy {}: {e}", proxy.id))?;
                (describe(proxy), Some((proxy.id.clone(), stream)))
            }
        };
        Ok(Self {
            config,
            http,
            route,
            dns_proxy,
        })
    }

    /// The DNS server client of a lookup module: core's, through the proxy when there is one.
    pub fn dns_client(&self) -> Arc<dyn DnsServerClient> {
        let mut opts = self.http.clone();
        let proxy = self.dns_proxy.as_ref().map(|(id, route)| {
            opts.dialer = Some(Dialers(Arc::new(OneProxy {
                id: id.clone(),
                route: route.clone(),
            })));
            id.clone()
        });
        Arc::new(DnsVia {
            inner: picket_core::lookups::clients::CoreDns::new(&opts),
            proxy,
        })
    }
}

/// Validated SQS trigger ready to poll: its SDK client on Core's transport, parsed match
/// conditions, intervals, and route description.
pub struct PreparedSqs {
    pub client: QueueClient,
    pub queue_url: String,
    pub conditions: Vec<Condition>,
    pub backstop: DurationStr,
    pub min_interval: DurationStr,
    pub route: String,
}

impl PreparedSqs {
    /// Validates `sqs` with Core's SQS queue and trigger rules, resolves its secrets from `env`,
    /// and builds Core's SQS client on `base`.
    pub fn new(
        cfg: &RunConfig,
        sqs: &SqsConfig,
        module_config: &Value,
        receives_sqs_messages: bool,
        base: &HttpOptions,
        env: &Env,
    ) -> Result<Self> {
        let Some((region, _, _)) = parse_queue_url(&sqs.queue_url) else {
            bail!("sqs.queue_url must be https://sqs.<region>.amazonaws.com/<12-digit account>/<queue name>");
        };
        if !is_valid_sqs_access_key_id(&sqs.access_key_id) {
            bail!(
                "sqs.access_key_id must be an access key id (16 to 128 letters and digits) or a ${{secret:name}} reference"
            );
        }
        if !picket_download::is_secret_ref(&sqs.secret_access_key) {
            bail!("sqs.secret_access_key takes a ${{secret:name}} reference");
        }
        if sqs.conditions.len() > MAX_SQS_MATCH {
            bail!("sqs.match allows at most {MAX_SQS_MATCH} conditions");
        }
        let mut conditions = Vec::with_capacity(sqs.conditions.len());
        for (i, cond) in sqs.conditions.iter().enumerate() {
            conditions.push(sqs::condition(cond).map_err(|why| anyhow!("sqs.match[{i}]: {why}"))?);
        }
        if receives_sqs_messages {
            if !is_valid_sqs_min_interval(sqs.min_interval) {
                bail!("sqs.min_interval must be 0s–7d");
            }
        } else if !is_valid_trigger_interval(sqs.min_interval) {
            bail!("sqs.min_interval must be 1m–7d");
        }
        if !is_valid_trigger_interval(sqs.backstop) {
            bail!("sqs.backstop must be 1m–7d");
        }
        if let Some(p) = &sqs.proxy {
            validate_proxy_auth(p)?;
        }

        let keys_json = json!({
            "access_key_id": sqs.access_key_id,
            "secret_access_key": sqs.secret_access_key,
        });
        let mut sqs_names = secrets::referenced_names(&keys_json).map_err(|e| anyhow!("sqs: {e}"))?;
        sqs_names.extend(proxy_secret_names(sqs.proxy.as_ref()));
        sqs_names.sort();
        sqs_names.dedup();

        // Check for env-var collisions across the whole config (provider + SQS).
        let mut all_names = provider_secret_names(cfg, module_config)?;
        all_names.extend(sqs_names.iter().cloned());
        all_names.sort();
        all_names.dedup();
        check_secret_collisions(&all_names)?;

        let values = read_secrets(&sqs_names, env)?;
        let resolved = secrets::resolve(&keys_json, &values)
            .map_err(|e| anyhow!("sqs: {e}"))?
            .config;
        let access_key_id = resolved["access_key_id"].as_str().unwrap_or_default().to_owned();
        let secret_access_key = resolved["secret_access_key"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        if access_key_id.is_empty() || secret_access_key.is_empty() {
            bail!("sqs AWS credentials must not be empty");
        }

        // Core's SQS queues keep the public roots (while preserving testkit `extra_roots`).
        let roots = Roots::default();
        let mut http_opts = HttpOptions {
            trust_store: roots.pem,
            mozilla_roots: roots.mozilla_roots,
            proxy: None,
            ..base.clone()
        };
        let route = match &sqs.proxy {
            None => "direct".to_owned(),
            Some(proxy) => {
                let (http_proxy, _, _) = resolve_proxy(cfg, proxy, &values)?;
                http_opts.proxy = Some(http_proxy);
                describe(proxy)
            }
        };
        let http = Http::new(http_opts).context("cannot build the SQS HTTP client")?;
        let client = QueueClient::new(
            sqs.queue_url.clone(),
            region,
            http,
            access_key_id,
            secret_access_key,
        )
        .ok_or_else(|| anyhow!("cannot build the SQS client"))?;

        Ok(Self {
            client,
            queue_url: sqs.queue_url.clone(),
            conditions,
            backstop: sqs.backstop,
            min_interval: sqs.min_interval,
            route,
        })
    }
}

/// `socks5 192.0.2.1:1080 (proxy corp)`.
fn describe(p: &ProxyDef) -> String {
    let kind = match p.protocol {
        ProxyProtocol::Socks5 => "socks5",
        ProxyProtocol::Http => "http",
        ProxyProtocol::Https => "https",
        ProxyProtocol::MtlsTunnel => "mtls_tunnel",
    };
    format!("{kind} {} (proxy {})", p.address, p.id)
}

/// Dials the run's one proxy (core's `ProxyDialer` reads its proxies from the configuration).
struct OneProxy {
    id: String,
    route: StreamRoute,
}

impl Dialer for OneProxy {
    fn dial(
        &self,
        proxy: &str,
        destination: std::net::SocketAddr,
        deadline: tokio::time::Instant,
    ) -> futures_util::future::BoxFuture<'static, std::io::Result<Tunnel>> {
        let route = (proxy == self.id).then(|| self.route.clone());
        let proxy = proxy.to_owned();
        Box::pin(async move {
            let route =
                route.ok_or_else(|| std::io::Error::other(format!("proxy {proxy} isn't configured")))?;
            route
                .connect(Destination::Address(destination), deadline)
                .await
                .map_err(|e| std::io::Error::other(format!("proxy {proxy}: {e}")))
        })
    }

    fn http_outcome(&self, _proxy: &str, _epoch: u64, _answered: bool) {}
}

/// Core's DNS server client, every query through the run's proxy when there is one: core
/// dials a server through the proxy its upstream group names, and the run's proxy stands in for
/// it. A plain (`udp`, `tcp`) server then fails: nothing goes direct.
struct DnsVia {
    inner: picket_core::lookups::clients::CoreDns,
    proxy: Option<String>,
}

#[async_trait::async_trait]
impl DnsServerClient for DnsVia {
    async fn query(
        &self,
        server: &DnsServer,
        query: &[u8],
        timeout: Duration,
    ) -> Result<Vec<u8>, DnsClientError> {
        match &self.proxy {
            None => self.inner.query(server, query, timeout).await,
            Some(p) => {
                let server = DnsServer {
                    proxy: Some(p.clone()),
                    ..server.clone()
                };
                self.inner.query(&server, query, timeout).await
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(vars: &[(&str, &str)]) -> Env {
        let vars: BTreeMap<String, OsString> =
            vars.iter().map(|(k, v)| ((*k).to_owned(), (*v).into())).collect();
        Arc::new(move |k| vars.get(k).cloned())
    }

    #[test]
    fn secret_names_map_to_environment_variables() {
        assert_eq!(env_name("api_key"), "PICKET_SECRET_API_KEY");
        assert_eq!(env_name("corp-proxy.pw"), "PICKET_SECRET_CORP_PROXY_PW");
    }

    #[test]
    fn secrets_come_from_a_variable_or_a_file() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("pw");
        std::fs::write(&file, "from-file-value\n").unwrap();
        let e = env(&[
            ("PICKET_SECRET_TOKEN", "from-env-value"),
            ("PICKET_SECRET_PW_FILE", file.to_str().unwrap()),
        ]);
        let got = read_secrets(&["pw".into(), "token".into()], &e).unwrap();
        assert_eq!(got["token"], "from-env-value");
        assert_eq!(got["pw"], "from-file-value");

        let err = read_secrets(&["missing".into()], &e).unwrap_err().to_string();
        assert!(err.contains("${secret:missing}"), "{err}");
        assert!(err.contains("PICKET_SECRET_MISSING_FILE"), "{err}");

        // `key_file`'s variable is `key`'s file fallback.
        let err = read_secrets(&["key".into(), "key_file".into()], &e)
            .unwrap_err()
            .to_string();
        assert!(err.contains("both read PICKET_SECRET_KEY_FILE"), "{err}");
    }
}
