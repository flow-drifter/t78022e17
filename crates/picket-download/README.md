# picket-download

The host side of download modules. A module is written against `picket-provider-sdk` alone
([its README](../picket-provider-sdk/README.md)); this crate gives it what the SDK's traits
promise:

- `client::Http`, the HTTP client a check's `Ctx` holds: reqwest over rustls with the Mozilla
  roots or the provider's trust store, core's resolver (an encrypted upstream group by IP), the
  provider's proxy route and its checks, redirects, credential scoping and deadlines. It
  implements the SDK's `download::HttpClient`. A redirect may lead to any address, also one in
  the home network: the request is sent only once the server there has shown a certificate that
  is trusted for the redirect's host.
- `Registry`, the download modules a build links, by id. Core registers the built-in modules
  (`providers/download/`); a build adds its own (`fixtures/provider-workspace`).

The module contract (`DownloadModule`, `Ctx`, staging, `Req`/`Resp`) is re-exported from the
SDK. With the `testkit` feature, `testkit::http_options` points this client at the SDK's test
server, so a test drives the real transport under real host names.

Run `cargo nextest run --locked -p picket-download`.
