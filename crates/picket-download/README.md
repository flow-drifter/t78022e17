# picket-download

The host side of download modules. A module is written against `picket-provider-sdk` alone
([its README](../picket-provider-sdk/README.md)); this crate gives it what the SDK's traits
promise:

- `client::Http`, the HTTP client a check's `Ctx` holds: reqwest over rustls with the Mozilla
  roots or the provider's trust store, core's resolver (an encrypted upstream group by IP), the
  provider's proxy route and its checks, redirects (followed, or returned if the request
  says so), credential scoping and deadlines. It implements the SDK's `download::HttpClient`. A
  redirect may lead to any address, also one in the home network: the request is sent only once
  the server there has shown a certificate that is trusted for the redirect's host.
- `Registry`, the download modules by id: those a build links and the plugins. Core registers the
  built-in modules (`providers/download/`); a build adds its own (`fixtures/provider-workspace`).
- `Plugin`, which stands in for a module that is a program of its own, whether or not the program is
  there. It answers from what the program said earlier; a `Runner` runs it.

The module contract (`DownloadModule`, `Ctx`, staging, `Req`/`Resp`) is re-exported from the
SDK. With the `testkit` feature, `testkit::http_options` points this client at the SDK's test
server, so a test drives the real transport under real host names.

## A fake SQS queue

`testkit::SqsTestQueue` answers the SQS client of core and of `picket-provider-run`: receives in batches
of ten, redelivery, attributes, deletes that fail in each of SQS's ways, and answers held back until the
test goes on. It works out the SigV4 signature of every request again and notes a wrong one in
`bad_auth`. Core's and the runner's tests use it.

Use it in a test that runs a module through the runner, in a crate that may depend on `picket-download`
(not the module's: [its own tests](../picket-provider-sdk/README.md#sqs-notification-payloads) give the
check its messages with `Ctx::with_sqs`):

```rust
use picket_download::testkit::{SQS_HOST, SqsTestQueue, http_options};

// The runner's config: this `sqs.queue_url`, and secrets with the same access key.
let url = format!("https://{SQS_HOST}/123456789012/lists");
let queue = Arc::new(Mutex::new(SqsTestQueue::new(&url, "AKIDTEST", "test-secret-key")));
let q = queue.clone();
let srv = TestServer::start(&[SQS_HOST, "lists.example"], move |s| match s.host.as_str() {
    SQS_HOST => q.lock().unwrap().handle(s),
    _ => Reply::ok("a.example\n"),
})
.await;
let runner = Runner::new(modules).with_http_options(http_options(&srv));
// … start `collect`, then:
queue.lock().unwrap().push_body("m1", r#"{"group": "a"}"#);
```

Run `cargo nextest run --locked -p picket-download`.
