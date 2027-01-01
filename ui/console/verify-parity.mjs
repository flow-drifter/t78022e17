import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { chromium, firefox } from "playwright-core";
import { build } from "vite";

async function buildConsoleHtml(extensions) {
  const result = await build({
    configFile: "console/vite.config.ts",
    logLevel: "error",
    build: { write: false },
    plugins: [{
      name: "test-extension-builds",
      transform(code, id) {
        if (id !== "\0review-data") return;
        const start = code.indexOf("export const extensions = ");
        const end = code.indexOf("; export default ", start);
        if (start < 0 || end < 0) throw new Error("Unexpected virtual:review-data format");
        return code.slice(0, start) + `export const extensions = ${JSON.stringify(extensions)}` + code.slice(end);
      },
    }],
  });
  return [result].flat()[0].output.find((f) => f.fileName === "Picket.html").source;
}

const engine = process.argv.includes("--firefox") ? firefox : chromium;
const browser = await engine.launch();
try {
  const errors = [];
  const page = await browser.newPage({ viewport: { width: 1280, height: 860 } });
  page.on("pageerror", (e) => errors.push(e.message));
  page.setDefaultTimeout(8000);
  const open = (route) => page.goto(new URL("../../target/console/Picket.html#" + route, import.meta.url).href);
  const at = (selector) => page.locator(selector);
  const field = (name) => page.getByLabel(name, { exact: true }).first();
  const click = (name) => page.getByRole("button", { name, exact: true }).click();
  const tab = (name) => page.getByRole("tab", { name, exact: true }).click();
  const choose = async (label, name) => {
    await field(label).click();
    await page.getByRole("option", { name, exact: true }).click();
  };
  await open("administration");
  await field("Core hostnames").fill("core.dns.home.arpa");
  await click("Apply Changes");
  assert.match(await at(".access-fields [role=alert]").innerText(), /wildcard/);
  await field("Core hostnames").fill("console.home.arpa");
  await field("Encrypted DNS hostname").fill("resolver.home.arpa");
  await click("Apply Changes");
  await at(".access-fields .inline-footer").waitFor({ state: "hidden" });
  assert.equal(await field("Core hostnames").inputValue(), "console.home.arpa");
  await open("browser-integration");
  const downloadWarning = at(".browser-integration .note.amber");
  assert.equal(await downloadWarning.count(), 0);
  assert.deepEqual(await at(".extension-address code").allInnerTexts(), [
    "https://resolver.home.arpa:9853",
    "https://resolver.home.arpa:9853/dns-query",
  ]);
  assert.match(await at(".subscription:not(.extension-address) code").innerText(), /^https:\/\/console.home.arpa:8444\//);
  await open("unifi-devices/new");
  const connection = at(".inspector .subscription code");
  await connection.first().waitFor();
  const setup = await connection.allInnerTexts();
  assert.equal(setup[0], "https://console.home.arpa:7443");
  assert.match(setup[1], /^SHA256:/);
  await field("Name").fill("New office");
  await field("Key fingerprint").fill("SHA256:" + "B".repeat(42) + "A");
  await click("Register gateway");
  await page.getByText("Waiting for the first report from this edge.").waitFor();
  assert.deepEqual(await connection.allInnerTexts(), setup);
  await tab("Performance");
  assert.match(await at(".inspector").innerText(), /Waiting for the first gateway report/);
  console.log("Core names, download links and first connection passed");

  const gateway = "unifi-devices/5d1c7a40-3b8e-4f26-9a71-6e0b52c4d9";
  await open(gateway + "32");
  await page.getByText(/Picket edge .* last reported/).first().waitFor();
  assert.equal(await connection.count(), 0);
  await tab("Performance");
  const bars = at(".edge-metric .bar-stack span");
  await bars.first().waitFor();
  const old = await bars.count();
  await open(gateway + "01/activity");
  await click("Client requests");
  assert.equal(await at(".edge-metric").count(), 0);
  await tab("Performance");
  await bars.first().waitFor();
  assert.ok((await bars.count()) > old);
  assert.match(page.url(), /\/performance/);
  assert.equal(await field("DNS traffic").count(), 0);
  assert.ok(await bars.evaluateAll((nodes) => nodes.every((el) => getComputedStyle(el).backgroundColor !== "rgba(0, 0, 0, 0)")));
  const median = await at(".edge-metric .under").innerText();
  await click("99th percentile");
  assert.notEqual(await at(".edge-metric .under").innerText(), median);
  console.log("Gateway performance, traffic scope and offline periods passed");

  await open("feeds/hagezi-adblock-tif/records");
  const rule = at(".records .record-info-trigger").first();
  const popup = at(".record-info");
  await at(".records .rule-text").first().hover();
  await rule.focus();
  assert.equal(await popup.count(), 0);
  await rule.press("Enter");
  assert.match(await popup.innerText(), /adblock\/tif\.txt/);
  assert.doesNotMatch(await popup.innerText(), /Source line/);
  await page.keyboard.press("Escape");
  await popup.waitFor({ state: "hidden" });
  await rule.click();
  await page.mouse.move(0, 0);
  await popup.waitFor();
  await rule.click();
  await popup.waitFor({ state: "hidden" });
  const phone = await browser.newPage({ hasTouch: true, viewport: { width: 320, height: 660 } });
  phone.on("pageerror", (e) => errors.push(e.message));
  phone.setDefaultTimeout(6000);
  try {
    await phone.goto(page.url());
    await phone.locator(".records .record-info-trigger").first().tap();
    await phone.locator(".record-info").waitFor();
    await phone.locator(".panel-head").tap();
    await phone.locator(".record-info").waitFor({ state: "hidden" });
  } finally {
    await phone.close();
  }
  await open("feeds/hagezi-adblock-pro");
  await at("summary").filter({ hasText: "Recent updates" }).click();
  assert.match(await at(".check-history").innerText(), /Held[\s\S]*Accepted/);
  await open("alerts/102/evidence");
  await at(".evidence-record").waitFor();
  assert.match(await at(".inspector").innerText(), /Answer\s*0\.0\.0\.0/);
  assert.doesNotMatch(await at(".inspector").innerText(), /Returned DNS records|60 IN A/);
  await page.getByRole("link", { name: "View query", exact: true }).click();
  await page.getByText("Recorded decision", { exact: true }).waitFor();
  assert.match(await at(".inspector").innerText(), /Network default/);
  console.log("Rule hints, feed updates and recorded answers passed");

  await open("upstream-groups/cloudflare-security");
  const health = at(".inspector .section").filter({ hasText: "Endpoint health" });
  const statuses = health.locator(".linkrow small");
  await health.waitFor();
  assert.match(await health.innerText(), /No IPv6 route/);
  assert.deepEqual(await statuses.allInnerTexts(), ["No data", "No data", "Skipped", "Skipped", "No data"]);
  await choose("Health source", "Online Office");
  assert.match(await health.innerText(), /No IPv4 route/);
  assert.deepEqual(await statuses.allInnerTexts(), ["Skipped", "Skipped", "No data", "No data", "Skipped"]);
  await health.locator(".linkrow").first().click();
  await choose("Health source", "Online Office");
  await health.getByText(/Skipped · No IPv4 route/).waitFor();
  await open("upstream-groups/cloudflare-security");
  await choose("Health source", "Picket Core");
  assert.deepEqual(await statuses.allInnerTexts(), new Array(5).fill("No data"));
  await choose("Health source", "Offline Cabin gateway");
  assert.deepEqual(await statuses.allInnerTexts(), new Array(5).fill("Offline"));
  await choose("Health source", "Online Home gateway");
  await open("upstream-groups/cloudflare/settings");
  await at("summary").filter({ hasText: "Advanced" }).click();
  await choose("Proxy", "Outbound proxy");
  await click("Apply Changes");
  await tab("Overview");
  await health.getByText("Via Outbound proxy").waitFor();
  assert.deepEqual(await statuses.allInnerTexts(), new Array(5).fill("No data"));
  await health.locator(".linkrow").first().click();
  await health.getByText("No recorded queries for this endpoint.").waitFor();
  assert.match(await health.innerText(), /Via Outbound proxy/);
  await open("proxies/outbound-proxy/settings");
  await choose("Gateway access", "No gateways");
  await click("Apply Changes");
  await at(".inspector .inline-footer").waitFor({ state: "hidden" });
  await open("upstream-groups/cloudflare");
  await health.getByText("Proxy access is disabled.").waitFor();
  assert.deepEqual(await statuses.allInnerTexts(), new Array(5).fill("Skipped"));
  await choose("Health source", "Picket Core");
  assert.deepEqual(await statuses.allInnerTexts(), new Array(5).fill("No data"));
  console.log("Gateway, Core and proxied endpoint routes passed");

  await open("upstream-groups/cloudflare-security/settings");
  assert.match(await field("Preset").innerText(), /Cloudflare Security/);
  assert.match(await at(".inspector").innerText(), /5 of 5 included/);
  await open("upstreams/quad9-dot/settings");
  await choose("Preset", "Cloudflare Security");
  await at("summary").filter({ hasText: "Connection details" }).click();
  const inputs = await at(".inspector input").evaluateAll((nodes) => nodes.map((el) => el.value));
  assert.ok(inputs.includes("1.1.1.2") && inputs.includes("security.cloudflare-dns.com"), inputs.join(", "));
  await click("Cancel");
  await open("lookup-providers/3dd91e3a-52e5-4275-a015-4f73b0e7813d/settings");
  await choose("Preset", "Cloudflare Security");
  assert.match(await field("Preset").innerText(), /Cloudflare Security/);
  assert.deepEqual(errors, []);
  console.log(engine.name(), "Cloudflare Security presets passed");

  const sampleBuild = (browserName, ext, content) => {
    const body = Buffer.from(content);
    const file = `picket-browser-extension-0.1.0-test-${browserName}${ext}`;
    return {
      browser: browserName,
      version: "0.1.0-test",
      file,
      path: `/browser-extension/${file}`,
      size: body.length,
      sha256: createHash("sha256").update(body).digest("hex"),
      href: `data:application/octet-stream;base64,${body.toString("base64")}`,
    };
  };
  const packagedBuilds = [
    sampleBuild("brave", ".zip", "brave-test-package"),
    sampleBuild("firefox", ".xpi", "firefox-test-package"),
  ];
  const unavailableBuilds = packagedBuilds.map((item) => ({ ...item, href: null }));
  const packagedHtml = await buildConsoleHtml(packagedBuilds);
  const unavailableHtml = await buildConsoleHtml(unavailableBuilds);
  await page.route(/^https?:\/\/console\.example\//, (route) => {
    const { pathname } = new URL(route.request().url());
    if (pathname === "/packaged") return route.fulfill({ body: packagedHtml, contentType: "text/html" });
    if (pathname === "/unavailable") return route.fulfill({ body: unavailableHtml, contentType: "text/html" });
    return route.fulfill({ status: 404, body: "" });
  });
  const expectedDownloads = packagedBuilds.map(({ file, href }) => ({ file, href }));
  for (const protocol of ["http", "https"]) {
    await page.goto(protocol + "://console.example/packaged#browser-integration");
    await at(".extension-build").first().waitFor();
    const downloads = at(".extension-build a[download]");
    assert.equal(await downloads.count(), packagedBuilds.length);
    assert.deepEqual(
      await downloads.evaluateAll((links) => links.map((a) => ({ file: a.getAttribute("download"), href: a.getAttribute("href") }))),
      expectedDownloads,
    );
    if (protocol === "http") {
      assert.equal(await downloadWarning.count(), 1);
      assert.match(await downloadWarning.innerText(), /checksum.*HTTPS before downloading/s);
      assert.equal(await at(".browser-integration .note.amber ~ .extension-build a[download]").count(), packagedBuilds.length);
      const warningBox = await downloadWarning.boundingBox();
      const firstLinkBox = await downloads.first().boundingBox();
      assert.ok(warningBox && firstLinkBox && warningBox.y + warningBox.height <= firstLinkBox.y + 1);
    } else {
      assert.equal(await downloadWarning.count(), 0);
    }
  }
  for (const protocol of ["http", "https"]) {
    await page.goto(protocol + "://console.example/unavailable#browser-integration");
    await at(".extension-build").first().waitFor();
    assert.equal(await at(".extension-build").count(), unavailableBuilds.length);
    assert.equal(await at(".extension-build a[download]").count(), 0);
    assert.equal(await downloadWarning.count(), 0);
    assert.equal(await at(".extension-build").filter({ hasText: "Build unavailable" }).count(), unavailableBuilds.length);
  }
  assert.deepEqual(errors, []);
  console.log(engine.name(), "extension download warnings passed");
} finally {
  await browser.close();
}
