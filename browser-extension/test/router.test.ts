import { beforeEach, describe, expect, it, vi } from 'vitest';

import { EdgeClient, sessionClockStore, type FetchLike } from '../src/background/edge-client';
import { allowForEntry, Router, type RouterDeps } from '../src/background/router';
import { describeError } from '../src/shared/api';
import { send } from '../src/shared/messages';
import { DETECTION_PERMISSIONS } from '../src/shared/permissions';
import { loadSettings, saveSettings } from '../src/shared/settings';
import fake, { BASE, EXTENSION_ID, resetFakeBrowser } from './fake-browser';

const EDGE = 'https://dns.home.arpa:9853';

/** Replies carry the edge's `Date`, as the edge's do (this device's time, unless set). */
function dated(r: Response): Response {
  if (!r.headers.has('date')) {
    r.headers.set('date', new Date().toUTCString());
  }
  return r;
}

function setup(respond: (url: string, init: RequestInit) => Response = () => Response.json([])) {
  const fetch = vi.fn<FetchLike>(async (url, init) => dated(respond(url, init)));
  const client = new EdgeClient({ origin: EDGE, fetch, clockStore: sessionClockStore(fake.storage.session, EDGE) });
  const deps: RouterDeps = {
    extensionId: EXTENSION_ID,
    extensionBase: BASE,
    loadSettings,
    saveSettings,
    hasPermissions: (p) => fake.permissions.contains(p),
    detectionAfterRestart: async () => fake.storage.session.data.get('detectionAfterRestart') === true,
    client: vi.fn(() => client),
    tabBlocks: vi.fn(async () => [{ host: 'ads.example', kind: 'dns' as const, blockId: 'abcdefgh', at: 1 }]),
    reloadAfterAllow: vi.fn(async () => undefined),
    allowsChanged: vi.fn(),
  };
  const router = new Router(deps);
  fake.runtime.onMessage.addListener((m, s) => router.handle(m, s));
  return { router, deps, fetch, client };
}

async function configure(): Promise<void> {
  await saveSettings({ edgeUrl: EDGE, coreUrl: 'https://core.home.arpa:8443/' });
  fake.granted.origins.add('https://dns.home.arpa/*');
}

beforeEach(resetFakeBrowser);

describe('who may send', () => {
  it("answers only this extension's pages, and only known requests", async () => {
    const { router } = setup();
    const req = { type: 'getState' };
    expect(await router.handle(req, { id: 'other-extension', url: `${BASE}popup.html` })).toMatchObject({ ok: false });
    expect(await router.handle(req, { id: EXTENSION_ID, url: 'https://evil.example/' })).toMatchObject({ ok: false });
    expect(await router.handle(req, { id: EXTENSION_ID })).toMatchObject({ ok: false });
    expect(await router.handle({ type: 'drop tables' }, { id: EXTENSION_ID, url: `${BASE}popup.html` })).toMatchObject({
      ok: false,
      error: { kind: 'request' },
    });
    expect(await router.handle(req, { id: EXTENSION_ID, url: `${BASE}popup.html` })).toMatchObject({ ok: true });
  });
});

describe('message passing from a page', () => {
  it('reports state: settings, edge access and detection', async () => {
    setup();
    expect(await send({ type: 'getState' })).toEqual({
      ok: true,
      value: { edgeUrl: null, coreUrl: null, edgeAccess: false, detection: false, detectionAfterRestart: false },
    });
    await configure();
    fake.granted.permissions.add('webRequest');
    fake.granted.origins.add('<all_urls>');
    expect(await send({ type: 'getState' })).toEqual({
      ok: true,
      value: { edgeUrl: EDGE, coreUrl: 'https://core.home.arpa:8443/', edgeAccess: true, detection: true, detectionAfterRestart: false },
    });
    // Granted on Brave since its last start: detection waits for the next one.
    fake.storage.session.data.set('detectionAfterRestart', true);
    expect(await send({ type: 'getState' })).toMatchObject({ ok: true, value: { detection: true, detectionAfterRestart: true } });
    expect(DETECTION_PERMISSIONS).toEqual({ permissions: ['webRequest'], origins: ['<all_urls>'] });
  });

  it('saves settings after checking them', async () => {
    setup();
    expect(await send({ type: 'saveSettings', edgeUrl: 'http://dns.home.arpa', coreUrl: '' })).toMatchObject({
      ok: false,
      error: { kind: 'request' },
    });
    expect(fake.storage.local.data.size).toBe(0);
    const r = await send({ type: 'saveSettings', edgeUrl: 'dns.home.arpa:9853', coreUrl: '' });
    expect(r).toMatchObject({ ok: true, value: { edgeUrl: EDGE, coreUrl: null, edgeAccess: false } });
  });

  it('needs an edge URL and its host permission before calling the edge', async () => {
    const { fetch } = setup();
    expect(await send({ type: 'listAllows' })).toMatchObject({ ok: false, error: { kind: 'not_configured' } });
    await saveSettings({ edgeUrl: EDGE, coreUrl: null });
    expect(await send({ type: 'testEdge' })).toMatchObject({ ok: false, error: { kind: 'permission' } });
    expect(fetch).not.toHaveBeenCalled();
    fake.granted.origins.add('https://dns.home.arpa/*');
    expect(await send({ type: 'testEdge' })).toEqual({ ok: true, value: { allows: [], skewMs: 0 } });
    expect(fetch).toHaveBeenCalledTimes(1);
  });

  it("creates allows ending the chosen time from the edge's now, learnt first when unknown", async () => {
    // This device's clock is an hour behind the edge's.
    const edgeNow = () => Date.now() + 3_600_000;
    const created = [
      { allow_id: 'a-1', kind: 'dns', target: 'ads.example', expires_at: 2, retry_after_s: 30 },
      { allow_id: 'a-2', kind: 'dns', target: 'CDN.example.', subdomains: true, expires_at: 2, retry_after_s: 0 },
      { allow_id: 'a-3', kind: 'ip', target: '100.100.100.100', expires_at: 2, retry_after_s: 0 },
      { allow_id: 'a-0', kind: 'dns', target: 'older.example', expires_at: 2 },
    ];
    const { fetch, deps } = setup((_url, init) =>
      Response.json(init.method === 'GET' ? [] : created, { headers: { date: new Date(edgeNow()).toUTCString() } }),
    );
    await configure();
    const r = await send({
      type: 'createAllows',
      durationS: 3600,
      entries: [
        { kind: 'dns', blockId: 'abcdefgh', name: 'ads.example', subdomains: false },
        { kind: 'dns', blockId: 'ijklmnop', name: 'cdn.example', subdomains: true },
        { kind: 'ip', ip: '100.100.100.100' },
      ],
    });
    // A GET learnt the edge's clock before the PATCH computed expires_at from it.
    expect(fetch.mock.calls.map((c) => c[1].method)).toEqual(['GET', 'PATCH']);
    const until = Math.floor(edgeNow() / 1000) + 3600;
    const body = JSON.parse(fetch.mock.calls[1]?.[1].body as string) as { expires_at: number }[];
    expect(body.map((e) => Object.fromEntries(Object.entries(e).filter(([k]) => k !== 'expires_at')))).toEqual([
      { block_id: 'abcdefgh' },
      { block_id: 'ijklmnop', subdomains: true },
      { ip: '100.100.100.100' },
    ]);
    for (const e of body) {
      expect(Math.abs(e.expires_at - until)).toBeLessThanOrEqual(2);
    }
    expect(r).toMatchObject({ ok: true, value: { allows: created, created: created.slice(0, 3) } });
    if (r.ok) {
      expect(Math.abs(r.value.skewMs - 3_600_000)).toBeLessThanOrEqual(1500);
      expect(r.value.requestedUntil).toBe(body[0]?.expires_at);
    }
    expect(deps.allowsChanged).toHaveBeenCalledTimes(1);
    // While the learnt skew is fresh, the next allow needs no GET.
    await send({ type: 'createAllows', durationS: 900, entries: [{ kind: 'ip', ip: '100.100.100.100' }] });
    expect(fetch.mock.calls.map((c) => c[1].method)).toEqual(['GET', 'PATCH', 'PATCH']);
  });

  it('after a background restart, a device clock 2 h behind no longer sends a past expires_at shown as success', async () => {
    // The review's EX1 scenario (target-review-ext-opus zz-review.test.ts): a fresh client, the
    // edge's Date 2 h ahead, and an edge that answers a past expires_at with the other allows.
    const edgeNowMs = () => Date.now() + 2 * 3600 * 1000;
    const { fetch } = setup(() => new Response('[]', { headers: { 'content-type': 'application/json', date: new Date(edgeNowMs()).toUTCString() } }));
    await configure();
    fake.sender = { url: `${BASE}block.html`, tabId: 1 };
    const r = await send({ type: 'createAllows', durationS: 900, entries: [{ kind: 'dns', blockId: 'abcdefgh', name: 'ads.example', subdomains: false }] });
    expect(fetch.mock.calls.map((c) => c[1].method)).toEqual(['GET', 'PATCH']);
    const sent = JSON.parse(fetch.mock.calls[1]?.[1].body as string) as { expires_at: number }[];
    expect(Math.abs((sent[0]?.expires_at ?? 0) - (Math.floor(edgeNowMs() / 1000) + 900))).toBeLessThanOrEqual(2);
    // This edge still lists no allow for it: an error, never "Allowed until …".
    expect(r).toMatchObject({ ok: false, error: { kind: 'not_applied', index: 0 } });
  });

  it("uses the edge's time however far this device's clock is off (8 days ahead)", async () => {
    // Recheck R1: a skew past a week was ignored, and the device's clock used instead.
    const edgeNowMs = () => Date.now() - 8 * 86_400_000;
    const { fetch } = setup((_url, init) => {
      const date = new Date(edgeNowMs()).toUTCString();
      if (init.method === 'GET') {
        return Response.json([], { headers: { date } });
      }
      const sent = (JSON.parse(init.body as string) as { expires_at: number }[])[0]?.expires_at ?? 0;
      // An edge clamps to the profile's max_duration (24 h here) by its own clock.
      const until = Math.min(sent, Math.floor(edgeNowMs() / 1000) + 86_400);
      return Response.json([{ allow_id: 'a-1', kind: 'dns', target: 'ads.example', expires_at: until, retry_after_s: 0 }], { headers: { date } });
    });
    await configure();
    const r = await send({ type: 'createAllows', durationS: 900, entries: [{ kind: 'dns', blockId: 'abcdefgh', name: 'ads.example', subdomains: false }] });
    expect(fetch.mock.calls.map((c) => c[1].method)).toEqual(['GET', 'PATCH']);
    const body = JSON.parse(fetch.mock.calls[1]?.[1].body as string) as { expires_at: number }[];
    expect(Math.abs((body[0]?.expires_at ?? 0) - (Math.floor(edgeNowMs() / 1000) + 900))).toBeLessThanOrEqual(2);
    expect(r).toMatchObject({ ok: true, value: { created: [{ allow_id: 'a-1' }] } });
  });

  it("refuses an allow when the edge's time can't be learned, rather than use this device's clock", async () => {
    const { fetch } = setup(() => {
      const r = Response.json([]);
      r.headers.set('date', 'not a date');
      return r;
    });
    await configure();
    const r = await send({ type: 'createAllows', durationS: 900, entries: [{ kind: 'ip', ip: '100.100.100.100' }] });
    expect(r).toMatchObject({ ok: false, error: { kind: 'no_edge_time' } });
    if (!r.ok) {
      expect(describeError(r.error)).toContain('Nothing was changed');
    }
    expect(fetch.mock.calls.map((c) => c[1].method)).toEqual(['GET']);
  });

  it('treats a 200 without an allow for a requested entry as an error', async () => {
    // As when expires_at was already past on the edge: that only revokes, and the reply lists
    // the device's other allows.
    const { deps } = setup((_url, init) =>
      Response.json(init.method === 'GET' ? [] : [{ allow_id: 'a-9', kind: 'dns', target: 'other.example', expires_at: 2 }]),
    );
    await configure();
    const one = await send({ type: 'createAllows', durationS: 900, entries: [{ kind: 'dns', blockId: 'abcdefgh', name: 'ads.example', subdomains: false }] });
    expect(one).toMatchObject({ ok: false, error: { kind: 'not_applied', index: 0 } });
    if (!one.ok) {
      expect(one.error.message).toBe('The edge lists no allow for ads.example, so it is still blocked.');
      expect(describeError(one.error)).toContain("check this device's clock");
    }
    const two = await send({
      type: 'createAllows',
      durationS: 900,
      entries: [
        { kind: 'dns', blockId: 'ijklmnop', name: 'other.example', subdomains: false },
        { kind: 'ip', ip: '100.100.100.100' },
      ],
    });
    expect(two).toMatchObject({ ok: false, error: { kind: 'not_applied', index: 1 } });
    if (!two.ok) {
      expect(two.error.message).toContain('The other entries were allowed.');
    }
    expect(deps.allowsChanged).toHaveBeenCalledTimes(2);
  });

  it('matches allows to entries by kind and canonical target', () => {
    const a = (kind: string, target: string, retry?: number) => ({ allow_id: target, kind, target, expires_at: 1, ...(retry === undefined ? {} : { retry_after_s: retry }) });
    expect(allowForEntry([a('dns', 'Ads.Example.')], { kind: 'dns', blockId: 'x', name: 'ads.example', subdomains: false })?.target).toBe('Ads.Example.');
    expect(allowForEntry([a('ip', 'ads.example')], { kind: 'dns', blockId: 'x', name: 'ads.example', subdomains: false })).toBeUndefined();
    expect(allowForEntry([a('ip', '2001:db8::1')], { kind: 'ip', ip: '2001:0db8:0:0::1' })?.target).toBe('2001:db8::1');
    // The one the request created or re-timed comes first.
    expect(allowForEntry([a('ip', '1.2.3.4'), { ...a('ip', '1.2.3.4', 0), allow_id: 'new' }], { kind: 'ip', ip: '1.2.3.4' })?.allow_id).toBe('new');
  });

  it('passes edge errors through, with the entry index', async () => {
    const { deps } = setup((_url, init) =>
      init.method === 'GET' ? Response.json([]) : Response.json({ error: { code: 'no_block', message: 'nothing to lift', index: 0 } }, { status: 409 }),
    );
    await configure();
    const r = await send({ type: 'createAllows', durationS: 900, entries: [{ kind: 'ip', ip: '1.2.3.4' }] });
    expect(r).toEqual({ ok: false, error: { kind: 'conflict', status: 409, code: 'no_block', message: 'nothing to lift', index: 0 } });
    expect(deps.allowsChanged).not.toHaveBeenCalled();
  });

  it('marks a change whose reply was lost as of unknown outcome, and forgets probe results', async () => {
    // The edge finishes a change whatever happens to the request (edge.md §12): a dropped
    // connection, a timeout, an unreadable 200 or a server error may hide an allow in effect.
    const lost: [string, () => Response][] = [
      ['network', () => {
        throw new TypeError('connection reset');
      }],
      ['bad_response', () => new Response('{"half', { status: 200 })],
      ['http', () => Response.json({ error: { code: 'internal', message: 'panicked' } }, { status: 500 })],
    ];
    for (const [kind, reply] of lost) {
      resetFakeBrowser();
      const { deps } = setup((_url, init) => (init.method === 'GET' ? Response.json([]) : reply()));
      await configure();
      const r = await send({ type: 'createAllows', durationS: 900, entries: [{ kind: 'ip', ip: '1.2.3.4' }] });
      expect(r, kind).toMatchObject({ ok: false, error: { kind, outcomeUnknown: true } });
      expect(deps.allowsChanged, kind).toHaveBeenCalledTimes(1);
      const end = await send({ type: 'endAllow', allowId: 'a-1' });
      expect(end, kind).toMatchObject({ ok: false, error: { kind, outcomeUnknown: true } });
      expect(deps.allowsChanged, kind).toHaveBeenCalledTimes(2);
    }
  });

  it('classes replies by status: 2xx done, 3xx, 5xx and a 503 without an edge code unknown, 4xx and the edge 503s refused', async () => {
    const cases: [number, unknown, boolean | 'ok'][] = [
      [200, [], 'ok'],
      [201, [], 'ok'],
      [204, null, true], // done, but no allow list to say what is in effect
      [300, null, true],
      [304, null, true],
      [400, { error: { code: 'invalid', message: 'bad' } }, false],
      [403, { error: { code: 'forbidden', message: 'off' } }, false],
      [404, null, false],
      [408, null, false],
      [409, { error: { code: 'no_block', message: 'gone' } }, false],
      [429, null, false],
      [500, null, true],
      [502, null, true],
      [503, null, true], // a proxy's, not the edge's
      [503, { error: { code: 'firewall', message: 'no ack' } }, false],
      [503, { error: { code: 'storage', message: 'disk full' } }, false],
      [503, { error: { code: 'clock', message: 'not synced' } }, false],
      [503, { error: { code: 'busy', message: 'too many' } }, false],
      [503, { error: { code: 'unavailable', message: 'no config' } }, false],
      [503, { error: { code: 'limit', message: 'allow store full' } }, false],
      [503, { error: { code: 'overloaded', message: 'try later' } }, true], // a proxy's code
      [504, null, true],
    ];
    for (const [status, body, unknown] of cases) {
      resetFakeBrowser();
      const reply = (): Response =>
        body === null ? new Response(null, { status }) : new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
      const { deps } = setup((_url, init) => (init.method === 'GET' ? Response.json([]) : reply()));
      await configure();
      const r = await send({ type: 'endAllow', allowId: 'a-1' });
      const label = `${String(status)} ${JSON.stringify(body)}`;
      if (unknown === 'ok') {
        expect(r.ok, label).toBe(true);
        continue;
      }
      expect(r.ok, label).toBe(false);
      expect(r.ok ? undefined : r.error.outcomeUnknown, label).toBe(unknown ? true : undefined);
      expect(deps.allowsChanged, label).toHaveBeenCalledTimes(unknown ? 1 : 0);
    }
  });

  it('reports a failure in the background script after the PATCH went out as of unknown outcome', async () => {
    const { deps } = setup(() => Response.json([]));
    await configure();
    // Throws once the edge has answered: the allow is in effect, the page can't be told so.
    vi.mocked(deps.allowsChanged).mockImplementationOnce(() => {
      throw new Error('storage gone');
    });
    const r = await send({ type: 'endAllow', allowId: 'a-1' });
    expect(r).toEqual({ ok: false, error: { kind: 'request', message: 'storage gone', outcomeUnknown: true } });
    // Before anything was sent, a failure stays a failure.
    vi.mocked(deps.client).mockImplementationOnce(() => {
      throw new Error('no client');
    });
    const unsent = await send({ type: 'endAllow', allowId: 'a-1' });
    expect(unsent).toEqual({ ok: false, error: { kind: 'request', message: 'no client' } });
  });

  it('keeps a refusal, or a failure before the change was sent, as a change that did not happen', async () => {
    // The edge's own refusals are all or nothing; a failed GET for the edge's clock sent no PATCH.
    const { deps, fetch } = setup((_url, init) =>
      init.method === 'GET' ? Response.json([]) : Response.json({ error: { code: 'clock', message: 'not synced' } }, { status: 503 }),
    );
    await configure();
    const refused = await send({ type: 'createAllows', durationS: 900, entries: [{ kind: 'ip', ip: '1.2.3.4' }] });
    expect(refused).toMatchObject({ ok: false, error: { kind: 'unavailable' } });
    expect(refused.ok ? undefined : refused.error.outcomeUnknown).toBeUndefined();
    resetFakeBrowser();
    const offline = setup(() => {
      throw new TypeError('offline');
    });
    await configure();
    const unsent = await send({ type: 'createAllows', durationS: 900, entries: [{ kind: 'ip', ip: '1.2.3.4' }] });
    expect(unsent).toMatchObject({ ok: false, error: { kind: 'network' } });
    expect(unsent.ok ? undefined : unsent.error.outcomeUnknown).toBeUndefined();
    expect(offline.fetch.mock.calls.map((c) => c[1].method)).toEqual(['GET']);
    expect(deps.allowsChanged).not.toHaveBeenCalled();
    expect(fetch.mock.calls.map((c) => c[1].method)).toEqual(['GET', 'PATCH']);
  });

  it('ends an allow with a past expires_at', async () => {
    const { fetch } = setup(() => Response.json([]));
    await configure();
    expect(await send({ type: 'endAllow', allowId: 'a-0123' })).toEqual({ ok: true, value: { allows: [], skewMs: 0 } });
    expect(fetch.mock.calls[0]?.[1].method).toBe('PATCH');
    expect(JSON.parse(fetch.mock.calls[0]?.[1].body as string)).toEqual([{ allow_id: 'a-0123', expires_at: 0 }]);
  });

  it('refreshes paginated allows when revoking on a busy device returns a truncated PATCH response', async () => {
    const all = Array.from({ length: 650 }, (_, i) => ({
      allow_id: `a-${String(i).padStart(4, '0')}`,
      kind: 'dns',
      target: `busy${String(i)}.example`,
      expires_at: 2_000_000_000,
    }));
    const remaining = all.filter((a) => a.allow_id !== 'a-0649');
    const { fetch } = setup((url, init) => {
      if (init.method === 'PATCH') {
        return new Response(JSON.stringify(remaining.slice(0, 500)), {
          status: 200,
          headers: { 'content-type': 'application/json', 'x-picket-truncated': 'true' },
        });
      }
      if (url.includes('cursor=a-0499')) {
        return Response.json(remaining.slice(500));
      }
      return new Response(JSON.stringify(remaining.slice(0, 500)), {
        status: 200,
        headers: {
          'content-type': 'application/json',
          'x-picket-next-cursor': 'a-0499',
          'x-picket-truncated': 'true',
        },
      });
    });
    await configure();
    const res = await send({ type: 'endAllow', allowId: 'a-0649' });
    expect(res.ok).toBe(true);
    if (res.ok) {
      expect(res.value.allows).toHaveLength(649);
      expect(res.value.allows.some((a) => a.allow_id === 'a-0649')).toBe(false);
    }
    expect(fetch.mock.calls.map((c) => c[1].method)).toEqual(['PATCH', 'GET', 'GET']);
  });

  it('fetches remaining allows after a truncated createAllows PATCH while preserving changed entries and retry_after_s', async () => {
    const existing = Array.from({ length: 620 }, (_, i) => ({
      allow_id: `a-${String(i).padStart(4, '0')}`,
      kind: 'dns' as const,
      target: `busy${String(i)}.example`,
      expires_at: 2_000_000_000,
    }));
    const fresh = {
      allow_id: 'a-fresh',
      kind: 'dns' as const,
      target: 'ads.example',
      expires_at: 2_000_000_900,
      retry_after_s: 45,
    };
    const fullFromGet = [...existing, { ...fresh, retry_after_s: undefined }];
    const { fetch } = setup((url, init) => {
      if (init.method === 'PATCH') {
        return new Response(JSON.stringify([fresh, ...existing.slice(0, 499)]), {
          status: 200,
          headers: {
            'content-type': 'application/json',
            date: new Date(1_700_000_000_000).toUTCString(),
            'x-picket-truncated': 'true',
          },
        });
      }
      if (url.includes('limit=1')) {
        return new Response(JSON.stringify([]), {
          status: 200,
          headers: { 'content-type': 'application/json', date: new Date(1_700_000_000_000).toUTCString() },
        });
      }
      if (url.includes('cursor=a-0499')) {
        return Response.json(fullFromGet.slice(500));
      }
      return new Response(JSON.stringify(fullFromGet.slice(0, 500)), {
        status: 200,
        headers: {
          'content-type': 'application/json',
          'x-picket-next-cursor': 'a-0499',
          'x-picket-truncated': 'true',
        },
      });
    });
    await configure();
    fake.sender = { url: `${BASE}popup.html`, tabId: undefined };
    const res = await send({
      type: 'createAllows',
      durationS: 900,
      entries: [{ kind: 'dns', blockId: 'abcdefgh', name: 'ads.example', subdomains: false }],
    });
    expect(res.ok).toBe(true);
    if (res.ok) {
      expect(res.value.allows).toHaveLength(621);
      expect(res.value.truncated).toBeUndefined();
      expect(res.value.created[0]).toMatchObject({ allow_id: 'a-fresh', retry_after_s: 45 });
      expect(res.value.allows.find((a) => a.allow_id === 'a-fresh')?.retry_after_s).toBe(45);
    }
    expect(fetch.mock.calls.map((c) => c[1].method)).toEqual(['GET', 'PATCH', 'GET', 'GET']);
  });

  it('continues from x-picket-next-cursor on a partial PATCH reply without re-fetching page 1', async () => {
    const first = { allow_id: 'a-1', kind: 'dns' as const, target: 'ads.example', expires_at: 2_000_000_900, retry_after_s: 20 };
    const second = { allow_id: 'a-2', kind: 'dns' as const, target: 'other.example', expires_at: 2_000_000_900 };
    const { fetch } = setup((url, init) => {
      if (init.method === 'PATCH') {
        return new Response(JSON.stringify([first]), {
          status: 200,
          headers: {
            'content-type': 'application/json',
            date: new Date(1_700_000_000_000).toUTCString(),
            'x-picket-next-cursor': 'a-1',
            'x-picket-truncated': 'true',
          },
        });
      }
      if (url.includes('limit=1')) {
        return new Response(JSON.stringify([]), {
          status: 200,
          headers: { 'content-type': 'application/json', date: new Date(1_700_000_000_000).toUTCString() },
        });
      }
      expect(url).toContain('cursor=a-1');
      return Response.json([second]);
    });
    await configure();
    fake.sender = { url: `${BASE}popup.html`, tabId: undefined };
    const res = await send({
      type: 'createAllows',
      durationS: 900,
      entries: [
        { kind: 'dns', blockId: 'abcdefgh', name: 'ads.example', subdomains: false },
        { kind: 'dns', blockId: 'ijklmnop', name: 'other.example', subdomains: false },
      ],
    });
    expect(res.ok).toBe(true);
    if (res.ok) {
      expect(res.value.allows).toEqual([first, second]);
      expect(res.value.created.map((a) => a.allow_id)).toEqual(['a-1', 'a-2']);
      expect(res.value.created[0]?.retry_after_s).toBe(20);
    }
    expect(fetch.mock.calls.map((c) => c[1].method)).toEqual(['GET', 'PATCH', 'GET']);
  });

  it('retains a confirmed PATCH entry without retry_after_s even if a follow-up GET omits it', async () => {
    const existing = { allow_id: 'a-old', kind: 'dns' as const, target: 'old.example', expires_at: 2_000_000_000 };
    const createdIp = { allow_id: 'a-ip', kind: 'ip' as const, target: '198.51.100.7', expires_at: 2_000_000_900 };
    const { fetch } = setup((url, init) => {
      if (init.method === 'PATCH') {
        return new Response(JSON.stringify([createdIp]), {
          status: 200,
          headers: {
            'content-type': 'application/json',
            date: new Date(1_700_000_000_000).toUTCString(),
            'x-picket-truncated': 'true',
          },
        });
      }
      if (url.includes('limit=1')) {
        return new Response(JSON.stringify([]), {
          status: 200,
          headers: { 'content-type': 'application/json', date: new Date(1_700_000_000_000).toUTCString() },
        });
      }
      // Simulate a follow-up GET missing the freshly confirmed allow (e.g., list cap or race).
      return Response.json([existing]);
    });
    await configure();
    fake.sender = { url: `${BASE}popup.html`, tabId: undefined };
    const res = await send({
      type: 'createAllows',
      durationS: 900,
      entries: [{ kind: 'ip', ip: '198.51.100.7' }],
    });
    expect(res.ok).toBe(true);
    if (res.ok) {
      expect(res.value.created).toEqual([createdIp]);
      expect(res.value.allows).toEqual([existing, createdIp]);
    }
    expect(fetch.mock.calls.map((c) => c[1].method)).toEqual(['GET', 'PATCH', 'GET']);
  });

  it('skips full-list GET for block.html when a truncated PATCH already confirms all entries, and reports outcomeUnknown if a missing entry follow-up fails', async () => {
    const fresh = { allow_id: 'a-fresh', kind: 'dns' as const, target: 'ads.example', expires_at: 2_000_000_900, retry_after_s: 15 };
    const { fetch } = setup((url, init) => {
      if (init.method === 'PATCH') {
        return new Response(JSON.stringify([fresh]), {
          status: 200,
          headers: {
            'content-type': 'application/json',
            date: new Date(1_700_000_000_000).toUTCString(),
            'x-picket-truncated': 'true',
          },
        });
      }
      if (url.includes('limit=1')) {
        return new Response(JSON.stringify([]), {
          status: 200,
          headers: { 'content-type': 'application/json', date: new Date(1_700_000_000_000).toUTCString() },
        });
      }
      throw new TypeError('follow-up failed');
    });
    await configure();
    fake.sender = { url: `${BASE}block.html?kind=dns`, tabId: 3 };
    const confirmed = await send({
      type: 'createAllows',
      durationS: 900,
      entries: [{ kind: 'dns', blockId: 'abcdefgh', name: 'ads.example', subdomains: false }],
    });
    expect(confirmed.ok).toBe(true);
    if (confirmed.ok) {
      expect(confirmed.value.created[0]).toMatchObject({ allow_id: 'a-fresh', retry_after_s: 15 });
      expect(confirmed.value.truncated).toBe(true);
    }
    expect(fetch.mock.calls.map((c) => c[1].method)).toEqual(['GET', 'PATCH']);

    // When a requested entry is omitted from the truncated PATCH and follow-up GET fails, outcome is unknown.
    const missingFollowup = await send({
      type: 'createAllows',
      durationS: 900,
      entries: [{ kind: 'dns', blockId: 'ijklmnop', name: 'missing.example', subdomains: false }],
    });
    expect(missingFollowup).toMatchObject({ ok: false, error: { kind: 'network', outcomeUnknown: true } });
  });

  it('keeps confirmed popup createAllows and endAllow results when a follow-up GET fails after truncated PATCH', async () => {
    const fresh = { allow_id: 'a-fresh', kind: 'dns' as const, target: 'ads.example', expires_at: 2_000_000_900, retry_after_s: 30 };
    setup((url, init) => {
      if (init.method === 'PATCH') {
        const body = JSON.parse(init.body as string) as { allow_id?: string }[];
        const payload = body[0]?.allow_id === 'a-old' ? [] : [fresh];
        return new Response(JSON.stringify(payload), {
          status: 200,
          headers: {
            'content-type': 'application/json',
            date: new Date(1_700_000_000_000).toUTCString(),
            'x-picket-truncated': 'true',
          },
        });
      }
      if (url.includes('limit=1')) {
        return new Response(JSON.stringify([]), {
          status: 200,
          headers: { 'content-type': 'application/json', date: new Date(1_700_000_000_000).toUTCString() },
        });
      }
      throw new TypeError('offline');
    });
    await configure();
    fake.sender = { url: `${BASE}popup.html`, tabId: undefined };

    const created = await send({
      type: 'createAllows',
      durationS: 900,
      entries: [{ kind: 'dns', blockId: 'abcdefgh', name: 'ads.example', subdomains: false }],
    });
    expect(created.ok).toBe(true);
    if (created.ok) {
      expect(created.value.truncated).toBe(true);
      expect(created.value.created[0]).toMatchObject({ allow_id: 'a-fresh', retry_after_s: 30 });
    }

    const ended = await send({ type: 'endAllow', allowId: 'a-old' });
    expect(ended.ok).toBe(true);
    if (ended.ok) {
      expect(ended.value.truncated).toBe(true);
      expect(ended.value.allows).toEqual([]);
    }
  });

  it("lists a tab's blocked hosts", async () => {
    const { deps } = setup();
    expect(await send({ type: 'tabBlocks', tabId: 4 })).toEqual({
      ok: true,
      value: [{ host: 'ads.example', kind: 'dns', blockId: 'abcdefgh', at: 1 }],
    });
    expect(deps.tabBlocks).toHaveBeenCalledWith(4);
  });

  it("reloads the sending tab's original URL", async () => {
    const { deps } = setup();
    expect(await send({ type: 'reloadAfterAllow', url: 'https://ads.example/x' })).toMatchObject({ ok: false });
    fake.sender = { url: `${BASE}block.html?kind=dns`, tabId: 12 };
    expect(await send({ type: 'reloadAfterAllow', url: 'javascript:alert(1)' })).toMatchObject({ ok: false });
    expect(await send({ type: 'reloadAfterAllow', url: 'https://ads.example/x' })).toEqual({ ok: true, value: null });
    expect(deps.reloadAfterAllow).toHaveBeenCalledWith(12, 'https://ads.example/x');
  });

  it('turns a missing background into an error result', async () => {
    // No listener: the message has no receiver.
    expect(await send({ type: 'getState' })).toMatchObject({ ok: false, error: { kind: 'request' } });
  });
});
