import { beforeEach, describe, expect, it, vi } from 'vitest';

import { LIST_HINTS, listUrl, startOptions, type OptionsEnv } from '../src/pages/options';
import { DETECTION_ON, DETECTION_ON_AFTER_RESTART, DETECTION_PERMISSIONS } from '../src/shared/permissions';
import fake, { BASE, resetFakeBrowser } from './fake-browser';
import { $, background, loadPage, state } from './page-kit';

function env(grant = true, firefox = true) {
  return {
    requestPermissions: vi.fn(async () => grant),
    removePermissions: vi.fn(async () => true),
    copy: vi.fn(async () => undefined),
    firefox,
  } satisfies OptionsEnv;
}

const submit = (): void => {
  $<HTMLFormElement>('settings').dispatchEvent(new Event('submit', { cancelable: true }));
};

beforeEach(() => {
  resetFakeBrowser();
  fake.sender = { url: `${BASE}options.html`, tabId: 2 };
  loadPage('options');
});

describe('setup', () => {
  it('fills the form from the stored settings', async () => {
    background({ getState: () => state({ detection: true }) });
    startOptions(env());
    // What the settings show above the later sections would move them.
    expect($('rest').hidden).toBe(true);
    await vi.waitFor(() => {
      expect($<HTMLInputElement>('edge-url').value).toBe('https://dns.home.arpa:9853');
    });
    await vi.waitFor(() => {
      expect($('rest').hidden).toBe(false);
    });
    expect($<HTMLInputElement>('core-url').value).toBe('https://core.home.arpa:8443/');
    expect($<HTMLInputElement>('detection').checked).toBe(true);
    expect($<HTMLInputElement>('list-base').value).toBe('https://core.home.arpa:8444');
    expect($('update-link-row').hidden).toBe(false);
    expect($('update-none').hidden).toBe(true);
    expect($<HTMLAnchorElement>('update-link').href).toBe('https://core.home.arpa:8443/browser');
  });

  it("asks for core's UI URL to link the updates", async () => {
    background({ getState: () => state({ coreUrl: null }) });
    startOptions(env());
    await vi.waitFor(() => {
      expect($('update-none').hidden).toBe(false);
    });
    expect($('update-link-row').hidden).toBe(true);
    expect($<HTMLAnchorElement>('update-link').hasAttribute('href')).toBe(false);
  });

  it('links the updates though detection was changed before the stored settings loaded', async () => {
    background({ getState: () => state() });
    startOptions(env());
    $<HTMLInputElement>('detection').checked = true;
    $('detection').dispatchEvent(new Event('change'));
    await vi.waitFor(() => {
      expect($('update-link-row').hidden).toBe(false);
    });
    expect($<HTMLAnchorElement>('update-link').href).toBe('https://core.home.arpa:8443/browser');
    expect($<HTMLInputElement>('edge-url').value).toBe('');
  });

  it('links the updates for the core UI URL just saved, and unlinks them once it is cleared', async () => {
    let saved: string | null = 'https://core2.home.arpa/';
    const got = background({
      getState: () => state({ coreUrl: null }),
      saveSettings: () => state({ coreUrl: saved }),
      testEdge: () => ({ ok: true, value: { allows: [], skewMs: 0 } }),
    });
    startOptions(env());
    await vi.waitFor(() => {
      expect($('update-none').hidden).toBe(false);
    });
    $<HTMLInputElement>('core-url').value = 'core2.home.arpa';
    submit();
    await vi.waitFor(() => {
      expect($('update-link-row').hidden).toBe(false);
    });
    expect($('update-none').hidden).toBe(true);
    expect($<HTMLAnchorElement>('update-link').href).toBe('https://core2.home.arpa/browser');
    await vi.waitFor(() => {
      expect(got.map((r) => r.type)).toContain('testEdge');
    });
    saved = null;
    $<HTMLInputElement>('core-url').value = '';
    submit();
    await vi.waitFor(() => {
      expect($('update-link-row').hidden).toBe(true);
    });
    expect($('update-none').hidden).toBe(false);
    expect($<HTMLAnchorElement>('update-link').hasAttribute('href')).toBe(false);
  });

  it("requests the edge origin's permission within the user's action, saves, then tests GET /v1/temporary-allows", async () => {
    const got = background({
      getState: () => state({ edgeUrl: null, coreUrl: null, edgeAccess: false }),
      saveSettings: () => state({ coreUrl: null }),
      testEdge: () => ({ ok: true, value: { allows: [{ allow_id: 'a-1', kind: 'dns', target: 'x', expires_at: 1 }], skewMs: 0 } }),
    });
    const e = env();
    startOptions(e);
    await vi.waitFor(() => {
      expect(got).toHaveLength(1);
    });
    $<HTMLInputElement>('edge-url').value = 'dns.home.arpa:9853';
    submit();
    // Synchronously, before anything is awaited (Firefox grants only inside the user's action).
    expect(e.requestPermissions).toHaveBeenCalledWith({ origins: ['https://dns.home.arpa/*'] });
    await vi.waitFor(() => {
      expect($('settings-status').textContent).toBe('Connected. The edge lists 1 active temporary allow for this device.');
    });
    expect(got.slice(1)).toEqual([
      { type: 'saveSettings', edgeUrl: 'https://dns.home.arpa:9853', coreUrl: '' },
      { type: 'testEdge' },
    ]);
    expect($<HTMLInputElement>('edge-url').value).toBe('https://dns.home.arpa:9853');
  });

  it("doesn't ask for a permission or save an invalid URL", async () => {
    const got = background({ getState: () => state({ edgeUrl: null }) });
    const e = env();
    startOptions(e);
    $<HTMLInputElement>('edge-url').value = 'http://dns.home.arpa:9853';
    submit();
    expect(e.requestPermissions).not.toHaveBeenCalled();
    expect($('settings-status').textContent).toContain('HTTPS');
    $<HTMLInputElement>('edge-url').value = 'https://dns.home.arpa';
    $<HTMLInputElement>('core-url').value = 'javascript:alert(1)';
    submit();
    expect(e.requestPermissions).not.toHaveBeenCalled();
    await vi.waitFor(() => {
      expect(got.map((r) => r.type)).toEqual(['getState']);
    });
  });

  it("doesn't save when access to the edge is refused", async () => {
    const got = background({ getState: () => state({ edgeUrl: null }) });
    startOptions(env(false));
    $<HTMLInputElement>('edge-url').value = 'https://dns.home.arpa:9853';
    submit();
    await vi.waitFor(() => {
      expect($('settings-status').textContent).toContain('not granted');
    });
    expect(got.map((r) => r.type)).toEqual(['getState']);
  });

  it("drops the previous edge's access when the edge changes, and reports a failed test", async () => {
    background({
      getState: () => state({ edgeUrl: 'https://old.home.arpa:9853' }),
      saveSettings: () => state({ edgeUrl: 'https://dns.home.arpa:9853' }),
      testEdge: () => ({ ok: false, error: { kind: 'network', message: 'Failed to fetch' } }),
    });
    const e = env();
    startOptions(e);
    await vi.waitFor(() => {
      expect($<HTMLInputElement>('edge-url').value).toBe('https://old.home.arpa:9853');
    });
    $<HTMLInputElement>('edge-url').value = 'https://dns.home.arpa:9853';
    submit();
    await vi.waitFor(() => {
      expect($('settings-status').textContent).toContain('the test failed');
    });
    expect($('settings-status').textContent).toContain('LAN CA');
    expect(e.removePermissions).toHaveBeenCalledWith({ origins: ['https://old.home.arpa/*'] });
  });
});

describe("the browser's own steps", () => {
  /** What the page shows, once its settings are read. */
  async function shown(base: string): Promise<string> {
    fake.runtime.getURL = (p) => `${base}${p}`;
    background({ getState: () => state() });
    startOptions();
    await vi.waitFor(() => {
      expect($('rest').hidden).toBe(false);
    });
    for (const el of document.querySelectorAll('[hidden]')) {
      el.remove();
    }
    return document.body.textContent.replace(/\s+/g, ' ');
  }

  it('shows only those for Brave in Brave', async () => {
    const text = await shown('chrome-extension://id/');
    expect(text).toContain("Picket serves this extension's Brave build");
    expect(text).toContain('brave://settings/shields/filters');
    expect(text).not.toMatch(/Firefox|uBlock/);
  });

  it('shows only those for Firefox in Firefox', async () => {
    const text = await shown('moz-extension://id/');
    expect(text).toContain("Picket serves this extension's Firefox build");
    expect(text).toContain('In Firefox, import it under Settings');
    expect(text).toContain("In uBlock Origin's dashboard");
    expect(text).not.toMatch(/Brave/i);
  });
});

describe('blocked sub-resource detection', () => {
  it("requests webRequest and <all_urls> within the user's action, and reflects the answer", async () => {
    background({ getState: () => state({ detection: false }) });
    const e = env(false);
    startOptions(e);
    const box = $<HTMLInputElement>('detection');
    box.checked = true;
    box.dispatchEvent(new Event('change'));
    expect(e.requestPermissions).toHaveBeenCalledWith(DETECTION_PERMISSIONS);
    await vi.waitFor(() => {
      expect(box.checked).toBe(false);
    });
    expect($('detection-status').textContent).toContain('not granted');
  });

  it('says when detection starts: at once on Firefox, after a restart on Brave', async () => {
    for (const [firefox, text] of [
      [true, DETECTION_ON],
      [false, DETECTION_ON_AFTER_RESTART],
    ] as const) {
      loadPage('options');
      background({ getState: () => state({ detection: false }) });
      startOptions(env(true, firefox));
      const box = $<HTMLInputElement>('detection');
      box.checked = true;
      box.dispatchEvent(new Event('change'));
      await vi.waitFor(() => {
        expect($('detection-status').textContent).toBe(text);
      });
      expect(box.checked).toBe(true);
    }
  });

  it('turns off by removing the permissions, and warns if edge access went with them', async () => {
    let call = 0;
    background({ getState: () => (++call === 1 ? state({ detection: true }) : state({ detection: false, edgeAccess: false })) });
    const e = env();
    startOptions(e);
    await vi.waitFor(() => {
      expect($<HTMLInputElement>('detection').checked).toBe(true);
    });
    const box = $<HTMLInputElement>('detection');
    box.checked = false;
    box.dispatchEvent(new Event('change'));
    await vi.waitFor(() => {
      expect($('detection-status').textContent).toContain('Save and test');
    });
    expect(e.removePermissions).toHaveBeenCalledWith(DETECTION_PERMISSIONS);
  });
});

describe('detection at the first setup', () => {
  const EDGE = { origins: ['https://dns.home.arpa/*'] };
  const BOTH = { permissions: ['webRequest'], origins: ['https://dns.home.arpa/*', '<all_urls>'] };
  const box = (): HTMLInputElement => $<HTMLInputElement>('detection');

  /** A background script that keeps the settings and reads the permissions the fake browser granted. */
  function installed(edgeUrl: string | null = null) {
    const settings = { edgeUrl, coreUrl: null as string | null };
    const now = async () =>
      state({
        ...settings,
        edgeAccess: settings.edgeUrl !== null && (await fake.permissions.contains({ origins: [`https://${new URL(settings.edgeUrl).hostname}/*`] })),
        detection: await fake.permissions.contains(DETECTION_PERMISSIONS),
      });
    return background({
      getState: now,
      saveSettings: (r: { edgeUrl: string }) => {
        settings.edgeUrl = r.edgeUrl;
        return now();
      },
      testEdge: () => ({ ok: true, value: { allows: [], skewMs: 0 } }),
    });
  }

  const loaded = (): Promise<void> =>
    vi.waitFor(() => {
      expect($('rest').hidden).toBe(false);
    });

  const save = (url = 'https://dns.home.arpa:9853'): void => {
    $<HTMLInputElement>('edge-url').value = url;
    submit();
  };

  const connected = (): Promise<void> =>
    vi.waitFor(() => {
      expect($('settings-status').textContent).toContain('Connected.');
    });

  const turn = (on: boolean): void => {
    box().checked = on;
    box().dispatchEvent(new Event('change'));
  };

  it('ticks the box only while no edge is saved', async () => {
    installed();
    startOptions();
    await loaded();
    expect(box().checked).toBe(true);
    // Only a save asks for it.
    expect(fake.permissions.request).not.toHaveBeenCalled();

    resetFakeBrowser();
    loadPage('options');
    installed('https://dns.home.arpa:9853');
    startOptions();
    await loaded();
    expect(box().checked).toBe(false);
  });

  it("asks for the edge and detection in one request within the user's action, then only for the edge", async () => {
    installed();
    startOptions();
    await loaded();
    save();
    expect(fake.permissions.request.mock.calls).toEqual([[BOTH]]);
    await connected();
    expect(box().checked).toBe(true);
    expect($('detection-status').textContent).toBe(DETECTION_ON_AFTER_RESTART);
    save();
    expect(fake.permissions.request.mock.calls).toEqual([[BOTH], [EDGE]]);
  });

  it('asks only for the edge once the box is unticked, and leaves it unticked', async () => {
    installed();
    startOptions();
    await loaded();
    expect(box().checked).toBe(true);
    turn(false);
    await vi.waitFor(() => {
      expect($('detection-status').textContent).toBe('Off.');
    });
    expect(box().checked).toBe(false);
    save();
    expect(fake.permissions.request.mock.calls).toEqual([[EDGE]]);
    await connected();
    expect(box().checked).toBe(false);
  });

  it('saves nothing after a refusal, and the next save asks only for the edge', async () => {
    const got = installed();
    fake.grant = false;
    startOptions();
    await loaded();
    save();
    await vi.waitFor(() => {
      expect($('settings-status').textContent).toContain('asks only for the edge');
    });
    expect(fake.permissions.request.mock.calls).toEqual([[BOTH]]);
    expect(got.map((r) => r.type)).toEqual(['getState']);
    expect(box().checked).toBe(false);
    expect($('detection-status').textContent).toContain('not granted');
    fake.grant = true;
    save();
    expect(fake.permissions.request.mock.calls).toEqual([[BOTH], [EDGE]]);
    await connected();
  });

  it('keeps "Save and test" disabled until the stored settings are read', async () => {
    const got = installed();
    startOptions();
    $<HTMLInputElement>('edge-url').value = 'http://dns.home.arpa';
    $('save').click();
    expect($<HTMLButtonElement>('save').disabled).toBe(true);
    await loaded();
    expect($<HTMLButtonElement>('save').disabled).toBe(false);
    expect($('settings-status').textContent).toContain('to set up the extension');
    expect(box().checked).toBe(true);
    expect(got.map((r) => r.type)).toEqual(['getState']);
  });

  it('asks only for the edge when the stored settings could not be read, then shows whether detection is on', async () => {
    fake.granted.permissions.add('webRequest');
    fake.granted.origins.add('<all_urls>');
    installed('https://dns.home.arpa:9853');
    fake.runtime.sendMessage.mockRejectedValueOnce(new Error('no background'));
    startOptions();
    await loaded();
    expect($<HTMLButtonElement>('save').disabled).toBe(false);
    expect(box().checked).toBe(false);
    save();
    expect(fake.permissions.request.mock.calls).toEqual([[EDGE]]);
    await connected();
    expect(box().checked).toBe(true);
  });

  it("says that the edge's access is gone only until a save has it again", async () => {
    installed('https://dns.home.arpa:9853');
    // Firefox grants no origin on its own while `<all_urls>` covers it, and nothing after an await.
    fake.granted.permissions.add('webRequest');
    fake.granted.origins.add('<all_urls>');
    startOptions();
    await loaded();
    fake.grant = false;
    turn(false);
    await vi.waitFor(() => {
      expect($('detection-status').textContent).toContain('Access to the edge went with it');
    });
    fake.grant = true;
    save();
    await connected();
    expect($('detection-status').textContent).toBe('Off.');
    expect($('detection-status').className).toBe('status ok');
  });

  it("keeps detection when the edge changes, and the edge's access when detection is turned off", async () => {
    installed();
    startOptions();
    await loaded();
    save('https://old.home.arpa:9853');
    await connected();
    save();
    await vi.waitFor(() => {
      expect(fake.permissions.remove.mock.calls).toEqual([[{ origins: ['https://old.home.arpa/*'] }]]);
    });
    await connected();
    expect(await fake.permissions.contains(DETECTION_PERMISSIONS)).toBe(true);
    expect(box().checked).toBe(true);
    turn(false);
    await vi.waitFor(() => {
      expect($('detection-status').textContent).toBe('Off.');
    });
    expect([...fake.granted.origins]).toEqual(['https://dns.home.arpa/*']);
  });
});

it("asks for the edge's access again when Brave removes it with every site's", async () => {
  const seen = { detection: true, edgeAccess: true };
  background({ getState: () => state(seen) });
  const e = env();
  e.removePermissions.mockImplementation(async () => {
    Object.assign(seen, { detection: false, edgeAccess: false });
    return true;
  });
  e.requestPermissions.mockImplementation(async () => {
    seen.edgeAccess = true;
    return true;
  });
  startOptions(e);
  const box = $<HTMLInputElement>('detection');
  await vi.waitFor(() => {
    expect(box.checked).toBe(true);
  });
  box.checked = false;
  box.dispatchEvent(new Event('change'));
  await vi.waitFor(() => {
    expect($('detection-status').textContent).toBe('Off.');
  });
  expect(e.requestPermissions.mock.calls).toEqual([[{ origins: ['https://dns.home.arpa/*'] }]]);
  expect(box.checked).toBe(false);
});

describe('browser lists', () => {
  it('builds the list URLs core serves', () => {
    const base = 'https://core.home.arpa:8444/ui';
    expect(listUrl('not_covered_by_dns', 'kids', base)).toEqual({ ok: true, url: 'https://core.home.arpa:8444/lists/profiles/kids.txt' });
    expect(listUrl('all', 'kids', base)).toEqual({ ok: true, url: 'https://core.home.arpa:8444/lists/profiles/kids-all.txt' });
    expect(listUrl('bundle', 'block-common', 'http://core.home.arpa:8080')).toEqual({ ok: true, url: 'http://core.home.arpa:8080/lists/block-common.txt' });
    expect(listUrl('all', 'kids-all', base).ok).toBe(false);
    expect(listUrl('bundle', 'x-all', base).ok).toBe(true);
    expect(listUrl('not_covered_by_dns', '../etc', base).ok).toBe(false);
    expect(listUrl('not_covered_by_dns', '.hidden', base).ok).toBe(false);
    expect(listUrl('all', '', base).ok).toBe(false);
    expect(listUrl('all', 'kids', '')).toEqual({ ok: false, reason: 'Enter the Downloads address.' });
  });

  it('shows the URL as the fields change and copies it', async () => {
    background({ getState: () => state() });
    const e = env();
    startOptions(e);
    await vi.waitFor(() => {
      expect($<HTMLInputElement>('list-base').value).toBe('https://core.home.arpa:8444');
    });
    const id = $<HTMLInputElement>('list-id');
    id.value = 'kids';
    id.dispatchEvent(new Event('input'));
    // All browser rules come first (#181), with what that list leaves out.
    expect($<HTMLSelectElement>('list-kind').value).toBe('all');
    expect($('list-kind-hint').textContent).toBe(LIST_HINTS.all);
    expect($('list-kind-hint').textContent).toContain('only by DNS');
    expect($<HTMLInputElement>('list-url').value).toBe('https://core.home.arpa:8444/lists/profiles/kids-all.txt');
    const kind = $<HTMLSelectElement>('list-kind');
    kind.value = 'not_covered_by_dns';
    kind.dispatchEvent(new Event('change'));
    expect($<HTMLInputElement>('list-url').value).toBe('https://core.home.arpa:8444/lists/profiles/kids.txt');
    expect($('list-kind-hint').textContent).toContain('behind Picket');
    kind.value = 'all';
    kind.dispatchEvent(new Event('change'));
    $('copy-url').click();
    expect(e.copy).toHaveBeenCalledWith('https://core.home.arpa:8444/lists/profiles/kids-all.txt');
    id.value = 'kids-all';
    id.dispatchEvent(new Event('input'));
    expect($<HTMLInputElement>('list-url').value).toBe('');
    expect($('list-status').textContent).toContain('-all');
    // Nothing about the lists is stored.
    expect(fake.storage.local.set).not.toHaveBeenCalled();
  });
});
