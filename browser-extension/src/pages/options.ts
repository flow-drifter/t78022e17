// The options page (browser-extension.md §2): the edge API URL and, optionally, core's UI URL;
// then the edge origin's host permission and a test `GET /v1/temporary-allows`. Also the
// optional blocked sub-resource detection, and the browser-list subscription URL (bundles.md
// §8 "Subscribe"), which is built here and not stored.

import { describeError } from '../shared/api';
import { send } from '../shared/messages';
import { DETECTION_ON, DETECTION_ON_AFTER_RESTART, DETECTION_PERMISSIONS } from '../shared/permissions';
import { coreExtensionPage, originPattern, parseCoreUrl, parseEdgeUrl, type UrlCheck } from '../shared/settings';
import { byId, setText } from './dom';

interface Permissions {
  origins?: string[];
  permissions?: string[];
}

export interface OptionsEnv {
  requestPermissions(p: Permissions): Promise<boolean>;
  removePermissions(p: Permissions): Promise<boolean>;
  copy(text: string): Promise<void>;
  /** The page runs in Firefox, else in Brave (Chromium). */
  firefox: boolean;
}

const defaultEnv = (): OptionsEnv => ({
  requestPermissions: (p) => browser.permissions.request(p as Parameters<typeof browser.permissions.request>[0]),
  removePermissions: (p) => browser.permissions.remove(p as Parameters<typeof browser.permissions.remove>[0]),
  copy: (text) => navigator.clipboard.writeText(text),
  firefox: browser.runtime.getURL('').startsWith('moz-extension:'),
});

/**
 * A browser list (docs/decisions/0002 §3 "Browser list"): a profile's `all` browser rules (core's
 * `-all` list), those `not_covered_by_dns` (core's pruned list), or one bundle's. Neither profile
 * list holds DNS blocks. `all` comes first (#181): it doesn't depend on an edge enforcing the
 * profile's current DNS policy, nor on this browser resolving through Picket.
 */
export type ListKind = 'all' | 'not_covered_by_dns' | 'bundle';

/** What each list is for and what it leaves out, shown under the chooser. */
export const LIST_HINTS: Record<ListKind, string> = {
  all:
    "Every browser rule of the profile, so it protects as far as its rules go wherever this browser resolves and however far an edge is behind. Names Picket blocks only by DNS aren't in it: away from Picket's DNS, they aren't blocked.",
  not_covered_by_dns:
    "Leaves out the rules for hosts Picket's DNS already blocks, so it relies on DNS for them: only while this browser resolves through an edge that applies the profile's current policy. While an edge is behind Picket, or once this browser resolves elsewhere, a rule left out here blocks nothing.",
  bundle: "One bundle's browser rules, for a profile that doesn't publish browser lists.",
};

/** Core's list path segment rule (apps/picket-core lists::serve). */
const SEGMENT = /^[A-Za-z0-9_-][A-Za-z0-9._-]{0,127}$/;

/** Suggest the default downloads port. Users can supply a separate host or published port. */
function downloadsOrigin(coreUrl: string): string {
  const url = new URL(coreUrl);
  url.port = '8444';
  return url.origin;
}

/** List paths are relative to Core's downloads listener. */
export function listUrl(kind: ListKind, rawId: string, rawBase: string): UrlCheck {
  const id = rawId.trim();
  const what = kind === 'bundle' ? 'bundle' : 'profile';
  if (id.length === 0) {
    return { ok: false, reason: `Enter the ${what} ID.` };
  }
  if (!SEGMENT.test(id)) {
    return { ok: false, reason: `A ${what} ID holds only letters, digits, "-", "_" and ".".` };
  }
  if (kind !== 'bundle' && id.endsWith('-all')) {
    return { ok: false, reason: 'A profile ID never ends in "-all": choose "All browser rules" above instead.' };
  }
  const base = parseCoreUrl(rawBase);
  if (!base.ok) {
    return base;
  }
  if (base.url === null) {
    return { ok: false, reason: "Enter the Downloads address." };
  }
  const origin = new URL(base.url).origin;
  const all = kind === 'all' ? '-all' : '';
  const path = kind === 'bundle' ? `/lists/${id}.txt` : `/lists/profiles/${id}${all}.txt`;
  return { ok: true, url: `${origin}${path}` };
}

const EDGE_ACCESS_LOST = 'Off. Access to the edge went with it: press "Save and test" to grant it again.';

export function startOptions(env: OptionsEnv = defaultEnv()): void {
  const form = byId('settings', HTMLFormElement);
  const rest = byId('rest', HTMLElement);
  const edgeInput = byId('edge-url', HTMLInputElement);
  const coreInput = byId('core-url', HTMLInputElement);
  const save = byId('save', HTMLButtonElement);
  const settingsStatus = byId('settings-status', HTMLElement);
  const detection = byId('detection', HTMLInputElement);
  const detectionStatus = byId('detection-status', HTMLElement);
  const listKind = byId('list-kind', HTMLSelectElement);
  const listId = byId('list-id', HTMLInputElement);
  const listIdLabel = byId('list-id-label', HTMLElement);
  const listKindHint = byId('list-kind-hint', HTMLElement);
  const listBase = byId('list-base', HTMLInputElement);
  const listOut = byId('list-url', HTMLInputElement);
  const listStatus = byId('list-status', HTMLElement);
  const copy = byId('copy-url', HTMLButtonElement);
  const updateNone = byId('update-none', HTMLElement);
  const updateRow = byId('update-link-row', HTMLElement);
  const updateLink = byId('update-link', HTMLAnchorElement);

  for (const el of document.querySelectorAll<HTMLElement>('[data-browser]')) {
    el.hidden = el.dataset.browser !== (env.firefox ? 'firefox' : 'brave');
  }

  const show = (el: HTMLElement, text: string, kind: 'info' | 'error' | 'ok' = 'info'): void => {
    el.hidden = text.length === 0;
    el.className = `status ${kind}`;
    setText(el, text);
  };

  /** Links to Browser integration on the saved Core origin, if any. */
  const showUpdateLink = (coreUrl: string | null): void => {
    updateNone.hidden = coreUrl !== null;
    updateRow.hidden = coreUrl === null;
    if (coreUrl === null) {
      updateLink.removeAttribute('href');
    } else {
      updateLink.href = coreExtensionPage(coreUrl);
    }
  };

  /** Undefined until the stored settings are read, and when they can't be. */
  let savedEdge: string | null | undefined;
  /** Once the user acts, the stored settings (read at start) no longer replace what is shown. */
  const ui = { acted: false };

  const refreshList = (): void => {
    const kind = listKind.value as ListKind;
    setText(listIdLabel, kind === 'bundle' ? 'Bundle ID' : 'Profile ID');
    setText(listKindHint, LIST_HINTS[kind]);
    const r = listUrl(kind, listId.value, listBase.value);
    listOut.value = r.ok ? r.url : '';
    copy.disabled = !r.ok;
    show(listStatus, r.ok || listId.value.trim() === '' ? '' : r.reason, 'error');
  };
  listKind.addEventListener('change', refreshList);
  listId.addEventListener('input', refreshList);
  listBase.addEventListener('input', refreshList);
  copy.addEventListener('click', () => {
    listOut.select();
    void env.copy(listOut.value).then(
      () => {
        show(listStatus, 'Copied.', 'ok');
      },
      () => {
        show(listStatus, 'Press Ctrl+C (⌘C) to copy the selected URL.', 'info');
      },
    );
  });

  const showDetectionAnswer = (granted: boolean): void => {
    detection.checked = granted;
    // Brave (Chromium) passes webRequest events to the extension for access granted at run time
    // only from the browser's next start (seen in the browser tests: none until a restart, an
    // extension reload doesn't help); Firefox at once.
    const on = env.firefox ? DETECTION_ON : DETECTION_ON_AFTER_RESTART;
    show(detectionStatus, granted ? on : 'Not turned on: the permission was not granted.', granted ? 'ok' : 'error');
  };

  const finishSave = async (asked: Promise<boolean>, withDetection: boolean, edgeUrl: string, coreUrl: string): Promise<void> => {
    save.disabled = true;
    try {
      let granted = false;
      try {
        granted = await asked;
      } catch {
        granted = false;
      }
      if (withDetection) {
        showDetectionAnswer(granted);
      }
      if (!granted) {
        const next = withDetection ? ' "Save and test" now asks only for the edge.' : '';
        show(settingsStatus, `Access to the edge was not granted; the extension needs it to reach the edge.${next}`, 'error');
        return;
      }
      const r = await send({ type: 'saveSettings', edgeUrl, coreUrl });
      if (!r.ok) {
        show(settingsStatus, describeError(r.error), 'error');
        return;
      }
      // The box doesn't show it yet when the stored settings could not be read.
      detection.checked = r.value.detection;
      if (r.value.edgeAccess && detectionStatus.textContent === EDGE_ACCESS_LOST) {
        show(detectionStatus, 'Off.', 'ok');
      }
      if (typeof savedEdge === 'string' && originPattern(savedEdge) !== originPattern(edgeUrl)) {
        // The previous edge's access is no longer needed.
        await env.removePermissions({ origins: [originPattern(savedEdge)] }).catch(() => false);
      }
      savedEdge = r.value.edgeUrl;
      showUpdateLink(r.value.coreUrl);
      if (listBase.value.trim() === '' && r.value.coreUrl !== null) {
        listBase.value = downloadsOrigin(r.value.coreUrl);
        refreshList();
      }
      show(settingsStatus, 'Saved. Testing the edge…');
      const t = await send({ type: 'testEdge' });
      if (t.ok) {
        const n = t.value.allows.length;
        show(
          settingsStatus,
          `Connected. The edge lists ${String(n)} active temporary allow${n === 1 ? '' : 's'} for this device.`,
          'ok',
        );
      } else {
        show(settingsStatus, `Saved, but the test failed. ${describeError(t.error)}`, 'error');
      }
    } finally {
      save.disabled = false;
    }
  };

  form.addEventListener('submit', (ev) => {
    ev.preventDefault();
    ui.acted = true;
    const edge = parseEdgeUrl(edgeInput.value);
    if (!edge.ok) {
      show(settingsStatus, edge.reason, 'error');
      edgeInput.focus();
      return;
    }
    const core = parseCoreUrl(coreInput.value);
    if (!core.ok) {
      show(settingsStatus, core.reason, 'error');
      coreInput.focus();
      return;
    }
    edgeInput.value = edge.url;
    coreInput.value = core.url ?? '';
    // Firefox grants a permission only while handling the user's action, so the request comes
    // before anything else is awaited, and the first save asks for detection in the same one.
    const withDetection = savedEdge === null && detection.checked;
    const origins = [originPattern(edge.url)];
    const asked = env.requestPermissions(
      withDetection ? { ...DETECTION_PERMISSIONS, origins: [...origins, ...DETECTION_PERMISSIONS.origins] } : { origins },
    );
    void finishSave(asked, withDetection, edge.url, core.url ?? '');
  });

  detection.addEventListener('change', () => {
    ui.acted = true;
    if (detection.checked) {
      const asked = env.requestPermissions(DETECTION_PERMISSIONS);
      void asked.catch(() => false).then(showDetectionAnswer);
      return;
    }
    void (async () => {
      await env.removePermissions(DETECTION_PERMISSIONS).catch(() => false);
      let s = await send({ type: 'getState' });
      if (s.ok && s.value.edgeUrl !== null && !s.value.edgeAccess) {
        // Brave removes the edge's origin with `<all_urls>`, and gives back what was granted before
        // without a prompt. If the browser refuses, the message below says what to do.
        await env.requestPermissions({ origins: [originPattern(s.value.edgeUrl)] }).catch(() => false);
        s = await send({ type: 'getState' });
      }
      detection.checked = s.ok && s.value.detection;
      if (s.ok && s.value.edgeUrl !== null && !s.value.edgeAccess) {
        show(detectionStatus, EDGE_ACCESS_LOST, 'error');
      } else {
        show(detectionStatus, detection.checked ? 'Could not turn it off.' : 'Off.', detection.checked ? 'error' : 'ok');
      }
    })();
  });

  // What the first save asks for depends on the stored settings.
  save.disabled = true;
  void (async () => {
    const s = await send({ type: 'getState' });
    if (!s.ok) {
      show(settingsStatus, describeError(s.error), 'error');
      return;
    }
    savedEdge ??= s.value.edgeUrl;
    // Both Updates rows start hidden, and a save shows one: only a save leaves them set.
    if (updateRow.hidden && updateNone.hidden) {
      showUpdateLink(s.value.coreUrl);
    }
    if (ui.acted) {
      return;
    }
    edgeInput.value = s.value.edgeUrl ?? '';
    coreInput.value = s.value.coreUrl ?? '';
    // On by default: the first save asks for it.
    detection.checked = s.value.edgeUrl === null || s.value.detection;
    if (s.value.coreUrl !== null) {
      listBase.value = downloadsOrigin(s.value.coreUrl);
    }
    refreshList();
    if (s.value.edgeUrl === null) {
      show(settingsStatus, 'Enter the edge API URL to set up the extension.');
    } else if (!s.value.edgeAccess) {
      show(settingsStatus, 'The extension has no access to the edge: press "Save and test" to grant it.', 'error');
    }
  })().finally(() => {
    save.disabled = false;
    rest.hidden = false;
  });
}
