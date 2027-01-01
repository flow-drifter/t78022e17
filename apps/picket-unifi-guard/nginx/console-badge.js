// Managed by picket-unifi-guard; do not edit manually.
(() => {
  try {
    if (window.__picketGuardUiLoaded) return;
    window.__picketGuardUiLoaded = true;

    const HIDE_REMOTE_ACCESS_NOTICE = {{HIDE_REMOTE_ACCESS_NOTICE}};
    const LOGIN_STYLE_ID = "picket-guard-login-style";
    const LOGIN_HIDE_CSS =
      '#portal-root main form > div:has(a[href*="unifi.ui.com"]) { display: none !important; }';
    const PUBLIC_STATUS_URL = "/picket-guard/public.json";
    const AUTH_STATUS_URL = "/picket-guard/status.json";
    const POLL_MS = 60000;
    const DEFAULT_MAX_AGE_SECS = 1800;
    // Why the Guard on an access point isn't OK, as Picket Edge gives it.
    const AP_REASONS = {
      deployment_failed: "deployment failed",
      self_test_failed: "self-test failed",
      report_too_old: "last report too old",
      report_invalid: "last report not usable",
      waiting: "waiting for a report",
      update_pending: "update pending",
    };
    const AP_PENDING = ["waiting", "update_pending"];

    function isLoginPath(pathname) {
      return pathname === "/login" || pathname.startsWith("/login/");
    }

    function syncLoginNoticeStyle(isLogin) {
      const existing = document.getElementById(LOGIN_STYLE_ID);
      if (HIDE_REMOTE_ACCESS_NOTICE && isLogin) {
        if (!existing) {
          const el = document.createElement("style");
          el.id = LOGIN_STYLE_ID;
          el.textContent = LOGIN_HIDE_CSS;
          (document.head || document.documentElement).appendChild(el);
        }
      } else if (existing) {
        existing.remove();
      }
    }
    syncLoginNoticeStyle(isLoginPath(location.pathname));

    const FENCE_SVG =
      '<svg class="ic-fence" viewBox="0 0 32 34" aria-hidden="true">' +
      '<path fill="var(--pg-brand)" d="M2 6 16 1l14 5v10c0 8-7 14-14 17C9 30 2 24 2 16z"/>' +
      '<path fill="#fff" d="M8 12l2.2-2.4 2.1 2.4v10l-2.1-1-2.2-2zm6-3 2.1-2.5 2.1 2.5v16l-2.1 1.5L14 25zm6 3 2.1-2.4 2.1 2.4v7l-2.1 2-2.1 1z"/>' +
      "</svg>";
    const WARN_SHIELD_SVG =
      '<svg class="ic-warn" viewBox="0 0 32 34" aria-hidden="true">' +
      '<path fill="var(--pg-warn-icon)" stroke="var(--pg-warn-edge)" stroke-width="1.2" d="M2 6 16 1l14 5v10c0 8-7 14-14 17C9 30 2 24 2 16z"/>' +
      '<path d="M16 9v8" stroke="#1e2126" stroke-width="3.8" stroke-linecap="round"/>' +
      '<circle cx="16" cy="25.5" r="2.4" fill="#1e2126"/>' +
      "</svg>";

    let latestData = null;
    let latestIsAuth = false;
    let hasLoaded = false;
    let serverNowAtFetchSecs = null;
    let clientNowAtFetchMs = 0;
    let fetchInFlight = false;
    let pendingRefetch = false;
    let popoverOpen = false;
    let loginTipOpen = false;
    let loginTipPinned = false;
    let lastPathname = location.pathname;
    let lastHadHeader = false;
    let lastDark = null;
    let lastHdrKey = "";
    let lastLoginKey = "";
    let lastPopoverKey = "";
    // The parts of the popover that change while the rest stays.
    let popoverLive = null;
    // Its content has changed, but something in it is selected.
    let popoverWaits = false;
    let observedAnchor = null;
    let rafId = 0;
    const resizeObs =
      typeof ResizeObserver === "function" ? new ResizeObserver(() => scheduleRender()) : null;

    function observeAnchor(el) {
      if (!resizeObs || el === observedAnchor) return;
      if (observedAnchor) resizeObs.unobserve(observedAnchor);
      observedAnchor = el || null;
      if (observedAnchor) resizeObs.observe(observedAnchor);
    }

    const host = document.createElement("div");
    host.id = "picket-guard-ui-host";
    host.style.cssText = "position:fixed;inset:0;pointer-events:none;z-index:99999;";
    const shadow = host.attachShadow({ mode: "open" });

    const style = document.createElement("style");
    style.textContent = `
      :host {
        font-family: Inter, "UI Sans", -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
        font-size: 12px;
        line-height: 1.4;
        -webkit-font-smoothing: antialiased;
      }
      .hdr-slot {
        position: fixed;
        display: none;
        align-items: center;
        pointer-events: auto;
      }
      .hdr-slot.visible { display: flex; }
      .hdr-btn {
        display: inline-flex;
        align-items: center;
        justify-content: center;
        gap: 6px;
        margin: 0;
        border: 0;
        background: transparent;
        color: var(--pg-icon);
        font: inherit;
        font-size: 12.5px;
        font-weight: 500;
        cursor: pointer;
        border-radius: 6px;
        transition: color 120ms ease, background 120ms ease;
        white-space: nowrap;
        box-sizing: border-box;
      }
      .hdr-btn.healthy {
        width: 24px;
        height: 24px;
        padding: 0;
      }
      .hdr-btn.healthy:hover {
        color: var(--pg-fg);
      }
      .hdr-btn.attention {
        height: 28px;
        padding: 0 6px;
        color: var(--pg-fg);
      }
      .hdr-btn.attention:hover {
        background: var(--pg-hover-bg);
      }
      .hdr-btn:focus-visible,
      .login-trigger:focus-visible {
        outline: 2px solid var(--pg-focus);
        outline-offset: 2px;
      }
      .ic-fence,
      .ic-warn {
        width: 19px;
        height: 20px;
        flex: 0 0 auto;
        display: block;
      }
      .login-healthy .ic-fence,
      .login-trigger .ic-warn {
        width: 13px;
        height: 14px;
      }

      /* Login caption */
      .login-slot {
        position: fixed;
        display: none;
        flex-direction: column;
        align-items: center;
        pointer-events: none;
      }
      .login-slot.visible { display: flex; }
      .login-healthy {
        display: inline-flex;
        align-items: center;
        gap: 6px;
        color: var(--pg-login-muted);
        font-size: 12px;
        font-weight: 400;
        user-select: text;
        pointer-events: auto;
        white-space: nowrap;
      }
      .login-trigger {
        display: inline-flex;
        align-items: center;
        gap: 6px;
        margin: 0;
        padding: 2px 6px;
        border: 0;
        border-radius: 4px;
        background: transparent;
        color: var(--pg-warn);
        font: inherit;
        font-size: 12px;
        font-weight: 500;
        cursor: pointer;
        pointer-events: auto;
        white-space: nowrap;
      }
      .login-tip {
        position: relative;
        margin-top: 8px;
        padding: 8px 12px;
        border-radius: 6px;
        background: #212429;
        color: #f3f4f6;
        font-size: 12px;
        line-height: 1.45;
        text-align: center;
        box-shadow: 0 8px 20px rgba(0, 0, 0, 0.24);
        max-width: 260px;
        display: none;
        pointer-events: auto;
        user-select: text;
      }
      .login-tip.open { display: block; }
      .login-tip::before {
        content: "";
        position: absolute;
        top: -5px;
        left: 50%;
        width: 10px;
        height: 10px;
        background: #212429;
        transform: translateX(-50%) rotate(45deg);
      }
      .login-slot.fallback {
        flex-direction: column-reverse;
        align-items: flex-start;
      }
      .login-slot.fallback .login-tip {
        margin-top: 0;
        margin-bottom: 8px;
      }
      .login-slot.fallback .login-tip::before {
        top: auto;
        bottom: -5px;
        left: 24px;
        transform: rotate(45deg);
      }
      .login-tip-sub {
        color: #cbd5e1;
      }

      /* Authenticated popover */
      .popover {
        position: fixed;
        width: 288px;
        max-width: calc(100vw - 24px);
        max-height: calc(100vh - 76px);
        overflow-y: auto;
        padding: 12px 14px;
        border-radius: 8px;
        border: 0;
        background: var(--pg-pop-bg);
        color: var(--pg-fg);
        box-shadow: var(--pg-pop-shadow);
        pointer-events: auto;
        display: none;
        box-sizing: border-box;
        -webkit-user-select: text;
        user-select: text;
      }
      .popover.open { display: block; }
      .pop-head {
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 8px;
        padding-bottom: 9px;
        margin-bottom: 9px;
        border-bottom: 1px solid var(--pg-divider);
      }
      .pop-title {
        display: inline-flex;
        align-items: center;
        gap: 7px;
        font-size: 13px;
        font-weight: 600;
      }
      .pop-title .ic-fence {
        width: 15px;
        height: 16px;
      }
      .status-dot-wrap {
        display: inline-flex;
        align-items: center;
        gap: 6px;
        font-size: 12px;
        font-weight: 400;
        color: var(--pg-key);
        white-space: nowrap;
      }
      .status-dot-wrap.warn {
        color: var(--pg-warn-fg);
      }
      .status-dot {
        width: 7px;
        height: 7px;
        border-radius: 50%;
        background: var(--pg-ok-dot);
        flex: 0 0 auto;
      }
      .status-dot-wrap.warn .status-dot {
        background: var(--pg-warn);
      }
      .status-text {
        font-size: 12.5px;
        font-weight: 400;
        white-space: nowrap;
      }
      .status-text.ok {
        color: var(--pg-ok-fg);
      }
      .status-text.warn {
        color: var(--pg-warn-fg);
      }
      .status-text.muted {
        color: var(--pg-val);
      }
      .pop-sec {
        padding: 8px 0;
      }
      .pop-head + .pop-sec { padding-top: 0; }
      .pop-sec:last-child { padding-bottom: 0; }
      .pop-sec + .pop-sec {
        border-top: 1px solid var(--pg-divider);
      }
      .pop-sec-head {
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 8px;
        margin-bottom: 4px;
        font-size: 12px;
        font-weight: 600;
      }
      .pop-sec-head:last-child {
        margin-bottom: 0;
      }
      .pop-row {
        display: flex;
        justify-content: space-between;
        gap: 12px;
        padding: 3px 0;
        font-size: 12.5px;
      }
      .pop-k {
        color: var(--pg-key);
        font-weight: 400;
      }
      .pop-v {
        color: var(--pg-val);
        font-weight: 400;
        text-align: right;
        font-variant-numeric: tabular-nums;
      }
      .pop-ap .pop-k {
        min-width: 0;
        overflow-wrap: anywhere;
      }
      .pop-ap .pop-v {
        flex: 0 0 auto;
      }
      .pop-ap.warn .pop-v {
        color: var(--pg-warn-fg);
      }
      .pop-note {
        margin-top: 6px;
        font-size: 11.5px;
        color: var(--pg-val);
        word-break: break-word;
      }
      .pop-note.warn {
        color: var(--pg-warn-fg);
      }
      .pop-foot {
        margin-top: 2px;
        padding-top: 8px;
        border-top: 1px solid var(--pg-divider);
        display: flex;
        justify-content: flex-end;
      }
      .pop-link {
        color: var(--pg-link);
        text-decoration: none;
        font-size: 12px;
        font-weight: 500;
      }
      .pop-link:hover {
        text-decoration: underline;
      }
    `;

    const hdrSlot = document.createElement("div");
    hdrSlot.className = "hdr-slot";
    const hdrBtn = document.createElement("button");
    hdrBtn.type = "button";
    hdrBtn.className = "hdr-btn";
    hdrSlot.appendChild(hdrBtn);

    const loginSlot = document.createElement("div");
    loginSlot.className = "login-slot";
    const loginTriggerWrap = document.createElement("div");
    const loginTip = document.createElement("div");
    loginTip.className = "login-tip";
    loginTip.setAttribute("role", "tooltip");
    loginSlot.append(loginTriggerWrap, loginTip);

    const popover = document.createElement("div");
    popover.className = "popover";
    popover.setAttribute("role", "dialog");
    popover.setAttribute("aria-label", "Picket status");

    shadow.append(style, hdrSlot, loginSlot, popover);

    function parseRgbLuminance(bg) {
      const m = bg && bg.match(/rgba?\((\d+),\s*(\d+),\s*(\d+)(?:,\s*([0-9.]+))?\)/);
      if (!m) return null;
      if (m[4] !== undefined && parseFloat(m[4]) === 0) return null;
      return 0.299 * +m[1] + 0.587 * +m[2] + 0.114 * +m[3];
    }

    function detectDark(refEl) {
      const candidates = [
        refEl,
        document.querySelector("#portal-root header"),
        document.querySelector("#portal-root main"),
        document.body,
      ];
      for (const el of candidates) {
        if (!el) continue;
        const lum = parseRgbLuminance(getComputedStyle(el).backgroundColor);
        if (lum !== null) return lum < 128;
      }
      return false;
    }

    function applyTheme(dark) {
      if (dark === lastDark) return;
      lastDark = dark;
      const vars = dark
        ? {
            "--pg-fg": "#f9fafa",
            "--pg-key": "#dee0e3",
            "--pg-val": "rgba(255, 255, 255, 0.65)",
            "--pg-login-muted": "#9aa3b2",
            "--pg-icon": "#9aa3b2",
            "--pg-brand": "#5ba6ff",
            "--pg-hover-bg": "rgba(255, 255, 255, 0.08)",
            "--pg-pop-bg": "#1c1e21",
            "--pg-pop-shadow":
              "0 8px 24px 0 rgba(0, 0, 0, 0.4), 0 0 1px 0 rgba(237, 237, 237, 0.08)",
            "--pg-divider": "rgba(255, 255, 255, 0.09)",
            "--pg-ok-dot": "#38cc65",
            "--pg-ok-fg": "#38cc65",
            "--pg-warn": "var(--color-orange-06, #e79913)",
            "--pg-warn-fg": "#f5b841",
            "--pg-warn-icon": "#f5c33b",
            "--pg-warn-edge": "#f5c33b",
            "--pg-link": "#4797ff",
            "--pg-focus": "#4797ff",
          }
        : {
            "--pg-fg": "#212327",
            "--pg-key": "#212327",
            "--pg-val": "#5c6470",
            "--pg-login-muted": "#6b7280",
            "--pg-icon": "#808893",
            "--pg-brand": "#0968d5",
            "--pg-hover-bg": "rgba(33, 35, 39, 0.06)",
            "--pg-pop-bg": "#ffffff",
            "--pg-pop-shadow":
              "0 8px 24px 0 rgba(33, 35, 39, 0.08), 0 0 1px 0 rgba(33, 35, 39, 0.08)",
            "--pg-divider": "rgba(33, 35, 39, 0.08)",
            "--pg-ok-dot": "#18984b",
            "--pg-ok-fg": "#117a3f",
            "--pg-warn": "var(--color-orange-06, #f5a524)",
            "--pg-warn-fg": "#b45309",
            "--pg-warn-icon": "#f0b000",
            "--pg-warn-edge": "#b98500",
            "--pg-link": "#006eff",
            "--pg-focus": "#006eff",
          };
      for (const [k, v] of Object.entries(vars)) {
        host.style.setProperty(k, v);
      }
    }

    function currentGatewayNowSecs() {
      if (serverNowAtFetchSecs !== null) {
        return serverNowAtFetchSecs + Math.max(0, Math.floor((Date.now() - clientNowAtFetchMs) / 1000));
      }
      return Math.floor(Date.now() / 1000);
    }

    function formatAge(unixSecs, nowSecs) {
      if (typeof unixSecs !== "number" || !Number.isFinite(unixSecs) || unixSecs <= 0) {
        return "never";
      }
      const diff = Math.max(0, nowSecs - unixSecs);
      if (diff < 60) return `${diff}s ago`;
      if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
      if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`;
      return `${Math.floor(diff / 86400)}d ago`;
    }

    function isSafeHttpUrl(raw) {
      if (typeof raw !== "string") return false;
      const trimmed = raw.trim();
      return /^https?:\/\/[^\s"'<>]+$/i.test(trimmed);
    }

    // The access points' Guards, as Picket Edge judged them. Null if none is meant to have one, or if this
    // comes from a Picket Edge or Guard that doesn't tell. `known` is false once the data is out of date.
    function accessPointsState(d, edgeActive, nowSecs) {
      // After signing out, the data from before stays until the next answer.
      const aps = latestIsAuth && !isLoginPath(location.pathname) ? d.access_points : null;
      if (!aps || typeof aps !== "object") return null;
      const age = nowSecs - aps.written_at_unix;
      const known = edgeActive && age >= 0 && age <= aps.max_age_secs;
      const notOk = known && Array.isArray(aps.not_ok) ? aps.not_ok : [];
      const lines = notOk.map((ap) => ({
        name: String(ap.name),
        text: AP_REASONS[ap.reason] || "not OK",
        failed: !AP_PENDING.includes(ap.reason),
      }));
      return {
        known,
        edgeActive,
        ok: aps.ok,
        targets: aps.targets,
        lines,
        more: known ? aps.targets - aps.ok - lines.length : 0,
        age: formatAge(aps.written_at_unix, nowSecs),
      };
    }

    // For the header. An unknown state is no reason: an older Picket Edge leaves its last data behind.
    function accessPointsReason(aps) {
      const failed = aps ? aps.lines.filter((ap) => ap.failed).map((ap) => ap.name) : [];
      if (failed.length === 0) return "";
      const others = failed.length > 3 ? " and others" : "";
      return `Picket Guard isn't OK on ${failed.slice(0, 3).join(", ")}${others}.`;
    }

    function computeState() {
      if (!latestData || typeof latestData !== "object") {
        return {
          healthy: false,
          edgeKnown: false,
          edgeInstalled: false,
          edgeActive: false,
          edgeVersion: null,
          guardVersion: null,
          guardBadge: "Pending",
          guardOk: false,
          mode: "unknown",
          age: "awaiting check",
          checkedAtUnix: null,
          repairCount: null,
          failures: [],
          summary: "Waiting for first self-test report.",
          picketUiUrl: null,
          accessPoints: null,
          name: "Picket Guard",
          reason: "Picket Guard check pending.",
        };
      }

      const d = latestData;
      const edgeObj = d.edge && typeof d.edge === "object" ? d.edge : null;
      const edgeInstalled = Boolean(edgeObj && edgeObj.installed);
      const edgeActive = Boolean(edgeObj && edgeObj.active);
      const edgeVersion = edgeObj && typeof edgeObj.version === "string" ? edgeObj.version : null;
      const guardVersion = typeof d.guard_version === "string" ? d.guard_version : null;
      const mode = typeof d.mode === "string" ? d.mode : "unknown";
      const checkedAt = typeof d.checked_at_unix === "number" ? d.checked_at_unix : null;
      const maxAge =
        typeof d.max_age_secs === "number" && d.max_age_secs > 0
          ? d.max_age_secs
          : DEFAULT_MAX_AGE_SECS;
      const nowSecs = currentGatewayNowSecs();
      const stale = checkedAt === null || nowSecs - checkedAt > maxAge;
      const age = formatAge(checkedAt, nowSecs);

      const edgeProblem = edgeInstalled && !edgeActive;
      let guardOk = d.guard_ok === true;
      let guardBadge = typeof d.guard_state === "string" ? d.guard_state : "Pending";
      let healthy = d.healthy === true;
      let reason = typeof d.reason === "string" ? d.reason : "";

      if (stale) {
        guardOk = false;
        guardBadge = "Stale";
        healthy = false;
        reason = edgeProblem
          ? "Picket Edge and Picket Guard need attention."
          : "Picket Guard check is stale.";
      } else if (!healthy && !reason) {
        reason = "Picket Guard needs attention.";
      }

      const name = edgeInstalled ? "Picket" : "Picket Guard";
      const failures =
        latestIsAuth && Array.isArray(d.failures)
          ? d.failures.filter((x) => typeof x === "string" && x.trim().length > 0)
          : [];
      const repairCount =
        latestIsAuth && typeof d.repair_count === "number" ? d.repair_count : null;
      const summary =
        latestIsAuth && typeof d.summary === "string" && d.summary.trim().length > 0
          ? d.summary.trim()
          : healthy
            ? "Egress guard check passed."
            : reason;
      const picketUiUrl =
        latestIsAuth && isSafeHttpUrl(d.picket_ui_url) ? d.picket_ui_url.trim() : null;

      const accessPoints = accessPointsState(d, edgeActive, nowSecs);
      const apReason = accessPointsReason(accessPoints);

      return {
        healthy: healthy && !apReason,
        edgeKnown: Boolean(edgeObj),
        edgeInstalled,
        edgeActive,
        edgeVersion,
        guardVersion,
        guardBadge,
        guardOk,
        mode,
        age,
        checkedAtUnix: checkedAt,
        repairCount,
        failures,
        summary,
        picketUiUrl,
        accessPoints,
        name,
        reason: [reason, apReason].filter(Boolean).join(" "),
      };
    }

    function kvRow(label, value) {
      const row = document.createElement("div");
      row.className = "pop-row";
      const k = document.createElement("span");
      k.className = "pop-k";
      k.textContent = label;
      const v = document.createElement("span");
      v.className = "pop-v";
      v.append(value);
      row.append(k, v);
      return row;
    }

    function setText(el, text) {
      if (el.textContent !== text) el.textContent = text;
    }

    function healthEl() {
      const wrap = document.createElement("span");
      const dot = document.createElement("span");
      dot.className = "status-dot";
      wrap.append(dot, document.createElement("span"));
      return wrap;
    }

    function setHealth(wrap, healthy) {
      wrap.className = healthy ? "status-dot-wrap" : "status-dot-wrap warn";
      setText(wrap.lastChild, healthy ? "Healthy" : "Needs attention");
    }

    // What is selected. The page itself sees only the host element of a selection in a shadow root, and not every
    // browser has each of these ways to look inside.
    function selectedRange() {
      const sel = document.getSelection();
      if (sel && sel.getComposedRanges) {
        try {
          return sel.getComposedRanges({ shadowRoots: [shadow] })[0];
        } catch {
          // Safari 17 and 18 take the roots themselves.
          return sel.getComposedRanges(shadow)[0];
        }
      }
      const own = shadow.getSelection ? shadow.getSelection() : sel;
      return own && own.rangeCount > 0 ? own.getRangeAt(0) : null;
    }

    // Its start and its end, if one of them is in the popover.
    function selectionEnds() {
      try {
        const range = selectedRange();
        if (!range || range.collapsed) return [];
        const ends = [range.startContainer, range.endContainer];
        return ends.some((end) => popover.contains(end)) ? ends : [];
      } catch {
        return [];
      }
    }

    function statusTextEl(text, ok) {
      const el = document.createElement("span");
      el.className = ok ? "status-text ok" : "status-text warn";
      el.textContent = text;
      return el;
    }

    function accessPointsHead(aps) {
      const text = aps.known ? `${aps.ok} of ${aps.targets} OK` : "Unknown";
      const el = statusTextEl(text, aps.ok === aps.targets);
      if (!aps.known || (aps.ok < aps.targets && !aps.lines.some((ap) => ap.failed))) {
        el.className = "status-text muted";
      }
      return el;
    }

    function noteEl(text) {
      const note = document.createElement("div");
      note.className = "pop-note";
      note.textContent = text;
      return note;
    }

    function accessPointsSection(aps) {
      const sec = document.createElement("div");
      sec.className = "pop-sec";
      const head = document.createElement("div");
      head.className = "pop-sec-head";
      const title = document.createElement("span");
      title.textContent = "Access points";
      head.append(title, accessPointsHead(aps));
      sec.appendChild(head);
      if (!aps.known) {
        const why = aps.edgeActive ? "No current data from Picket Edge." : "Picket Edge isn't running.";
        sec.appendChild(noteEl(why));
        return sec;
      }
      for (const ap of aps.lines) {
        const row = kvRow(ap.name, ap.text);
        row.classList.add("pop-ap");
        row.classList.toggle("warn", ap.failed);
        sec.appendChild(row);
      }
      if (aps.more > 0) sec.appendChild(noteEl(`+${aps.more} more`));
      popoverLive.apsAge = document.createElement("span");
      sec.appendChild(kvRow("Last update", popoverLive.apsAge));
      return sec;
    }

    // Empty while closed, so that no selection is left in it.
    function hidePopover() {
      popover.classList.remove("open");
      popover.replaceChildren();
      popoverLive = null;
      popoverWaits = false;
      lastPopoverKey = "";
    }

    function renderPopover(st, headerRect, rightOffset) {
      if (!popoverOpen) {
        hidePopover();
        return;
      }
      popover.style.top = `${Math.round(headerRect.bottom)}px`;
      popover.style.right = `${rightOffset}px`;
      popover.classList.add("open");

      // Without the ages and the state at the top, which are updated in place.
      const popKey = JSON.stringify([
        st.edgeKnown,
        st.edgeInstalled,
        st.edgeActive,
        st.edgeVersion,
        st.guardBadge,
        st.guardOk,
        st.mode,
        st.guardVersion,
        st.checkedAtUnix,
        st.repairCount,
        st.failures,
        st.summary,
        st.picketUiUrl,
        st.accessPoints && { ...st.accessPoints, age: null },
      ]);
      const ends = selectionEnds();
      const changed = popKey !== lastPopoverKey;
      // Not once the session has ended: what shows then is no longer for whoever looks at it.
      const signedOut = latestData !== null && !latestIsAuth;
      popoverWaits = changed && popoverLive !== null && ends.length > 0 && !signedOut;
      if (changed && !popoverWaits) {
        lastPopoverKey = popKey;
        buildPopover(st);
      }
      setHealth(popoverLive.health, st.healthy);
      // The ages of new values don't belong to the old ones that still show.
      if (popoverWaits) return;
      const ages = [
        [popoverLive.checkedAge, st.age],
        [popoverLive.apsAge, st.accessPoints && st.accessPoints.age],
      ];
      for (const [el, age] of ages) {
        if (el && !ends.some((end) => el.contains(end))) setText(el, age);
      }
    }

    function buildPopover(st) {
      popover.replaceChildren();
      popoverLive = { health: healthEl(), checkedAge: document.createElement("span"), apsAge: null };

      const head = document.createElement("div");
      head.className = "pop-head";
      const title = document.createElement("span");
      title.className = "pop-title";
      title.innerHTML = FENCE_SVG;
      const titleText = document.createElement("span");
      titleText.textContent = "Picket";
      title.appendChild(titleText);
      head.append(title, popoverLive.health);
      popover.appendChild(head);

      if (st.edgeKnown) {
        const edgeSec = document.createElement("div");
        edgeSec.className = "pop-sec";
        const secHead = document.createElement("div");
        secHead.className = "pop-sec-head";
        const secTitle = document.createElement("span");
        secTitle.textContent = "Picket Edge";
        if (st.edgeInstalled) {
          secHead.append(secTitle, statusTextEl(st.edgeActive ? "Running" : "Stopped", st.edgeActive));
          edgeSec.appendChild(secHead);
          if (st.edgeVersion) {
            edgeSec.appendChild(kvRow("Version", st.edgeVersion));
          }
        } else {
          const notInstalled = document.createElement("span");
          notInstalled.className = "status-text muted";
          notInstalled.textContent = "Not installed";
          secHead.append(secTitle, notInstalled);
          edgeSec.appendChild(secHead);
        }
        popover.appendChild(edgeSec);
      }

      const guardSec = document.createElement("div");
      guardSec.className = "pop-sec";
      const gHead = document.createElement("div");
      gHead.className = "pop-sec-head";
      const gTitle = document.createElement("span");
      gTitle.textContent = "Picket Guard";
      gHead.append(gTitle, statusTextEl(st.guardBadge, st.guardOk));
      guardSec.appendChild(gHead);
      guardSec.appendChild(kvRow("Mode", st.mode));
      if (st.guardVersion) {
        guardSec.appendChild(kvRow("Version", st.guardVersion));
      }
      const checkedRow = kvRow("Last self-test", popoverLive.checkedAge);
      if (st.checkedAtUnix) {
        checkedRow.lastChild.append(` (${new Date(st.checkedAtUnix * 1000).toLocaleTimeString()})`);
      }
      guardSec.appendChild(checkedRow);
      if (st.repairCount !== null) {
        guardSec.appendChild(kvRow("Repairs", String(st.repairCount)));
      }
      if (st.failures.length > 0) {
        const note = document.createElement("div");
        note.className = "pop-note warn";
        for (let i = 0; i < st.failures.length; i++) {
          if (i > 0) note.appendChild(document.createElement("br"));
          note.appendChild(document.createTextNode(st.failures[i]));
        }
        guardSec.appendChild(note);
      } else if (st.summary) {
        const note = document.createElement("div");
        note.className = st.guardOk ? "pop-note" : "pop-note warn";
        note.textContent = st.summary;
        guardSec.appendChild(note);
      }
      popover.appendChild(guardSec);

      if (st.accessPoints) popover.appendChild(accessPointsSection(st.accessPoints));

      if (st.picketUiUrl) {
        const foot = document.createElement("div");
        foot.className = "pop-foot";
        const link = document.createElement("a");
        link.className = "pop-link";
        link.href = st.picketUiUrl;
        link.target = "_blank";
        link.rel = "noopener noreferrer";
        link.textContent = "Open Picket \u2197";
        foot.appendChild(link);
        popover.appendChild(foot);
      }
    }

    function findTopHeader() {
      const header = document.querySelector("#portal-root header");
      if (!header) return null;
      const rect = header.getBoundingClientRect();
      if (rect.height < 40 || rect.height > 64 || rect.top > 4 || rect.width < 300) {
        return null;
      }
      return { header, rect };
    }

    function measureHeaderPlacement(header) {
      let rightEdge = window.innerWidth - 96;
      const rightBtns = Array.from(header.querySelectorAll("button"))
        .map((b) => b.getBoundingClientRect())
        .filter((r) => r.width > 0 && r.height > 0 && r.left > window.innerWidth / 2)
        .sort((a, b) => a.left - b.left);
      if (rightBtns.length > 0) {
        const gap =
          rightBtns.length >= 2 && rightBtns[1].left > rightBtns[0].right
            ? Math.round(rightBtns[1].left - rightBtns[0].right)
            : 16;
        rightEdge = Math.round(rightBtns[0].left) - gap;
      }
      const rightOffset = Math.max(16, window.innerWidth - rightEdge);

      let leftBound = Math.round(window.innerWidth / 2) + 44;
      const absChildren = Array.from(header.children).filter((el) => {
        return getComputedStyle(el).position === "absolute";
      });
      for (const el of absChildren) {
        const svg = el.querySelector("svg");
        if (svg) {
          const sr = svg.getBoundingClientRect();
          if (sr.width > 0 && sr.right > 0) {
            leftBound = Math.max(leftBound, Math.round(sr.right) + 12);
          }
        }
      }
      const leftFlow = Array.from(header.children)
        .filter((el) => getComputedStyle(el).position !== "absolute")
        .map((el) => el.getBoundingClientRect())
        .filter((r) => r.width > 0 && r.height > 0 && r.left < window.innerWidth / 2);
      for (const lr of leftFlow) {
        leftBound = Math.max(leftBound, Math.round(lr.right) + 12);
      }

      return {
        rightOffset,
        availableWidth: Math.max(0, rightEdge - leftBound),
      };
    }

    function render() {
      const pathname = location.pathname;
      const isLogin = isLoginPath(pathname);
      syncLoginNoticeStyle(isLogin);

      if (!document.getElementById("portal-root")) {
        hdrSlot.classList.remove("visible");
        loginSlot.classList.remove("visible");
        hidePopover();
        return;
      }

      const topHeader = !isLogin ? findTopHeader() : null;
      const hasHeader = Boolean(topHeader);

      if (pathname !== lastPathname || hasHeader !== lastHadHeader) {
        lastPathname = pathname;
        lastHadHeader = hasHeader;
        popoverOpen = false;
        loginTipOpen = false;
        loginTipPinned = false;
        fetchStatus();
      }

      if (!hasLoaded) return;

      const st = computeState();

      if (topHeader) {
        loginSlot.classList.remove("visible");
        loginTip.classList.remove("open");

        const { header, rect } = topHeader;
        observeAnchor(header);
        applyTheme(detectDark(header));
        const { rightOffset, availableWidth } = measureHeaderPlacement(header);

        const fullLabel = `${st.name} needs attention`;
        const fullMinWidth = st.name === "Picket" ? 190 : 230;
        const textLabel = st.healthy
          ? ""
          : availableWidth >= fullMinWidth
            ? fullLabel
            : availableWidth >= 100
              ? "Picket"
              : "";
        const hdrKey = `${st.healthy}|${st.name}|${textLabel}|${st.reason}`;
        if (hdrKey !== lastHdrKey) {
          lastHdrKey = hdrKey;
          hdrBtn.replaceChildren();
          if (st.healthy) {
            hdrBtn.className = "hdr-btn healthy";
            hdrBtn.innerHTML = FENCE_SVG;
            hdrBtn.setAttribute("aria-label", `${st.name}: Healthy`);
            hdrBtn.title = `${st.name}: Healthy`;
          } else {
            hdrBtn.className = "hdr-btn attention";
            hdrBtn.innerHTML = WARN_SHIELD_SVG;
            if (textLabel) {
              const span = document.createElement("span");
              span.textContent = textLabel;
              hdrBtn.appendChild(span);
            }
            hdrBtn.setAttribute("aria-label", fullLabel);
            hdrBtn.title = `${fullLabel} \u2014 ${st.reason}`;
          }
        }
        hdrSlot.style.top = `${Math.round(rect.top + (rect.height - (st.healthy ? 24 : 28)) / 2)}px`;
        hdrBtn.setAttribute("aria-expanded", String(popoverOpen));
        hdrSlot.style.right = `${rightOffset}px`;
        hdrSlot.classList.add("visible");

        renderPopover(st, rect, rightOffset);
        return;
      }

      hdrSlot.classList.remove("visible");
      popoverOpen = false;
      hidePopover();

      if (isLogin) {
        const form = document.querySelector("#portal-root main form");
        observeAnchor(form);
        const leftPanel = form ? form.parentElement : null;
        applyTheme(detectDark(leftPanel || document.querySelector("#portal-root main")));

        const loginKey = `${st.healthy}|${st.name}|${st.reason}`;
        if (loginKey !== lastLoginKey) {
          lastLoginKey = loginKey;
          loginTriggerWrap.replaceChildren();
          if (st.healthy) {
            loginTipOpen = false;
            loginTipPinned = false;
            loginTip.classList.remove("open");
            const caption = document.createElement("span");
            caption.className = "login-healthy";
            caption.innerHTML = FENCE_SVG;
            const txt = document.createElement("span");
            txt.textContent = `Protected by ${st.name}`;
            caption.appendChild(txt);
            loginTriggerWrap.appendChild(caption);
          } else {
            const btn = document.createElement("button");
            btn.type = "button";
            btn.className = "login-trigger";
            btn.innerHTML = WARN_SHIELD_SVG;
            const txt = document.createElement("span");
            txt.textContent = `${st.name} needs attention`;
            btn.appendChild(txt);
            btn.addEventListener("mouseenter", () => {
              loginTipOpen = true;
              loginTip.classList.add("open");
            });
            btn.addEventListener("mouseleave", () => {
              if (!loginTipPinned) {
                loginTipOpen = false;
                loginTip.classList.remove("open");
              }
            });
            btn.addEventListener("focus", () => {
              loginTipOpen = true;
              loginTip.classList.add("open");
            });
            btn.addEventListener("blur", () => {
              if (!loginTipPinned) {
                loginTipOpen = false;
                loginTip.classList.remove("open");
              }
            });
            btn.addEventListener("click", (ev) => {
              ev.stopPropagation();
              loginTipPinned = !loginTipPinned;
              loginTipOpen = loginTipPinned;
              loginTip.classList.toggle("open", loginTipOpen);
            });
            loginTriggerWrap.appendChild(btn);

            loginTip.replaceChildren();
            const line1 = document.createElement("div");
            line1.textContent = st.reason;
            const line2 = document.createElement("div");
            line2.className = "login-tip-sub";
            line2.textContent = "Sign in for details.";
            loginTip.append(line1, line2);
          }
        }
        loginTip.classList.toggle("open", !st.healthy && loginTipOpen);

        if (form) {
          const fr = form.getBoundingClientRect();
          if (fr.width >= 160 && fr.bottom > 0 && fr.bottom + 48 < window.innerHeight) {
            const centerX = Math.round(fr.left + fr.width / 2);
            loginSlot.classList.remove("fallback");
            loginSlot.style.left = `${centerX}px`;
            loginSlot.style.top = `${Math.round(fr.bottom + 20)}px`;
            loginSlot.style.bottom = "auto";
            loginSlot.style.transform = "translateX(-50%)";
            loginSlot.classList.add("visible");
            return;
          }
        }
        loginSlot.classList.add("fallback");
        loginSlot.style.left = "20px";
        loginSlot.style.top = "auto";
        loginSlot.style.bottom = "18px";
        loginSlot.style.transform = "none";
        loginSlot.classList.add("visible");
        return;
      }

      observeAnchor(null);
      loginSlot.classList.remove("visible");
      loginTip.classList.remove("open");
    }

    function scheduleRender() {
      if (rafId) return;
      rafId = requestAnimationFrame(() => {
        rafId = 0;
        try {
          render();
        } catch {}
      });
    }

    hdrBtn.addEventListener("click", (ev) => {
      ev.stopPropagation();
      popoverOpen = !popoverOpen;
      if (popoverOpen) fetchStatus();
      scheduleRender();
    });

    document.addEventListener(
      "pointerdown",
      (ev) => {
        const path = ev.composedPath ? ev.composedPath() : [];
        if (popoverOpen && !path.includes(host)) {
          popoverOpen = false;
          scheduleRender();
        }
        if (loginTipPinned && !path.includes(host)) {
          loginTipPinned = false;
          loginTipOpen = false;
          loginTip.classList.remove("open");
        }
      },
      true
    );

    document.addEventListener("selectionchange", () => {
      if (popoverWaits) scheduleRender();
    });

    document.addEventListener("keydown", (ev) => {
      if (ev.key === "Escape" && (popoverOpen || loginTipOpen)) {
        popoverOpen = false;
        loginTipPinned = false;
        loginTipOpen = false;
        scheduleRender();
      }
    });

    async function fetchJson(url) {
      const res = await fetch(url, { cache: "no-store", credentials: "same-origin" });
      if (!res.ok) return null;
      const ct = res.headers.get("content-type") || "";
      if (!ct.includes("application/json")) return null;
      const dateHeader = res.headers.get("date");
      const parsedDate = dateHeader ? Date.parse(dateHeader) : NaN;
      if (Number.isFinite(parsedDate)) {
        serverNowAtFetchSecs = Math.floor(parsedDate / 1000);
        clientNowAtFetchMs = Date.now();
      }
      return await res.json();
    }

    async function fetchStatus() {
      if (fetchInFlight) {
        pendingRefetch = true;
        return;
      }
      fetchInFlight = true;
      try {
        const isLogin = isLoginPath(location.pathname);
        const hasHeader = !isLogin && Boolean(findTopHeader());
        let data = null;
        let isAuth = false;

        if (hasHeader) {
          data = await fetchJson(AUTH_STATUS_URL);
          if (data) isAuth = true;
        }
        if (!data) {
          data = await fetchJson(PUBLIC_STATUS_URL);
          isAuth = false;
        }
        latestData = data;
        latestIsAuth = isAuth;
      } catch {
        latestData = null;
        latestIsAuth = false;
      } finally {
        hasLoaded = true;
        fetchInFlight = false;
        scheduleRender();
        if (pendingRefetch) {
          pendingRefetch = false;
          fetchStatus();
        }
      }
    }

    function init() {
      if (!document.body) return;
      document.body.appendChild(host);
      const portalRoot = document.getElementById("portal-root");
      const observeTarget = portalRoot || document.body;
      const mo = new MutationObserver((records) => {
        for (const rec of records) {
          if (rec.target !== host) {
            scheduleRender();
            break;
          }
        }
      });
      mo.observe(observeTarget, {
        childList: true,
        subtree: true,
      });
      const themeMo = new MutationObserver(scheduleRender);
      const themeOpts = { attributes: true, attributeFilter: ["class", "style", "data-theme"] };
      themeMo.observe(document.documentElement, themeOpts);
      themeMo.observe(document.body, themeOpts);
      if (portalRoot) themeMo.observe(portalRoot, themeOpts);
      window.addEventListener("resize", scheduleRender);
      window.addEventListener("popstate", () => {
        popoverOpen = false;
        loginTipPinned = false;
        loginTipOpen = false;
        fetchStatus();
      });
      fetchStatus();
      setInterval(fetchStatus, POLL_MS);
    }

    if (document.readyState === "loading") {
      document.addEventListener("DOMContentLoaded", init, { once: true });
    } else {
      init();
    }
  } catch {}
})();
