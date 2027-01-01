// Who is signed in, and the account.
import type { Core } from "../../core";
import { random } from "../../ids";
import { Refusal, type Routes, type Schemas } from "../../routes";
import { parseCoreDuration } from "../../../src/lib/duration";
import { DAY, HOUR, iso, MINUTE } from "../../time";

/** The one password that the demo refuses, to show what the page says then. */
const REFUSED = "wrong";
const USER = "admin";

export class Session {
  signedIn = true;
  #createdAt: number;
  #count = 0;
  account: Schemas["AccountView"];

  constructor(core: Core) {
    const age = core.sample === "new" ? 110 * MINUTE : 20 * MINUTE;
    this.#createdAt = core.startedAt - age;
    this.account = {
      user: USER,
      provider: "local",
      initial_password: false,
      password_changed_at: iso(core.startedAt - (core.sample === "new" ? 110 * MINUTE : 39 * DAY)),
      compact_rows: false,
      theme: null,
    };
  }

  get id(): string {
    return random(`session:${this.#count}`, 22);
  }

  begin(now: number) {
    this.signedIn = true;
    this.#createdAt = now;
    this.#count += 1;
  }

  view(core: Core): Schemas["SessionView"] {
    const { web } = core.settings;
    const seconds = (text: string | undefined, usual: number) => (text ? parseCoreDuration(text) : null) ?? usual / 1000;
    return {
      id: this.id,
      user: USER,
      provider: "local",
      created_at: iso(this.#createdAt),
      expires_at: iso(this.#createdAt + seconds(web?.session_lifetime, 12 * HOUR) * 1000),
      idle_timeout_s: seconds(web?.session_idle, HOUR),
    };
  }
}

export const sessionRoutes = {
  "GET /session": (core) => core.areas.system.session.view(core),
  "POST /session": (core, { body, now }) => {
    const { session } = core.areas.system;
    if (body.user !== USER || body.password === "" || body.password === REFUSED) throw new Refusal(401, "invalid_credentials", "wrong user or password");
    session.begin(now);
    return session.view(core);
  },
  "DELETE /session": (core, { query }) => {
    const { session } = core.areas.system;
    if (session.signedIn && query.session !== undefined && query.session !== session.id) {
      throw new Refusal(409, "session_mismatch", "this browser holds another session than the one the sign-out names; nothing was signed out");
    }
    session.signedIn = false;
  },
  "GET /account": (core) => core.areas.system.session.account,
  "PUT /account/preferences": (core, { body }) => {
    const { session } = core.areas.system;
    session.account = { ...session.account, ...body };
    return session.account;
  },
  "POST /account/password": (core, { body, now }) => {
    const { session } = core.areas.system;
    if (body.current === REFUSED) throw new Refusal(403, "forbidden", "the current password is wrong");
    const control = /\p{Cc}/u.test(body.new);
    if (body.new === "" || control || new TextEncoder().encode(body.new).length > 1024) {
      throw new Refusal(422, "invalid", "a password has 1 to 1024 bytes and no control characters");
    }
    // A new password ends every session and begins one for who changed it.
    session.begin(now);
    session.account = { ...session.account, initial_password: false, password_changed_at: iso(now) };
  },
} satisfies Partial<Routes>;
