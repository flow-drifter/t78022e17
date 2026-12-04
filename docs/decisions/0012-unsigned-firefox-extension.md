# 0012 — The Firefox extension stays unsigned

Status: decided by the owner; guidance built (#182).

## Context

Picket ships its browser extension (the block page and temporary allows) as an unsigned
`.xpi`, served by core. Release Firefox installs only add-ons Mozilla has signed. Firefox ESR,
Developer Edition and Nightly install an unsigned add-on only with `xpinstall.signatures.required`
set to `false`, and that pref turns signature checks off for **every** add-on in the profile.
Someone who wants Picket's block page therefore weakens a protection that also covers unrelated
add-ons (#182).

## Options

- **Unlisted signing by Mozilla (AMO).** Each release build goes to Mozilla for automated review
  and comes back signed; core would still host the download, and release Firefox would install
  it. Rejected by the owner: no Picket build is sent to Mozilla.
- **Enterprise policy instead of the pref** (`policies.json`, `ExtensionSettings`). Rejected: a
  policy can force-install or allow an add-on, but it doesn't lift the signature requirement on
  any channel, so the pref is still needed. A policy also applies to the whole installation
  rather than one profile.
- **Keep it unsigned and contain the weakened check** (chosen): use the pref only in a Firefox
  profile kept for Picket: this extension and the content blocker that reads Picket's browser
  lists.

## Decision

- **Supported:** Firefox ESR 128 or later (the manifest's `strict_min_version`), Developer
  Edition and Nightly. ESR is the stable choice; Developer Edition and Nightly are pre-release
  channels. Release Firefox is not supported, and the guidance says so.
- **The guidance** (core's Browser extension page, `browser-extension/README.md`):
  1. Create a separate profile (`about:profiles` → *Create a New Profile*) for browsing with
     Picket, and install only two add-ons there: this extension and the content blocker that
     reads Picket's browser lists.
  2. Set `xpinstall.signatures.required` to `false` in that profile only.
  3. Install the `.xpi` from core after checking its SHA-256.
  4. Update by installing the newer `.xpi` over it. The ID is fixed and settings are kept. There
     is no update server.
- **The stated risk:**
  - Every add-on in that profile goes unchecked, which is why it holds only these two.
  - The SHA-256 shown in core comes from core, so it doesn't protect against a compromised core.
  - The extension is optional: DNS filtering and the block response work without it.
- **Packaging:** what an unsigned permanent install needs is already in the build and tested
  (`test/manifest.test.ts`):
  - the fixed `browser_specific_settings.gecko.id` (`picket-browser-extension@picket.home.arpa`),
    without which Firefox refuses an unsigned permanent install;
  - `strict_min_version` 128.0;
  - no `update_url`;
  - reproducible archives with `.sha256` files, checked in CI.

  No signing step, AMO credentials or `web-ext sign` exist in the build or CI, and none are to
  be added.

## Consequences

- An operator who follows the guidance limits the unchecked add-ons to Picket's extension and
  the content blocker that reads its browser lists. One who
  turns the pref off in a daily profile with other add-ons is told the cost.
- Playwright's Firefox requires signed add-ons, so the automated browser tests install the
  extension as a temporary add-on. The unsigned permanent install was checked by hand on Firefox
  ESR 153 (`browser-extension/README.md`, "Checked by hand").
- Revisit only if the owner accepts sending builds to Mozilla. Unlisted signing would then
  replace the profile guidance.
