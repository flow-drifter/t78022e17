# picket-core packaging

- `picket-core.service`: the service (`run`), hardened, with `RestartPreventExitStatus=78` so a
  missing marker, a missing database or one of another schema version than the release's leaves
  core stopped. Its one capability, `CAP_NET_BIND_SERVICE`, lets core bind ports below 1024.
- `picket-core-init.service`: a oneshot ordered before it that runs `init` while the data
  directory has no marker (`ConditionPathExists=!`). The first admin password is in
  `/var/lib/picket-core/initial-password` (0600); the unit sends `init`'s output to `/dev/null`
  so the password never reaches the journal. If a read or write fails, it is tried again every five
  seconds, and it starts `picket-core.service` once it has worked. A directory that holds something else is
  refused (exit 78) and not tried again.
- `debian/postinst`: creates the `picket-core` system user and `/var/lib/picket-core` (0750).
  Core sets its own umask (077), so its databases and keys are 0600 however it is started, and
  one process at a time holds the data directory (an `flock` on it): `passwd` or `edges add`
  against a running core exits 75 and changes nothing.
- Retention's wall-clock deletes wait until the clock is synchronised (systemd-timesyncd's flag
  or `timedatectl`'s `NTPSynchronized`; README §2 Clocks).
- The `.deb` is built with `cargo deb -p picket-core` (metadata in `apps/picket-core/Cargo.toml`).
  Package the browser extension archives first (`cd browser-extension && PICKET_VERSION=<version> npm run package`)
  so `cargo-deb` installs both `picket-browser-extension-<version>-brave.zip` and the unsigned
  `picket-browser-extension-<version>-firefox.xpi` (`docs/decisions/0012-unsigned-firefox-extension.md`)
  under `/usr/share/picket-core/browser-extension/`.
  It ships the binary stripped; the debug symbols go to `picket-core-dbgsym_<version>_amd64.ddeb`
  (`/usr/lib/debug/.build-id/`), for symbolising a backtrace.
  Finish the package with `scripts/bundle-edge-releases.sh` as described in
  `docs/edge-release.md`. This installs the matching x86_64 and aarch64 releases
  under `/usr/share/picket-core/edge/<version>/`.
