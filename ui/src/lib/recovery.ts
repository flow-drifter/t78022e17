/**
 * Offline backup and recovery commands for systemd and Docker installs.
 * Recovery chains stop, recover, and start with `&&` so Core starts only when `recover` accepts the archive;
 * a refused archive leaves Core stopped so the operator can inspect the error first.
 */
/**
 * A command on the data directory of the Debian package or of a container. Only Core's own user can read that
 * directory. `passwd` asks for the new password, so it needs the container's terminal.
 */
export function offlineCommand(container: boolean, command: string, args = ""): string {
  const run = `${command} --data-dir /var/lib/picket-core${args}`;
  const terminal = command === "passwd" ? " -it" : "";
  return container
    ? `docker run --rm${terminal} --network host -v <data-dir>:/var/lib/picket-core picket-core:<version> ${run}`
    : `sudo -u picket-core picket-core ${run}`;
}

/** Writes to the data directory: Core's user can write there, also in a container, and nobody else can read it. */
export const offlineBackupCommand = (container: boolean) =>
  offlineCommand(container, "backup", " --output /var/lib/picket-core/backup.tar.zst");

export function offlineRecoveryCommand(container: boolean): string {
  return container
    ? String.raw`docker stop picket-core && \
docker run --rm --network host -v <data-dir>:/var/lib/picket-core -v /path/to/backup.tar.zst:/backup.tar.zst:ro picket-core:<version> recover --data-dir /var/lib/picket-core --archive /backup.tar.zst`
    : String.raw`sudo systemctl stop picket-core && \
sudo -u picket-core picket-core recover --data-dir /var/lib/picket-core --archive /path/to/backup.tar.zst`;
}

/** Resets the accepted backup's listeners, when `recover` warns that this host can't serve them. */
export function resetListenersCommand(container: boolean): string {
  return offlineCommand(container, "reset-listeners", container ? " --web-addresses <host-address>" : "");
}

/** Starts Core, which installs the accepted backup. */
export function startCoreCommand(container: boolean): string {
  return container ? "docker start picket-core" : "sudo systemctl start picket-core";
}
