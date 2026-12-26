/**
 * Offline backup and recovery commands for systemd and Docker installs.
 * Recovery chains stop, recover, and start with `&&` so Core starts only when `recover` accepts the archive;
 * a refused archive leaves Core stopped so the operator can inspect the error first.
 */
export const OFFLINE_BACKUP_COMMAND = "picket-core backup --data-dir <data-dir> --output <file>";

export function offlineRecoveryCommand(container: boolean): string {
  return container
    ? String.raw`docker stop picket-core && \
docker run --rm --network host -v <data-dir>:/var/lib/picket-core -v /path/to/backup.tar.zst:/backup.tar.zst:ro picket-core:<version> recover --data-dir /var/lib/picket-core --archive /backup.tar.zst`
    : String.raw`sudo systemctl stop picket-core && \
sudo -u picket-core picket-core recover --data-dir /var/lib/picket-core --archive /path/to/backup.tar.zst`;
}

/** Resets the accepted backup's listeners, when `recover` warns that this host can't serve them. */
export function resetListenersCommand(container: boolean): string {
  return container
    ? "docker run --rm --network host -v <data-dir>:/var/lib/picket-core picket-core:<version> reset-listeners --data-dir /var/lib/picket-core --web-addresses <host-address>"
    : "sudo -u picket-core picket-core reset-listeners --data-dir /var/lib/picket-core";
}

/** Starts Core, which installs the accepted backup. */
export function startCoreCommand(container: boolean): string {
  return container ? "docker start picket-core" : "sudo systemctl start picket-core";
}
