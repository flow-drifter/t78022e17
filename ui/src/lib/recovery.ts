/**
 * Offline backup and recovery commands for systemd and Docker installs.
 * Recovery chains stop, recover, and start with `&&` so Core starts only when `recover` accepts the archive;
 * a refused archive leaves Core stopped so the operator can inspect the error first.
 */
export const OFFLINE_BACKUP_COMMAND = "picket-core backup --data-dir <data-dir> --output <file>";

export function offlineRecoveryCommand(container: boolean): string {
  return container
    ? String.raw`docker stop picket-core && \
docker run --rm -v <data-dir>:/var/lib/picket-core -v /path/to/backup.tar.zst:/backup.tar.zst:ro picket-core:<version> recover --data-dir /var/lib/picket-core --archive /backup.tar.zst && \
docker start picket-core`
    : String.raw`sudo systemctl stop picket-core && \
sudo -u picket-core picket-core recover --data-dir /var/lib/picket-core --archive /path/to/backup.tar.zst && \
sudo systemctl start picket-core`;
}
