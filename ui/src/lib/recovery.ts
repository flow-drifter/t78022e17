// Offline backup and recovery commands for systemd and Docker installs. Starting Core is a command of its own:
// a refused archive leaves Core stopped, so the operator can look at the error first.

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

/**
 * Writes to the data directory: Core's user can write there, also in a container, and nobody else can read it. The
 * reader's own shell fills in the time, before `sudo` or `docker` runs, so that every backup has a new name.
 */
export const offlineBackupCommand = (container: boolean) =>
  offlineCommand(container, "backup", " --output /var/lib/picket-core/backup-$(date +%Y%m%d-%H%M%S).tar.zst");

/** On a fresh host there is no container to stop yet: the restore must go on after `docker stop` fails. */
export function offlineRecoveryCommand(container: boolean): string {
  return container
    ? `docker stop picket-core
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

/** The data directory of a new container: Core's user in the image must own it. */
export const CREATE_DATA_DIR = "sudo install -d -o 7443 -g 7443 -m 0750 <data-dir>";

/** Creates and starts the container on a fresh host, as `packaging/docker/Dockerfile` describes it. */
export const CREATE_CONTAINER = String.raw`docker run -d --name picket-core --network host -v <data-dir>:/var/lib/picket-core --read-only \
  --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges --memory 2g \
  --log-driver local --log-opt max-size=50m --log-opt max-file=5 \
  --restart on-failure:5 picket-core:<version>`;
