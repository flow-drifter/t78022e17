import { CopyValue } from "../../console/copy";

export function CommandBlock({ label, value, caption }: Readonly<{ label: string; value: string; caption?: string }>) {
  return (
    <div className="subscription command-block">
      {caption && <small>{caption}</small>}
      <CopyValue label={label} value={value} />
    </div>
  );
}

/** A command to run on Core's host, as the Debian package needs it and as a container does. */
export function OfflineCommand({ command }: Readonly<{ command: (container: boolean) => string }>) {
  return (
    <>
      <code>{command(false)}</code>, or if Core runs in a container, <code>{command(true)}</code>
    </>
  );
}

export function InstallationSelector({
  container,
  onSelectContainer,
}: Readonly<{
  container: boolean;
  onSelectContainer: (next: boolean) => void;
}>) {
  return (
    <fieldset className="segments" aria-label="Installation">
      {[false, true].map((isDocker) => (
        <button
          key={String(isDocker)}
          type="button"
          aria-pressed={container === isDocker}
          onClick={() => onSelectContainer(isDocker)}
        >
          {isDocker ? "Docker" : "Systemd"}
        </button>
      ))}
    </fieldset>
  );
}
