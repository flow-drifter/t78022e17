/** A command to run on Core's host, as the Debian package needs it and as a container does. */
export function OfflineCommand({ command }: Readonly<{ command: (container: boolean) => string }>) {
  return (
    <>
      <code>{command(false)}</code>, or if Core runs in a container, <code>{command(true)}</code>
    </>
  );
}
