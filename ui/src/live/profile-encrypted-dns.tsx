import type { ReactNode } from "react";
import { LockKeyhole } from "lucide-react";
import { errorMessage } from "@/api/errors";
import type { ProfileUsage, Settings } from "@/api/types";
import { dohUrl, dotName, encryptedDns, type EncryptedDns } from "@/features/network/edge-dns";
import { isDnsLabel } from "@/lib/ids";
import { escapeControl } from "@/lib/text";
import { CopyValue } from "../../console/copy";
import { Note, Section } from "../../console/primitives";
import { fmt, type Go } from "../../console/routes";

export interface ProfileEncryptedDnsContext {
  settings: Settings | undefined;
  settingsPending: boolean;
  settingsError: unknown;
  onRetrySettings: () => void;
  usage: ProfileUsage | undefined;
  usagePending: boolean;
  usageFetching?: boolean;
  usageHasData?: boolean;
  usageError: unknown;
  onRetryUsage: () => void;
}

function namedAccessParts(usage: ProfileUsage | undefined, safeId: string): string[] {
  const defaultNetworks = new Set(
    (usage?.bindings ?? []).filter((b) => !b.additional).map((b) => `${b.edge}:${b.object}`),
  ).size;
  const additionalNetworks = new Set(
    (usage?.bindings ?? []).filter((b) => b.additional).map((b) => `${b.edge}:${b.object}`),
  ).size;
  const defaultMembers = new Set(
    (usage?.members ?? []).filter((m) => m.role === "profile").map((m) => m.mac.toLowerCase()),
  ).size;
  const allowMembers = new Set(
    (usage?.members ?? []).filter((m) => m.role === "allow").map((m) => m.mac.toLowerCase()),
  ).size;

  const parts: string[] = [];
  if (defaultNetworks > 0) {
    parts.push(`${fmt(defaultNetworks)} default ${defaultNetworks === 1 ? "network" : "networks"}`);
  }
  if (additionalNetworks > 0) {
    parts.push(`${fmt(additionalNetworks)} additional ${additionalNetworks === 1 ? "network" : "networks"}`);
  }
  if (defaultMembers > 0) {
    parts.push(`${fmt(defaultMembers)} ${defaultMembers === 1 ? "device" : "devices"} with Picket:Default:${safeId}`);
  }
  if (allowMembers > 0) {
    parts.push(`${fmt(allowMembers)} ${allowMembers === 1 ? "device" : "devices"} with Picket:Allow:${safeId}`);
  }
  return parts;
}

function ProfileNamedAccessSummary({
  profileId,
  usage,
  usagePending,
  usageFetching,
  usageHasData,
  usageError,
  onRetryUsage,
}: Readonly<{
  profileId: string;
  usage: ProfileUsage | undefined;
  usagePending: boolean;
  usageFetching?: boolean;
  usageHasData?: boolean;
  usageError: unknown;
  onRetryUsage: () => void;
}>) {
  const safeId = escapeControl(profileId);
  const hasCachedUsage = usageHasData ?? usage !== undefined;
  if (usagePending && !hasCachedUsage) {
    return (
      <p>
        Gateways check each device’s UniFi assignment and refuse named requests unless this profile is permitted as its
        default or via an additional/allow rule (<code>Picket:Default:{safeId}</code> or{" "}
        <code>Picket:Allow:{safeId}</code>).
      </p>
    );
  }
  if (usageError && !hasCachedUsage) {
    return (
      <Note
        severity="warning"
        title="Could not check named access permissions"
        action={
          <button
            type="button"
            className="text-link"
            aria-label="Retry loading named access permissions"
            disabled={usageFetching}
            onClick={onRetryUsage}
          >
            {usageFetching ? "Retrying…" : "Retry"}
          </button>
        }
      >
        <p>
          {errorMessage(usageError)} Gateways still require a network assignment, <code>Picket:Default:{safeId}</code>,
          or <code>Picket:Allow:{safeId}</code> to use these named endpoints.
        </p>
      </Note>
    );
  }

  const refreshNote = usageError ? (
    <Note
      severity="warning"
      title="Could not refresh named access permissions"
      action={
        <button
          type="button"
          className="text-link"
          aria-label="Retry loading named access permissions"
          disabled={usageFetching}
          onClick={onRetryUsage}
        >
          {usageFetching ? "Retrying…" : "Retry"}
        </button>
      }
    >
      <p>Showing last loaded access context. {errorMessage(usageError)}</p>
    </Note>
  ) : null;

  const parts = namedAccessParts(usage, safeId);
  if (parts.length === 0) {
    return (
      <>
        {refreshNote}
        <Note title="No devices permitted yet">
          <p>
            {usageError
              ? "No networks, clients, or UniFi devices were assigned in the last loaded check."
              : "No networks, clients, or UniFi devices currently assign this profile."}{" "}
            Gateways refuse named requests until a network default or additional binding,{" "}
            <code>Picket:Default:{safeId}</code>, or <code>Picket:Allow:{safeId}</code> permits it.
          </p>
        </Note>
      </>
    );
  }

  return (
    <>
      {refreshNote}
      <p>
        {usageError ? "Last loaded assignment: " : "Currently assigned to "}
        {parts.join(" · ")}. Gateways check each device’s assignment and refuse named requests unless this profile is
        permitted as its default or via an additional/allow rule (<code>Picket:Default:{safeId}</code> or{" "}
        <code>Picket:Allow:{safeId}</code>).
      </p>
    </>
  );
}

export function ProfileEncryptedDnsSection({
  profileId,
  savedDnsName,
  context,
  go,
}: Readonly<{
  profileId: string;
  savedDnsName: string;
  context: ProfileEncryptedDnsContext;
  go: Go;
}>) {
  let content: ReactNode;
  if (context.settingsPending && !context.settings) {
    content = <p>Loading encrypted DNS settings…</p>;
  } else if (context.settingsError && !context.settings) {
    content = (
      <Note
        severity="warning"
        title="Could not load encrypted DNS settings"
        action={
          <button
            type="button"
            className="text-link"
            aria-label="Retry loading encrypted DNS settings"
            onClick={context.onRetrySettings}
          >
            Retry
          </button>
        }
      >
        <p>{errorMessage(context.settingsError)}</p>
      </Note>
    );
  } else {
    const dns = encryptedDns(context.settings);
    const refreshWarning = context.settingsError ? (
      <Note
        severity="warning"
        title="Could not refresh encrypted DNS settings"
        action={
          <button
            type="button"
            className="text-link"
            aria-label="Retry loading encrypted DNS settings"
            onClick={context.onRetrySettings}
          >
            Retry
          </button>
        }
      >
        <p>{errorMessage(context.settingsError)}</p>
      </Note>
    ) : null;

    if (!dns) {
      content = (
        <>
          {refreshWarning}
          <p>
            Encrypted DNS is off. Set the encrypted DNS hostname in{" "}
            <a className="text-link" {...go.link("admin")}>
              Administration
            </a>{" "}
            to enable DoH and DoT endpoints.
          </p>
        </>
      );
    } else {
      const doh = dohUrl(dns, savedDnsName);
      const dot = dotName(dns, savedDnsName);
      content = (
        <>
          {refreshWarning}
          <div className="subscription">
            <strong>DoH URL</strong>
            <CopyValue value={doh} label="Copy DoH URL" />
          </div>
          <div className="subscription">
            <strong>DoT server</strong>
            <CopyValue value={dot} label="Copy DoT server" />
          </div>
          <p>
            These endpoints are for DNS clients requesting this profile by name. The Picket browser extension is set up
            separately in{" "}
            <a className="text-link" {...go.link("browser")}>
              Browser integration
            </a>
            .
          </p>
          <ProfileNamedAccessSummary
            profileId={profileId}
            usage={context.usage}
            usagePending={context.usagePending}
            usageFetching={context.usageFetching}
            usageHasData={context.usageHasData}
            usageError={context.usageError}
            onRetryUsage={context.onRetryUsage}
          />
        </>
      );
    }
  }

  return (
    <Section title="Encrypted DNS" icon={LockKeyhole}>
      {content}
    </Section>
  );
}

export function ProfileDnsRenameNote({
  savedDnsName,
  draftDnsName,
  warningText,
  dns,
}: Readonly<{
  savedDnsName: string;
  draftDnsName: string;
  warningText: string;
  dns: EncryptedDns | null;
}>) {
  const nextDns = draftDnsName.trim().toLowerCase();
  const showTransition = dns !== null && isDnsLabel(nextDns) && nextDns !== "none" && nextDns !== savedDnsName;

  return (
    <Note severity="warning" title="Update clients that use this DNS name">
      <p>{warningText}</p>
      {showTransition && (
        <>
          <p>
            DoH URL
            <br />
            <code>{escapeControl(dohUrl(dns, savedDnsName))}</code> to{" "}
            <code>{escapeControl(dohUrl(dns, nextDns))}</code>
          </p>
          <p>
            DoT server
            <br />
            <code>{escapeControl(dotName(dns, savedDnsName))}</code> to{" "}
            <code>{escapeControl(dotName(dns, nextDns))}</code>
          </p>
        </>
      )}
    </Note>
  );
}
