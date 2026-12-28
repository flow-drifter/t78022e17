import { useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { PASSWORD_CONTROL_HINT, hasControlCharacter, validateNewPassword } from "@/lib/password";
import { Note, PanelAction, type PanelLauncher } from "../../console/primitives";
import { Field } from "./field";
import { useLiveSession } from "./provider";
import {
  OfflineRecoveryGuidance,
  reconcilePasswordOutcome,
  refreshAfterPasswordChange,
  submitPasswordChange,
} from "./sign-in";

const BLANK_PASSWORD = { current: "", password: "", repeat: "" };

type PasswordFieldKey = keyof typeof BLANK_PASSWORD;

const PASSWORD_FIELDS: readonly [PasswordFieldKey, string, string][] = [
  ["current", "Current password", "current-password"],
  ["password", "New password", "new-password"],
  ["repeat", "Confirm new password", "new-password"],
];

function PasswordFieldRow({
  fieldKey,
  label,
  autoComplete,
  value,
  onPasteRejected,
  onChange,
}: Readonly<{
  fieldKey: PasswordFieldKey;
  label: string;
  autoComplete: string;
  value: string;
  onPasteRejected: () => void;
  onChange: (value: string) => void;
}>) {
  return (
    <Field label={label}>
      <input
        type="password"
        autoComplete={autoComplete}
        value={value}
        onPaste={(e) => {
          // Password inputs can silently strip line breaks before onChange.
          if (fieldKey === "current" || !hasControlCharacter(e.clipboardData.getData("text/plain"))) return;
          e.preventDefault();
          onPasteRejected();
        }}
        onChange={(e) => onChange(e.target.value)}
      />
    </Field>
  );
}

/** Changes the administrator's password, from the account menu or Administration. */
export function PasswordPanel({ launcher }: Readonly<{ launcher: PanelLauncher }>) {
  const qc = useQueryClient();
  const { account, notify } = useLiveSession();
  const [fields, setFields] = useState(BLANK_PASSWORD);
  const [pasteError, setPasteError] = useState("");
  const [errorTitle, setErrorTitle] = useState("Changes not saved");

  async function applyPasswordChange() {
    setErrorTitle("Changes not saved");
    if (!fields.current) throw new Error("Enter the current password.");
    const problem = validateNewPassword(fields.password);
    if (problem) throw new Error(problem);
    if (fields.password !== fields.repeat) throw new Error("The new passwords don't match.");
    try {
      const ran = await submitPasswordChange(fields.current, fields.password);
      if (!ran) return;
      setFields(BLANK_PASSWORD);
      setPasteError("");
      await refreshAfterPasswordChange(qc);
      notify("Password changed");
    } catch (e) {
      const outcome = await reconcilePasswordOutcome(qc, e);
      setErrorTitle(outcome.title);
      throw new Error(outcome.message, { cause: e });
    }
  }

  return (
    <PanelAction
      launcher={launcher}
      label="Change password"
      title="Change password"
      submit="Change password"
      submitDisabled={Boolean(pasteError)}
      unsaved={Object.values(fields).some(Boolean)}
      errorTitle={errorTitle}
      onOpenChange={() => {
        setFields(BLANK_PASSWORD);
        setPasteError("");
        setErrorTitle("Changes not saved");
      }}
      apply={applyPasswordChange}
    >
      <input
        type="text"
        name="username"
        autoComplete="username"
        value={account?.user ?? "admin"}
        readOnly
        className="sr"
        tabIndex={-1}
        aria-hidden="true"
      />
      {PASSWORD_FIELDS.map(([key, label, autoComplete]) => (
        <PasswordFieldRow
          key={key}
          fieldKey={key}
          label={label}
          autoComplete={autoComplete}
          value={fields[key]}
          onPasteRejected={() => setPasteError(key)}
          onChange={(val) => {
            if (key === pasteError) setPasteError("");
            setFields({ ...fields, [key]: val });
          }}
        />
      ))}
      {pasteError && (
        <Note severity="warning" title="Password not pasted">
          <p>{PASSWORD_CONTROL_HINT}</p>
        </Note>
      )}
      <p>Changing the password ends every other session of this account.</p>
      <OfflineRecoveryGuidance />
    </PanelAction>
  );
}
