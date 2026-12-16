// The shared patterns (DESIGN §6, §10), each by the promise it makes to the pages built on it:
// the collection table (nothing lost at phone width, sort, selection and bulk actions), fields
// (help and errors announced with the control), the form shell (problems by field and in a
// summary, a conflict's choice), change impact, a persistent action outcome, typed inputs, and
// the rollout chain's words for an offline edge.
import * as React from "react";
import { describe, expect, it, vi } from "vitest";
import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { createPortal } from "react-dom";
import { RouterContextProvider, RouterProvider, createMemoryHistory, createRootRoute, createRoute, createRouter } from "@tanstack/react-router";
import { ApiError, StaleEntity } from "@/api/errors";
import { Input } from "@/components/ui/input";
import { TooltipProvider } from "@/components/ui/tooltip";
import { CollectionTable, type Column } from "./collection";
import { DetailSheet } from "./detail-sheet";
import { Field } from "./field";
import { FormShell, isConflict, useFormState } from "./form-shell";
import { ImpactNote } from "./impact";
import { AddressListInput, DurationInput, ScheduleInput, isAddressOrRange, normalizeMac, splitDuration } from "./inputs";
import { OutcomeNote, useOutcome } from "./outcome";
import { EdgeRolloutList, appliedStage, type EdgeRollout } from "./rollout";
import { SettingField } from "./setting-field";
import { ObjectTabs, useTab, type ObjectTab } from "./tabs";

interface Row {
  id: string;
  name: string;
  state: string;
  size: number;
  owner: string;
}
const ROWS: Row[] = [
  { id: "b", name: "beta", state: "Held", size: 30, owner: "office" },
  { id: "a", name: "alpha", state: "Accepted", size: 200, owner: "home" },
  { id: "c", name: "gamma", state: "Accepted", size: 5, owner: "home" },
];
const COLUMNS: Column<Row>[] = [
  { id: "name", header: "Name", priority: "primary", cell: (r) => <a href={`#${r.id}`}>{r.name}</a>, sort: (x, y) => x.name.localeCompare(y.name) },
  { id: "state", header: "State", priority: "status", cell: (r) => r.state },
  { id: "size", header: "Entries", priority: "detail", from: "sm", cell: (r) => String(r.size), sort: (x, y) => x.size - y.size },
  { id: "owner", header: "Owner", priority: "detail", from: "lg", cell: (r) => r.owner },
  { id: "act", header: "Open", headerHidden: true, priority: "action", cell: (r) => <button type="button">Open {r.name}</button> },
];
const names = (table: HTMLElement) =>
  within(table)
    .getAllByRole("link")
    .map((a) => a.textContent);

describe("CollectionTable", () => {
  it("puts grouped rows under a heading per group, groups in first-seen order and the sort within each", async () => {
    const user = userEvent.setup();
    render(<CollectionTable label="Things" columns={COLUMNS} rows={ROWS} rowKey={(r) => r.id} rowLabel={(r) => r.name}
      group={{ key: (r) => r.owner, heading: (owner, rows) => `${owner} (${rows.length})` }} />);
    const table = screen.getByRole("table", { name: "Things" });
    const order = () => within(table).getAllByRole("row").slice(1).map((row) => row.textContent.match(/^(office|home) \(\d\)|alpha|beta|gamma/)?.[0]);
    expect(order()).toEqual(["office (1)", "beta", "home (2)", "alpha", "gamma"]);
    await user.click(within(table).getByRole("button", { name: /Name/ }));
    await user.click(within(table).getByRole("button", { name: /Name/ }));
    expect(order()).toEqual(["office (1)", "beta", "home (2)", "gamma", "alpha"]);
    // Each group is its own row group, so a heading covers only its own rows.
    const home = within(table).getByRole("rowheader", { name: "home (2)" });
    expect(home).toHaveAttribute("scope", "rowgroup");
    expect(table.querySelectorAll("tbody")).toHaveLength(2);
    expect(home.closest("tbody")).toHaveTextContent(/alpha/);
    expect(home.closest("tbody")).not.toHaveTextContent(/beta/);
  });

  it("keeps the identifying, status and action columns as columns at every width; the rest fold into the row's disclosure", async () => {
    const user = userEvent.setup();
    render(<CollectionTable label="Things" columns={COLUMNS} rows={ROWS} rowKey={(r) => r.id} rowLabel={(r) => r.name} />);
    const table = screen.getByRole("table", { name: "Things" });
    const heads = within(table).getAllByRole("columnheader");
    // Primary, status and action carry no hiding class; detail columns hide below their breakpoint.
    expect(heads.find((h) => h.textContent === "Name")!.className).not.toMatch(/hidden/);
    expect(heads.find((h) => h.textContent === "State")!.className).not.toMatch(/hidden/);
    expect(heads.find((h) => h.textContent === "Open")!.className).not.toMatch(/hidden/);
    expect(heads.find((h) => h.textContent.startsWith("Entries"))!.className).toContain("hidden sm:table-cell");
    expect(heads.find((h) => h.textContent === "Owner")!.className).toContain("hidden lg:table-cell");
    // One table, no sideways scroll container around it.
    expect(table.closest("[class*=overflow-x-auto]")).toBeNull();
    // The disclosure holds every detail column, each shown only below its own breakpoint.
    const more = screen.getByRole("button", { name: "More about beta" });
    expect(more).toHaveAttribute("aria-expanded", "false");
    await user.click(more);
    expect(screen.getByRole("button", { name: "Less about beta" })).toHaveAttribute("aria-expanded", "true");
    const detail = table.querySelector("[data-slot=row-detail]") as HTMLElement;
    expect(detail.id).toBe(more.getAttribute("aria-controls"));
    expect(detail).toHaveTextContent("Entries30");
    expect(detail).toHaveTextContent("Owneroffice");
    expect(detail.className).toContain("lg:hidden");
    // At a width where columns are measured, the disclosure spans every column there can be.
    expect(detail.querySelector("td")).toHaveAttribute("colspan", "6");
  });

  it("is exactly as wide as a phone screen: set column widths, and a disclosure that spans only the columns shown", async () => {
    const user = userEvent.setup();
    const narrow = vi.spyOn(window, "matchMedia").mockImplementation(
      (query: string) => ({ matches: query === "(max-width: 639.98px)", media: query, addEventListener: () => {}, removeEventListener: () => {} }) as unknown as MediaQueryList,
    );
    render(<CollectionTable label="Things" columns={COLUMNS} rows={ROWS} rowKey={(r) => r.id} rowLabel={(r) => r.name} />);
    const table = screen.getByRole("table", { name: "Things" });
    // Widths are set, not measured from the cells, below the first breakpoint; the action column has one.
    expect(table.className).toContain("max-sm:table-fixed");
    expect(within(table).getAllByRole("columnheader").find((h) => h.textContent === "Open")!.className).toContain("max-sm:w-24");
    await user.click(screen.getByRole("button", { name: "More about beta" }));
    // Name, State, Open and the disclosure's own column: a span over the folded columns would
    // make them columns again and take the width from the ones shown.
    expect(table.querySelector("[data-slot=row-detail] td")).toHaveAttribute("colspan", "4");
    narrow.mockRestore();
  });

  it("a column hidden below sm is not a column at phone width: the disclosure does not span it, and it is not in the disclosure", async () => {
    const user = userEvent.setup();
    const narrow = vi.spyOn(window, "matchMedia").mockImplementation(
      (query: string) => ({ matches: query === "(max-width: 639.98px)", media: query, addEventListener: () => {}, removeEventListener: () => {} }) as unknown as MediaQueryList,
    );
    const columns = COLUMNS.map((c) => (c.id === "state" ? { ...c, hiddenBelowSm: true } : c));
    render(<CollectionTable label="Things" columns={columns} rows={ROWS} rowKey={(r) => r.id} rowLabel={(r) => r.name} />);
    const table = screen.getByRole("table", { name: "Things" });
    // The heading and every cell of the column are display:none at that width.
    expect(within(table).getAllByRole("columnheader").find((h) => h.textContent === "State")!.className).toContain("max-sm:hidden");
    expect(within(table).getAllByText("Accepted")[0]!.className).toContain("max-sm:hidden");
    await user.click(screen.getByRole("button", { name: "More about beta" }));
    // Name, Open and the disclosure's own column: one fewer than with the state as a column.
    const detail = table.querySelector("[data-slot=row-detail]") as HTMLElement;
    expect(detail.querySelector("td")).toHaveAttribute("colspan", "3");
    expect(detail).not.toHaveTextContent("State");
    narrow.mockRestore();
  });

  it("sorts by a heading button and says so with aria-sort", async () => {
    const user = userEvent.setup();
    render(<CollectionTable label="Things" columns={COLUMNS} rows={ROWS} rowKey={(r) => r.id} rowLabel={(r) => r.name} />);
    const table = screen.getByRole("table", { name: "Things" });
    expect(names(table)).toEqual(["beta", "alpha", "gamma"]);
    const head = within(table).getByRole("columnheader", { name: /Name/ });
    expect(head).toHaveAttribute("aria-sort", "none");
    await user.click(within(head).getByRole("button"));
    expect(head).toHaveAttribute("aria-sort", "ascending");
    expect(names(table)).toEqual(["alpha", "beta", "gamma"]);
    await user.click(within(head).getByRole("button"));
    expect(head).toHaveAttribute("aria-sort", "descending");
    expect(names(table)).toEqual(["gamma", "beta", "alpha"]);
    await user.click(within(head).getByRole("button"));
    expect(head).toHaveAttribute("aria-sort", "none");
    // A column without a comparison is not a sort button.
    expect(within(within(table).getByRole("columnheader", { name: "State" })).queryByRole("button")).toBeNull();
  });

  it("brings up the bulk actions for a selection, and loads more under the rows", async () => {
    const user = userEvent.setup();
    const onBulk = vi.fn<(keys: string[]) => void>();
    const onMore = vi.fn();
    function Host() {
      const [selected, setSelected] = React.useState<Set<string>>(new Set());
      return (
        <CollectionTable
          label="Things"
          columns={COLUMNS}
          rows={ROWS}
          rowKey={(r) => r.id}
          rowLabel={(r) => r.name}
          selection={{ selected, onChange: setSelected, label: (r) => `Select ${r.name}`, disabled: (r) => r.id === "c", actions: (keys) => <button onClick={() => onBulk(keys)}>Release {keys.length}</button> }}
          more={{ hasMore: true, loading: false, onMore, label: "Load older things" }}
        />
      );
    }
    render(<Host />);
    expect(screen.queryByRole("region", { name: "Selected rows" })).toBeNull();
    await user.click(screen.getByRole("checkbox", { name: "Select alpha" }));
    const bar = screen.getByRole("region", { name: "Selected rows" });
    expect(bar).toHaveTextContent("1 selected");
    // Select all takes the rows that can be selected.
    await user.click(screen.getByRole("checkbox", { name: "Select all rows" }));
    expect(bar).toHaveTextContent("2 selected");
    expect(screen.getByRole("checkbox", { name: "Select gamma" })).toBeDisabled();
    await user.click(within(bar).getByRole("button", { name: "Release 2" }));
    expect([...onBulk.mock.calls[0]![0]].sort()).toEqual(["a", "b"]);
    await user.click(within(bar).getByRole("button", { name: "Clear selection" }));
    expect(screen.queryByRole("region", { name: "Selected rows" })).toBeNull();
    await user.click(screen.getByRole("button", { name: "Load older things" }));
    expect(onMore).toHaveBeenCalledOnce();
  });

  it("shows what is given for no rows instead of an empty table", () => {
    render(<CollectionTable label="Things" columns={COLUMNS} rows={[]} rowKey={(r) => r.id} rowLabel={(r) => r.name} empty={<p>No things yet.</p>} />);
    expect(screen.getByText("No things yet.")).toBeInTheDocument();
    expect(screen.queryByRole("table")).toBeNull();
  });
});

describe("Field and SettingField", () => {
  it("gives the control its label, help and error, not a wrapper", () => {
    render(
      <Field label="Timeout" help="How long core waits for an upstream." error="Must be at least 1 second." required>
        {(control) => <Input {...control} defaultValue="0" />}
      </Field>,
    );
    const input = screen.getByLabelText("Timeout");
    expect(input).toHaveAccessibleDescription("How long core waits for an upstream. Must be at least 1 second.");
    expect(input).toHaveAttribute("aria-invalid", "true");
    expect(input).toHaveAttribute("aria-required", "true");
    expect(screen.getByRole("alert")).toHaveTextContent("Must be at least 1 second.");
  });

  it("shows where a setting's value comes from, offers Reset only for one set here, and a managed one read-only with the reason", async () => {
    const user = userEvent.setup();
    const reset = vi.fn();
    const { rerender } = render(
      <SettingField label="Refresh" help="How often the feed is downloaded." provenance={{ source: "override", inherited: "24 h", preset: "HaGeZi" }} onReset={reset}>
        {(control) => <Input {...control} defaultValue="6h" />}
      </SettingField>,
    );
    expect(screen.getByLabelText("Refresh")).toHaveAccessibleDescription("How often the feed is downloaded.");
    expect(screen.getByText("Overridden")).toBeInTheDocument();
    expect(screen.getByText("24 h, from preset HaGeZi")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /^Inherit Refresh/ }));
    expect(reset).toHaveBeenCalledOnce();
    rerender(
      <SettingField label="Refresh" provenance={{ source: "managed", reason: "Picket maintains this bundle; it cannot be edited." }} effective="Every 6 hours" onReset={reset}>
        {(control) => <Input {...control} />}
      </SettingField>,
    );
    expect(screen.queryByRole("textbox")).toBeNull();
    expect(screen.queryByRole("button", { name: /^Inherit Refresh/ })).toBeNull();
    expect(screen.getByLabelText("Refresh")).toHaveTextContent("Every 6 hoursPicket maintains this bundle; it cannot be edited.");
  });
});

interface Values {
  name: string;
  macs: string[];
}

/** A form reads the address it was opened with. */
function InRouter({ children }: { children: React.ReactNode }) {
  const [router] = React.useState(() => createRouter({ routeTree: createRootRoute(), history: createMemoryHistory() }));
  return <RouterContextProvider router={router as never}>{children}</RouterContextProvider>;
}

function TestForm({ save, purpose, initial = { name: "", macs: [] } }: { save: (v: Values, o: { overwrite: boolean }) => Promise<void>; initial?: Values; purpose?: "save" | "preview" }) {
  const form = useFormState<Values>({ initial, purpose, validate: (v): Record<string, string> => (v.name ? {} : { name: "Give it a name." }), save });
  return (
    <FormShell form={form} purpose={purpose} label="Thing" labels={{ name: "Name", macs: "MAC addresses" }} saveLabel="Save thing">
      <Field label="Name" {...form.field("name")}>
        {(control) => <Input {...control} value={form.values.name} onChange={(e) => form.set("name", e.target.value)} />}
      </Field>
      <Field label="MAC addresses" {...form.field("macs")}>
        {(control) => <Input {...control} value={form.values.macs.join(",")} onChange={(e) => form.set("macs", e.target.value.split(","))} />}
      </Field>
    </FormShell>
  );
}

describe("the form shell", () => {
  it("keeps diagnostic inputs out of the save and conflict flow", async () => {
    const user = userEvent.setup();
    const save = vi.fn(async () => { throw new Error("Policy unavailable"); });
    const view = render(<TestForm save={save} purpose="preview" />, { wrapper: InRouter });
    await user.type(screen.getByLabelText("Name"), "example.org");
    view.rerender(<TestForm save={save} purpose="preview" initial={{ name: "new", macs: [] }} />);
    expect(screen.getByLabelText("Name")).toHaveValue("example.org");
    expect(screen.queryByText("Unsaved changes")).toBeNull();
    expect(screen.queryByRole("alert")).toBeNull();
    await user.click(screen.getByRole("button", { name: "Save thing" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Preview failed");
  });
  it("lists what keeps the form from being saved, moves focus there, and links each problem to its field", async () => {
    const user = userEvent.setup();
    const save = vi.fn(async () => undefined);
    render(<TestForm save={save} />, { wrapper: InRouter });
    await user.click(screen.getByRole("button", { name: "Save thing" }));
    const summary = document.querySelector("[data-slot=error-summary]") as HTMLElement;
    expect(summary).toHaveTextContent("1 problem keeps this from being saved");
    expect(summary).toHaveFocus();
    expect(save).not.toHaveBeenCalled();
    expect(screen.getByLabelText("Name")).toHaveAccessibleDescription("Give it a name.");
    await user.click(within(summary).getByRole("link", { name: "Name" }));
    expect(screen.getByLabelText("Name")).toHaveFocus();
    await user.type(screen.getByLabelText("Name"), "x");
    expect(document.querySelector("[data-slot=error-summary]")).toBeNull();
  });

  it("saves on its own submit only: a form shown from inside it (through a portal) answers its own", async () => {
    const user = userEvent.setup();
    const save = vi.fn(async () => undefined);
    const found = vi.fn();
    function Page() {
      const form = useFormState<Values>({ initial: { name: "", macs: [] }, validate: (v): Record<string, string> => (v.name ? {} : { name: "Give it a name." }), save });
      return (
        <FormShell form={form} label="Thing" labels={{ name: "Name" }} saveLabel="Save thing">
          {createPortal(
            <form
              aria-label="Find"
              onSubmit={(e) => {
                e.preventDefault();
                found();
              }}
            >
              <button type="submit">Find</button>
            </form>,
            document.body,
          )}
        </FormShell>
      );
    }
    render(<Page />, { wrapper: InRouter });
    await user.click(screen.getByRole("button", { name: "Find" }));
    expect(found).toHaveBeenCalledTimes(1);
    expect(save).not.toHaveBeenCalled();
    // Not validated either: the form was not asked to save.
    expect(document.querySelector("[data-slot=error-summary]")).toBeNull();
  });

  it("says a problem whose field the form does not show by the field's name and the reason, not as a link to nothing", async () => {
    const user = userEvent.setup();
    function Partly() {
      const form = useFormState<Values>({
        initial: { name: "", macs: [] },
        validate: (): Record<string, string> => ({ name: "Give it a name.", macs: "At most 8 addresses.", owner: "Cannot be set." }),
        save: async () => undefined,
      });
      return (
        <FormShell form={form} label="Thing" labels={{ name: "Name", macs: "MAC addresses" }} unshown={{ macs: "not shown while the thing is off", owner: "" }} saveLabel="Save thing">
          <Field label="Name" {...form.field("name")}>
            {(control) => <Input {...control} value={form.values.name} onChange={(e) => form.set("name", e.target.value)} />}
          </Field>
        </FormShell>
      );
    }
    render(<Partly />, { wrapper: InRouter });
    await user.click(screen.getByRole("button", { name: "Save thing" }));
    const summary = document.querySelector("[data-slot=error-summary]") as HTMLElement;
    expect(summary).toHaveTextContent("3 problems keep this from being saved");
    // The field that is shown is a link to it; the others are words.
    expect(within(summary).getAllByRole("link").map((a) => a.textContent)).toEqual(["Name"]);
    expect(summary).toHaveTextContent("MAC addresses (not shown while the thing is off): At most 8 addresses.");
    expect(summary).toHaveTextContent("owner: Cannot be set.");
  });

  it("puts core's problems on their fields (a path inside a list on the list's field) and clears each when its value changes", async () => {
    const user = userEvent.setup();
    const save = vi.fn(async () => {
      throw new ApiError(422, "validation", "refused", [
        { field: "macs.0", message: "not a MAC address", severity: "error" },
        { field: "name", message: "already in use", severity: "error" },
      ] as never);
    });
    render(<TestForm save={save} initial={{ name: "tablet", macs: ["zz"] }} />, { wrapper: InRouter });
    await user.type(screen.getByLabelText("Name"), "!");
    await user.click(screen.getByRole("button", { name: "Save thing" }));
    await waitFor(() => expect(screen.getByLabelText("MAC addresses")).toHaveAccessibleDescription("not a MAC address"));
    expect(screen.getByLabelText("Name")).toHaveAccessibleDescription("already in use");
    expect(document.querySelector("[data-slot=error-summary]")).toHaveTextContent("2 problems keep this from being saved");
    await user.type(screen.getByLabelText("Name"), "2");
    expect(screen.getByLabelText("Name")).not.toHaveAttribute("aria-invalid");
    // The values typed are still there: a refusal never drops them.
    expect(screen.getByLabelText("Name")).toHaveValue("tablet!2");
    // A problem core put inside the list goes when the list changes: it was about the old value.
    expect(screen.getByLabelText("MAC addresses")).toHaveAttribute("aria-invalid", "true");
    await user.type(screen.getByLabelText("MAC addresses"), "0");
    expect(screen.getByLabelText("MAC addresses")).not.toHaveAttribute("aria-invalid");
    expect(document.querySelector("[data-slot=error-summary]")).toBeNull();
  });

  it("on a conflict keeps the changes and offers the latest or saving over it", async () => {
    const user = userEvent.setup();
    const save = vi.fn(async (_: Values, o: { overwrite: boolean }) => {
      if (!o.overwrite) throw new ApiError(409, "conflict", "changed");
    });
    const { rerender } = render(<TestForm save={save} initial={{ name: "tablet", macs: [] }} />, { wrapper: InRouter });
    await user.type(screen.getByLabelText("Name"), "2");
    expect(screen.getByText("Unsaved changes")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Save thing" }));
    await screen.findByText("Not saved: this was changed elsewhere after you opened it.");
    // The refetch after the refused save brings what changed: "Not saved" stays said.
    rerender(<TestForm save={save} initial={{ name: "slate", macs: [] }} />);
    const conflict = screen.getByText("Not saved: this was changed elsewhere after you opened it.");
    expect(screen.queryByText("This was changed elsewhere while you were editing.")).toBeNull();
    expect(screen.getByLabelText("Name")).toHaveValue("tablet2");
    await user.click(within(conflict.closest("[data-slot=form-conflict]") as HTMLElement).getByRole("button", { name: "Save mine over it" }));
    await waitFor(() => expect(save).toHaveBeenLastCalledWith({ name: "tablet2", macs: [] }, { overwrite: true }));
    await waitFor(() => expect(document.querySelector("[data-slot=form-conflict]")).toBeNull());
    expect(screen.queryByText("Unsaved changes")).toBeNull();
    expect(isConflict(new ApiError(409, "conflict", "x"))).toBe(true);
    expect(isConflict(new ApiError(422, "validation", "x"))).toBe(false);
  });

  it("tells the client's own stale check by its class, whatever a build names the class", async () => {
    // A production build renames classes: the check must hold when the name is not "StaleEntity".
    const name = Object.getOwnPropertyDescriptor(StaleEntity, "name");
    Object.defineProperty(StaleEntity, "name", { value: "t", configurable: true });
    try {
      expect(isConflict(new StaleEntity({ name: "slate" }))).toBe(true);
      const user = userEvent.setup();
      const save = vi.fn(async (_: Values, o: { overwrite: boolean }) => {
        if (!o.overwrite) throw new StaleEntity({ name: "slate", macs: [] });
      });
      render(<TestForm save={save} initial={{ name: "tablet", macs: [] }} />, { wrapper: InRouter });
      await user.type(screen.getByLabelText("Name"), "2");
      await user.click(screen.getByRole("button", { name: "Save thing" }));
      // The choice, not a bare failure: the changes stay and can be saved over what is there.
      await screen.findByText("Not saved: this was changed elsewhere after you opened it.");
      expect(document.querySelector("[data-slot=error-summary]")).toBeNull();
    } finally {
      if (name) Object.defineProperty(StaleEntity, "name", name);
    }
    // Another error that only carries the name is not a conflict.
    class Lookalike extends Error {}
    Object.defineProperty(Lookalike, "name", { value: "StaleEntity" });
    expect(isConflict(new Lookalike("x"))).toBe(false);
  });

  it("takes a newer saved value while nothing is unsaved, and says so when it arrives under an edit", async () => {
    const user = userEvent.setup();
    const save = vi.fn(async () => undefined);
    const { rerender } = render(<TestForm save={save} initial={{ name: "one", macs: [] }} />, { wrapper: InRouter });
    rerender(<TestForm save={save} initial={{ name: "two", macs: [] }} />);
    expect(screen.getByLabelText("Name")).toHaveValue("two");
    await user.type(screen.getByLabelText("Name"), "!");
    rerender(<TestForm save={save} initial={{ name: "three", macs: [] }} />);
    expect(screen.getByLabelText("Name")).toHaveValue("two!");
    expect(screen.getByText("This was changed elsewhere while you were editing.")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Load the latest" }));
    expect(screen.getByLabelText("Name")).toHaveValue("three");
  });

  it("gives a save the object its draft started from, not the one the latest read brought", async () => {
    // What the page reads: an object with more than the form shows. The page replaces it with every read.
    interface Thing extends Values {
      rev: number;
      note?: string;
    }
    const bases: (Thing | undefined)[] = [];
    function EntityForm({ saved }: { saved: Thing }) {
      const initial = React.useMemo(() => ({ name: saved.name, macs: saved.macs }), [saved]);
      const form = useFormState<Values, Thing>({
        initial,
        source: saved,
        save: async (_v, { base }) => {
          bases.push(base);
        },
      });
      return (
        <FormShell form={form} label="Thing" labels={{ name: "Name" }} saveLabel="Save thing">
          <Field label="Name" {...form.field("name")}>
            {(control) => <Input {...control} value={form.values.name} onChange={(e) => form.set("name", e.target.value)} />}
          </Field>
        </FormShell>
      );
    }
    const user = userEvent.setup();
    const one: Thing = { name: "one", macs: [], rev: 1 };
    const { rerender } = render(<EntityForm saved={one} />, { wrapper: InRouter });
    await user.type(screen.getByLabelText("Name"), "!");
    // A read that changed nothing the form holds: the draft now stands on that object.
    const noted: Thing = { ...one, rev: 2, note: "set elsewhere" };
    rerender(<EntityForm saved={noted} />);
    expect(document.querySelector("[data-slot=form-conflict]")).toBeNull();
    // A read that brought other values under the edit: the form says so, and a save is still
    // checked against what the edit began with, so it cannot write over the change unasked.
    const two: Thing = { name: "two", macs: [], rev: 3 };
    rerender(<EntityForm saved={two} />);
    expect(screen.getByText("This was changed elsewhere while you were editing.")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Save thing" }));
    await waitFor(() => expect(bases).toHaveLength(1));
    expect(bases[0]).toBe(noted);
    // The read that follows the form's own save brings what it saved: the next save starts from it.
    const mine: Thing = { name: "one!", macs: [], rev: 4 };
    rerender(<EntityForm saved={mine} />);
    await user.type(screen.getByLabelText("Name"), "?");
    await user.click(screen.getByRole("button", { name: "Save thing" }));
    await waitFor(() => expect(bases).toHaveLength(2));
    expect(bases[1]).toBe(mine);
    // Load the latest drops the draft: the next one starts from what was loaded.
    const three: Thing = { name: "three", macs: [], rev: 5 };
    await user.type(screen.getByLabelText("Name"), "x");
    rerender(<EntityForm saved={three} />);
    await user.click(screen.getByRole("button", { name: "Load the latest" }));
    await user.type(screen.getByLabelText("Name"), "!");
    await user.click(screen.getByRole("button", { name: "Save thing" }));
    await waitFor(() => expect(bases).toHaveLength(3));
    expect(bases[2]).toBe(three);
  });
});

describe("change impact and action outcomes", () => {
  it("says what a change does in sentences, or why that is not known", () => {
    const { rerender } = render(<ImpactNote lines={["It names 2 seen devices.", false, null, "Edges apply it when they reconnect."]} />);
    const note = screen.getByRole("status");
    expect(within(note).getAllByRole("listitem").map((li) => li.textContent)).toEqual(["It names 2 seen devices.", "Edges apply it when they reconnect."]);
    rerender(<ImpactNote lines={["never shown"]} unknown="Which devices it names is not known yet." action={<button>Preview</button>} />);
    expect(screen.getByRole("status")).toHaveTextContent("Which devices it names is not known yet.");
    expect(screen.queryByText("never shown")).toBeNull();
    expect(within(note).getByRole("button", { name: "Preview" })).toBeVisible();
  });

  it("keeps a failed action's reason on the page until it is dismissed", async () => {
    const user = userEvent.setup();
    function Host({ fail }: { fail: boolean }) {
      const action = useOutcome();
      return (
        <>
          <button
            onClick={() =>
              void action.run({ doing: "Saving…", done: "Saved", failed: "Not saved" }, async () => {
                if (fail)
                  throw new ApiError(422, "validation", "refused", [
                    { field: "a", message: "first problem", severity: "error" },
                    { field: "b", message: "second problem", severity: "error" },
                  ] as never);
              })
            }
          >
            Go
          </button>
          <OutcomeNote outcome={action.outcome} onDismiss={action.clear} />
        </>
      );
    }
    const { rerender } = render(<Host fail />);
    await user.click(screen.getByRole("button", { name: "Go" }));
    const failed = await screen.findByRole("alert");
    expect(failed).toHaveTextContent("Not saved");
    // Every problem core named, not only the first.
    expect(failed).toHaveTextContent("a: first problem");
    expect(failed).toHaveTextContent("b: second problem");
    // Still there later: nothing times it out.
    await act(() => new Promise((r) => setTimeout(r, 50)));
    expect(screen.getByRole("alert")).toBeInTheDocument();
    await user.click(within(failed).getByRole("button", { name: "Dismiss" }));
    expect(screen.queryByRole("alert")).toBeNull();
    rerender(<Host fail={false} />);
    await user.click(screen.getByRole("button", { name: "Go" }));
    expect(await screen.findByText(/^Saved/)).toBeInTheDocument();
  });
});

describe("typed inputs", () => {
  it("tells addresses and ranges from other text", () => {
    for (const ok of ["192.0.2.1", "192.0.2.0/24", "2001:db8::1", "2001:db8::/32", "::1", "fe80::1/64"]) expect(isAddressOrRange(ok), ok).toBe(true);
    for (const bad of ["", "192.0.2", "192.0.2.256", "192.0.2.0/33", "host.example", "2001:db8::/129", "1::2::3", "192.0.2.1/2/3"]) expect(isAddressOrRange(bad), bad).toBe(false);
    expect(normalizeMac("AA-BB-CC-DD-EE-FF")).toBe("aa:bb:cc:dd:ee:ff");
    expect(normalizeMac(" aa:BB-cc:dd:ee:ff ")).toBe("aa:bb:cc:dd:ee:ff");
    // As core's net::normalize_mac: an IPv6 address or a name with twelve hex digits keeps its identity.
    for (const bad of ["aa:bb", "aabb.ccdd.eeff", "aabbccddeeff", "2001:db8::ab:cd:e", "fe80::12:34:56:78", "dead:beef:cafe", "office-beef-1234", "aa:bb:cc:dd:ee:f", "aa:bb:cc:dd:ee:ff:00", "aa:bb:cc:dd:ee:gg"]) {
      expect(normalizeMac(bad), bad).toBeNull();
    }
  });

  it("names the entries of an address list that are not addresses", () => {
    render(
      <Field label="Source ranges">{(control) => <AddressListInput {...control} value={["192.0.2.0/24", "printer"]} onChange={() => undefined} />}</Field>,
    );
    expect(screen.getByRole("alert")).toHaveTextContent("Not an address or an address range: printer");
    expect(screen.getByLabelText("Source ranges")).toHaveAccessibleDescription("Not an address or an address range: printer");
  });

  it("enters a duration as a number and a unit, written as core reads it", async () => {
    const user = userEvent.setup();
    expect(splitDuration("90s")).toEqual({ n: 90, unit: "s" });
    expect(splitDuration("120s")).toEqual({ n: 2, unit: "m" });
    expect(splitDuration("48h")).toEqual({ n: 2, unit: "d" });
    expect(splitDuration("soon")).toBeNull();
    const onChange = vi.fn();
    render(<Field label="Hold for">{(control) => <DurationInput {...control} value="15m" onChange={onChange} />}</Field>);
    const input = screen.getByLabelText("Hold for");
    expect(input).toHaveValue("15");
    expect(screen.getByRole("combobox", { name: "Unit" })).toHaveTextContent("minutes");
    await user.clear(input);
    expect(onChange).toHaveBeenLastCalledWith(null);
    await user.type(input, "3x0");
    expect(input).toHaveValue("30");
    expect(onChange).toHaveBeenLastCalledWith("30m");
  });

  it("keeps a saved duration the offered units would make fractional whole, in the unit that divides it (#146)", async () => {
    const user = userEvent.setup();
    expect(splitDuration("90s", ["m", "h", "d"])).toEqual({ n: 90, unit: "s" });
    expect(splitDuration("36h", ["d"])).toEqual({ n: 36, unit: "h" });
    const onChange = vi.fn();
    render(<Field label="Longest allow">{(control) => <DurationInput {...control} value="90s" onChange={onChange} units={["m", "h", "d"]} />}</Field>);
    const input = screen.getByLabelText("Longest allow");
    expect(input).toHaveValue("90");
    expect(screen.getByRole("combobox", { name: "Unit" })).toHaveTextContent("seconds");
    await user.type(input, "0");
    expect(onChange).toHaveBeenLastCalledWith("900s");
  });

  it("checks a typed schedule and shows when it runs next", () => {
    const { rerender } = render(<Field label="Refresh">{(control) => <ScheduleInput {...control} value="0 4 * * *" onChange={() => undefined} />}</Field>);
    expect(screen.getByText(/^Next: /)).toBeInTheDocument();
    rerender(<Field label="Refresh">{(control) => <ScheduleInput {...control} value="every day" onChange={() => undefined} />}</Field>);
    expect(screen.getByRole("alert")).toHaveTextContent("Not a cron expression");
    expect(screen.getByLabelText("Refresh")).toHaveAttribute("aria-invalid", "true");
  });
});

describe("detail sheet", () => {
  it("returns focus to where it was opened from, or to the element the page names", async () => {
    const user = userEvent.setup();
    function Host() {
      const [open, setOpen] = React.useState(false);
      return (
        <>
          <button onClick={() => setOpen(true)}>Open record 7</button>
          <button id="fallback">Row link</button>
          <DetailSheet open={open} onClose={() => setOpen(false)} title="Record" description="What happened." returnFocus={() => document.getElementById("fallback")}>
            <p>Body</p>
          </DetailSheet>
        </>
      );
    }
    render(<Host />);
    const opener = screen.getByRole("button", { name: "Open record 7" });
    await user.click(opener);
    // Focus is on the sheet itself, not on its first control (a badge there would show its tooltip).
    expect(await screen.findByRole("dialog", { name: "Record" })).toHaveFocus();
    await user.keyboard("{Escape}");
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    await waitFor(() => expect(opener).toHaveFocus());
  });
});

describe("object tabs", () => {
  const tabs: ObjectTab<"a" | "b" | "c">[] = [
    { id: "a", label: "First", count: 3 },
    { id: "b", label: "Second", count: { atLeast: 20_000 } },
    { id: "c", label: "Third", count: { unknown: "The alerts could not be read" } },
  ];
  function Page() {
    return <ObjectTabs tabs={tabs} value={useTab(tabs)} label="Parts" reset={["kind"]} />;
  }
  const open = async (path: string) => {
    const root = createRootRoute();
    const index = createRoute({ getParentRoute: () => root, path: "/", component: Page, validateSearch: (q: Record<string, unknown>) => q });
    const router = createRouter({ routeTree: root.addChildren([index]), history: createMemoryHistory({ initialEntries: [path] }) });
    render(<RouterProvider router={router as never} />);
    await screen.findByRole("tablist", { name: "Parts" });
    return router;
  };

  it("says a count that is not exact as 'at least', and one that could not be read with why, never as a number", async () => {
    await open("/");
    // What a screen reader hears: the "+" and the "?" are for the eye, the words are for the ear.
    expect(screen.getByRole("tab", { name: /^First\s*3$/ })).toHaveAttribute("aria-selected", "true");
    expect(screen.getByRole("tab", { name: /^Second\s*at least 20,000$/ })).toHaveTextContent("20,000+");
    expect(screen.getByRole("tab", { name: /^Third\s*The alerts could not be read$/ })).toHaveTextContent("?");
  });

  it("a tab change keeps the page's other state and drops what belongs to the tab left", async () => {
    const user = userEvent.setup();
    const router = await open("/?kind=feed_down&severity=warning");
    await user.click(screen.getByRole("tab", { name: /^Second/ }));
    await waitFor(() => expect(router.state.location.search).toEqual({ severity: "warning", tab: "b" }));
    // The first tab is the bare address.
    await user.click(screen.getByRole("tab", { name: /^First/ }));
    await waitFor(() => expect(router.state.location.search).toEqual({ severity: "warning" }));
  });
});

describe("the rollout's words", () => {
  const edge = (name: string, state: EdgeRollout["state"], offline = false): EdgeRollout => ({ edge: name, name, state, offline });
  it("waits for an offline edge in words, and spins only for an edge that is connected", () => {
    expect(appliedStage([edge("a", "applied"), edge("b", "pending", true)])).toEqual({ id: "applied", state: "waiting", detail: "On 1 of 2 edges; waiting for 1 offline edge" });
    expect(appliedStage([edge("a", "applied"), edge("b", "pending")])).toMatchObject({ state: "active", detail: "On 1 of 2 edges" });
    expect(appliedStage([edge("a", "applied"), edge("b", "applied")])).toMatchObject({ state: "done" });
    // Not confirmed is neither done nor in progress.
    expect(appliedStage([edge("a", "unconfirmed")])).toMatchObject({ state: "unknown" });
    render(
      <TooltipProvider>
        <EdgeRolloutList edges={[edge("cabin", "pending", true), edge("home", "pending")]} />
      </TooltipProvider>,
    );
    const list = screen.getByRole("list", { name: "Edges" });
    expect(within(list).getByText("Offline, not applied yet")).toBeInTheDocument();
    expect(within(list).getByText("Not applied yet")).toBeInTheDocument();
  });

  it("on one edge's page the list is named for what it holds, and an empty one says what that means there", () => {
    const { rerender } = render(<EdgeRolloutList label="Published to this edge" edges={[edge("Configuration", "applied")]} />);
    expect(within(screen.getByRole("list", { name: "Published to this edge" })).getByText("Applied")).toBeInTheDocument();
    rerender(<EdgeRolloutList label="Published to this edge" empty="Core has not published anything to this edge yet." edges={[]} />);
    expect(screen.getByText("Core has not published anything to this edge yet.")).toBeInTheDocument();
  });
});
