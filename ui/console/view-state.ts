import { createContext, useContext, useMemo, useState } from "react";
import { DECISIONS } from "./decisions";
import type { ViewKey, ViewState } from "./routes";

export interface ViewRoute {
  view: ViewState | undefined;
  change: (patch: ViewState) => void;
}

/** The view that the address of the open page or inspector tab holds (`viewKeys`). */
export const ViewContext = createContext<ViewRoute | null>(null);

/** One value of the view. The empty one is the default, which the address leaves out. */
export function useView(key: ViewKey): [value: string, set: (value: string) => void] {
  // Without a router around it, a panel keeps the value itself.
  const [own, setOwn] = useState("");
  const route = useContext(ViewContext);
  if (!route) return [own, setOwn];
  return [route.view?.[key] ?? "", (value) => route.change({ [key]: value })];
}

/** Several values, for a filter that takes more than one. */
export function useViewList(key: ViewKey): [values: string[], set: (values: string[]) => void] {
  const [value, setValue] = useView(key);
  return [useMemo(() => (value ? value.split(",") : []), [value]), (values) => setValue(values.join(","))];
}

/** The decisions chosen in a chart, by their labels. */
export function useDecisions(): [labels: string[], set: (labels: string[]) => void] {
  const [ids, setIds] = useViewList("decision");
  return [
    useMemo(() => DECISIONS.filter((d) => ids.includes(d.id)).map((d) => d.label), [ids]),
    (labels) => setIds(DECISIONS.filter((d) => labels.includes(d.label)).map((d) => d.id)),
  ];
}
