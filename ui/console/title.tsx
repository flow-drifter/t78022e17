import type { ReactNode } from "react";
import { isArea, newKind } from "./catalog";
import type { DetailProps } from "./inventory";
import type { List } from "./model";
import { TitleEditor } from "./title-editor";

const isPicketList = (feeds: DetailProps["data"]["feeds"], id: string) => feeds.some((f) => f.id === id && f.picket);

// A title edit saves just the name, leaving unrelated Settings drafts untouched.
function renameAction(page: List, id: string, { data, demo }: DetailProps) {
  if (page === "clients" || page === "unifi") {
    const device = data[page].find((d) => d.id === id);
    if (!device) return;
    if ("standalone" in device) {
      const edgeId = device.standalone.id;
      return (name: string) => demo.saveEdge(edgeId, { ...demo.edgeView(edgeId).stored, name });
    }
    if (data.active(device.edge)) return (name: string) => demo.rename(device, name);
  }
  if (page === "profiles") return (name: string) => demo.editProfile(id, { name });
  if (page === "feeds" && !isPicketList(data.feeds, id)) return (name: string) => demo.editFeed(id, { name });
  if (page === "bundles") return (name: string) => demo.editBundle(id, name);
  if (page === "upstreams" && data.upstreams.some((u) => u.id === id && u.owner)) return;
  if (isArea(page) && newKind(page)) return (name: string) => demo.renameEntry(page, id, name);
}

export function RecordTitle({
  page,
  id,
  saved,
  ctx,
  children,
}: Readonly<{
  page: List;
  id: string;
  saved: string;
  ctx: DetailProps;
  children: ReactNode;
}>) {
  const rename = renameAction(page, id, ctx);
  const [name, setName] = ctx.nameDraft;
  if (!rename)
    return (
      <strong className={page === "queries" ? "query-title" : undefined} title={saved}>
        {children}
      </strong>
    );
  return (
    <TitleEditor
      saved={saved}
      draft={name}
      rename={(next) => {
        if (next !== saved) {
          rename(next);
          ctx.changed("Renamed to " + next);
        }
        setName(next);
      }}
    >
      {children}
    </TitleEditor>
  );
}
