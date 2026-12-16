import { Navigate, useNavigate, useParams, useSearch } from "@tanstack/react-router";
import { usePageDraftGuard } from "@/components/patterns/drafts";
import { Empty, Facts, PageHeader, Panel } from "@/components/patterns/page";
import { QueryView } from "@/components/patterns/states";
import { StatusText } from "@/components/patterns/status";
import { SafeText } from "@/components/patterns/text";
import { useControllerStatus, useEdgeStatus, useEdges } from "@/api/queries";
import type { EdgeStatus } from "@/api/schema";
import type { EdgeView } from "@/api/types";
import { EdgeController } from "@/features/unifi/controller";
import { Attention } from "./edge-page";
import { connectionWords } from "./facts";
import { EDGES, type EdgeSearch } from "./search";
import { DeleteEdge } from "./settings";

/** How often the page looks for the edge's connection and the first read of its controller. */
const LOOK_MS = 5000;

function ControllerStep({ unifi }: Readonly<{ unifi: EdgeStatus | undefined }>) {
  if (!unifi) return <StatusText tone="attention">Not set. Enter the console’s address and an API key below.</StatusText>;
  if (unifi.last_read?.error) return <StatusText tone="critical">The edge could not read it. The reason is below.</StatusText>;
  if (unifi.last_complete_read) return <StatusText tone="info">Read, but it lists no gateway yet. Connect the controller of the gateway this edge runs on.</StatusText>;
  return <StatusText tone="info">Saved. Waiting for the edge to read it.</StatusText>;
}

function Setup({ edge }: Readonly<{ edge: EdgeView }>) {
  const id = edge.id ?? "";
  const navigate = useNavigate();
  const guard = usePageDraftGuard();
  const status = useEdgeStatus(id);
  const unifi = useControllerStatus(LOOK_MS).data?.edges.find((e) => e.edge === id);
  const connection = connectionWords(edge.status?.online, edge.status?.last_seen);
  return (
    <>
      <PageHeader
        title={<span>Set up <SafeText>{edge.name || id}</SafeText></span>}
        crumbs={[EDGES, { label: "New edge", to: "/new/edge" }, { label: <SafeText>{edge.name || id}</SafeText> }]}
        description="The edge answers DNS once it has read its gateway’s UniFi controller and a network has a DNS profile. The gateway’s page opens after the first read."
        actions={<DeleteEdge edge={edge} guard={guard} onDeleted={() => void navigate({ to: EDGES.to, search: EDGES.search })} />}
      />
      {status.data && <Attention status={status.data} />}
      <Panel title="Progress">
        <Facts
          items={[
            ["Edge", edge.status?.last_seen ? <StatusText key="edge" tone={connection.tone}>{connection.word}</StatusText> : <StatusText key="edge" tone="attention">Has not connected. Check that picket-edge runs on the gateway and can reach core.</StatusText>],
            ["UniFi controller", <ControllerStep key="controller" unifi={unifi} />],
          ]}
        />
      </Panel>
      <EdgeController edge={id} />
    </>
  );
}

/**
 * `/new/edge/<edge>`: the rest of adding an edge, after its name and key, until the first read of
 * its controller. Core knows the edge's gateway from then on, and the gateway's page opens.
 */
export function EdgeSetupPage() {
  const { edgeId = "" } = useParams({ strict: false });
  const search: EdgeSearch = useSearch({ strict: false });
  const edges = useEdges(LOOK_MS);
  const edge = edges.data?.find((e) => e.id === edgeId);
  if (edge?.gateway_id) return <Navigate replace to="/unifi-devices/$id" params={{ id: edge.gateway_id }} search={search} />;
  return (
    <div className="space-y-4">
      {edge ? <Setup key={edgeId} edge={edge} /> : (
        <>
          <PageHeader title={edges.data ? "Edge not found" : "Set up an edge"} crumbs={[EDGES, { label: "New edge", to: "/new/edge" }]} />
          <QueryView query={edges} what="The edges" rows={6}>
            {() => <Empty title="There is no edge with this ID.">It may have been deleted.</Empty>}
          </QueryView>
        </>
      )}
    </div>
  );
}
