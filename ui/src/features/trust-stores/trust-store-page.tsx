// One trust store's page: what uses it, its certificates as core read them, and its form.
import { useNavigate, useParams } from "@tanstack/react-router";
import { PageHeader, Panel } from "@/components/patterns/page";
import { PairBadge, PairBadges } from "@/components/patterns/pair-badge";
import { QueryView } from "@/components/patterns/states";
import { SafeText } from "@/components/patterns/text";
import { useDeleteEntity, useEntity } from "@/api/queries";
import type { TrustStoreDef } from "@/api/types";
import { UsedBy, useDelete } from "@/features/network/used-by";
import { certificateCount } from "./certificates";
import { CertificateList, TrustStoreForm } from "./trust-store-form";
import { useTrustStoreConsumers } from "./usage";

const CRUMB = { label: "Trust stores", to: "/trust-stores" } as const;

const NONE = "Nothing uses it: upstreams, providers and proxies trust it once it is chosen for them.";

function SavedForm({ saved, onDeleted }: { saved: TrustStoreDef; onDeleted: () => void }) {
  const remove = useDeleteEntity("trust-stores");
  const consumers = useTrustStoreConsumers(saved.id);
  const del = useDelete({
    what: "trust store",
    name: saved.name || saved.id,
    consumers,
    effect: "Its certificates are gone from Picket.",
    none: "Nothing uses it, so nothing changes for any connection.",
    run: () => remove.mutateAsync(saved.id),
    onDeleted,
  });
  return (
    <>
      <TrustStoreForm key={saved.id} saved={saved} onSaved={() => undefined} actions={del.button} />
      {del.dialogs}
    </>
  );
}

export function NewTrustStorePage() {
  const navigate = useNavigate();
  return (
    <div className="space-y-4">
      <PageHeader
        title="New trust store"
        crumbs={[CRUMB, { label: "New trust store" }]}
        description="Certificate authorities to trust instead of the public ones. After saving, choose it for an upstream, a provider or an HTTPS proxy."
      />
      <TrustStoreForm onSaved={(t) => void navigate({ to: "/trust-stores/$storeId", params: { storeId: t.id } })} />
    </div>
  );
}

export function TrustStorePage() {
  const { storeId = "" } = useParams({ strict: false });
  const navigate = useNavigate();
  const store = useEntity("trust-stores", storeId);
  const consumers = useTrustStoreConsumers(storeId);
  const t = store.data;
  return (
    <div className="space-y-4">
      <PageHeader
        title={
          <span>
            Trust store <SafeText>{t?.name || storeId}</SafeText>
          </span>
        }
        documentTitle={`Trust store ${t?.name || storeId}`}
        crumbs={[CRUMB, { label: <SafeText>{t?.name || storeId}</SafeText> }]}
        badges={
          t && (
            <PairBadges label="This trust store">
              <PairBadge k="Certificates">{certificateCount(t.certificates?.length ?? 0)}</PairBadge>
              <PairBadge k="Id" mono>
                {t.id}
              </PairBadge>
            </PairBadges>
          )
        }
        description="Certificate authorities trusted instead of the public ones by what uses this store. A change reaches them at once: edges get the new certificates with their next configuration."
      />
      <Panel title="Used by">
        <UsedBy label="What uses this trust store" consumers={consumers} none={NONE} />
      </Panel>
      <QueryView query={store} what="The trust store" rows={6}>
        {(saved) => (
          <>
            <Panel title="Certificates">
              <CertificateList store={saved} />
            </Panel>
            <SavedForm saved={saved} onDeleted={() => void navigate({ to: "/trust-stores" })} />
          </>
        )}
      </QueryView>
    </div>
  );
}
