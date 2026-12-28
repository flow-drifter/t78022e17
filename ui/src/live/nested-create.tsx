import { useEffect, useLayoutEffect, useRef, useState } from "react";
import { Dialog } from "@base-ui/react/dialog";
import { useQueryClient } from "@tanstack/react-query";
import { qk } from "@/api/queries/keys";
import type { Dependency } from "../../console/primitives";
import { useScopedDiscardDialog } from "../../console/drafts";
import { useShellOverlay } from "../../console/overlay-context";
import { CreatePanelPopup, panelContainer } from "./create-panel";
import { useLiveSession } from "./provider";
import { ProxyForm } from "./proxies";
import { QueueForm } from "./queues";
import { SecretCreateForm } from "./secrets";
import { TrustStoreForm } from "./trust-stores";
import { UpstreamGroupCreateForm } from "./upstreams";

const DIALOG_TITLES: Record<Dependency["page"], string> = {
  secrets: "New secret",
  stores: "New trust store",
  proxies: "New proxy",
  queues: "New SQS queue",
  groups: "New upstream group",
};

function NestedCreateDialogContent({
  request,
  onClose,
}: Readonly<{
  request: Dependency;
  onClose: () => void;
}>) {
  const qc = useQueryClient();
  const { sessionState, datasetReplaced, identityQuery } = useLiveSession();
  const activeRequestRef = useRef<Dependency | null>(request);
  const onCloseRef = useRef(onClose);
  const active = useShellOverlay();
  const isSecret = request.page === "secrets";
  const [container] = useState(() => panelContainer(request.trigger.current));
  const identityUpdateCount = qc.getQueryState(qk.identity)?.dataUpdateCount ?? 0;
  const identityRead = identityQuery.dataUpdatedAt;
  const [expiredIdentity, setExpiredIdentity] = useState<{ count: number; at: number } | null>(null);
  const {
    popupRef,
    bodyRef,
    guard,
    reset: resetDiscard,
    beginClose,
    dialog: discardDialog,
    onFocusCapture,
  } = useScopedDiscardDialog();

  const discardForBoundary = datasetReplaced || (isSecret && (!active || sessionState !== "ok"));

  if (
    !isSecret &&
    sessionState === "expired" &&
    (expiredIdentity?.count !== identityUpdateCount || expiredIdentity.at !== identityRead)
  ) {
    setExpiredIdentity({ count: identityUpdateCount, at: identityRead });
  }
  const waitingForIdentity =
    !isSecret &&
    expiredIdentity !== null &&
    (!active ||
      !identityQuery.isSuccess ||
      identityQuery.isFetching ||
      (identityUpdateCount === expiredIdentity.count && identityRead === expiredIdentity.at));
  if (!waitingForIdentity && expiredIdentity !== null) {
    setExpiredIdentity(null);
  }

  useLayoutEffect(() => {
    onCloseRef.current = onClose;
  }, [onClose]);

  useLayoutEffect(() => {
    if (!discardForBoundary) return;
    activeRequestRef.current = null;
    beginClose();
    onCloseRef.current();
  }, [discardForBoundary, beginClose]);

  useEffect(() => {
    if (discardForBoundary) return;
    activeRequestRef.current = request;
    resetDiscard();
    return () => {
      if (activeRequestRef.current === request) {
        activeRequestRef.current = null;
      }
    };
  }, [request, resetDiscard, discardForBoundary]);

  function isActive() {
    return activeRequestRef.current === request;
  }

  function finish(createdId?: string) {
    if (!isActive()) return;
    activeRequestRef.current = null;
    beginClose();
    const trigger = request.trigger.current;
    if (createdId) request.select(createdId);
    onClose();
    queueMicrotask(() => {
      if (trigger?.isConnected) trigger.focus();
    });
  }

  if (discardForBoundary) return null;

  const dialogOpen = active && !waitingForIdentity;

  return (
    <Dialog.Root
      open={dialogOpen}
      disablePointerDismissal
      onOpenChange={(open, details) => {
        if (!dialogOpen) return;
        if (!open && !guard(() => finish())) {
          details.cancel();
        }
      }}
    >
      <Dialog.Portal keepMounted={!isSecret} container={container}>
        <CreatePanelPopup
          title={DIALOG_TITLES[request.page]}
          popupRef={popupRef}
          bodyRef={bodyRef}
          inert={!dialogOpen}
          finalFocus={dialogOpen ? request.trigger : false}
          onFocusCapture={onFocusCapture}
        >
          {request.page === "secrets" && (
            <SecretCreateForm isActive={isActive} onCreated={(id) => finish(id)} onCancel={() => finish()} />
          )}
          {request.page === "stores" && (
            <TrustStoreForm
              isActive={isActive}
              onSaved={(id) => finish(id)}
              onCancel={() => finish()}
            />
          )}
          {request.page === "proxies" && (
            <ProxyForm
              coreRequired={request.coreRequired}
              edgesRequired={request.edgesRequired}
              isActive={isActive}
              onSaved={(id) => finish(id)}
              onCancel={() => finish()}
            />
          )}
          {request.page === "groups" && (
            <UpstreamGroupCreateForm
              requirements={{
                encrypted: request.encrypted,
                independent: request.independent,
                lookup: request.lookup,
                requireCore: request.coreRequired,
                requireEdges: request.edgesRequired,
              }}
              isActive={isActive}
              onCreated={(id) => finish(id)}
              onCancel={() => finish()}
            />
          )}
          {request.page === "queues" && (
            <QueueForm
              isActive={isActive}
              onSaved={(id) => finish(id)}
              onCancel={() => finish()}
            />
          )}
        </CreatePanelPopup>
      </Dialog.Portal>
      {discardDialog}
    </Dialog.Root>
  );
}

export function NestedCreateDialog({
  request,
  onClose,
}: Readonly<{
  request: Dependency | null;
  onClose: () => void;
}>) {
  if (!request) return null;
  return <NestedCreateDialogContent request={request} onClose={onClose} />;
}
