// Where an edge is managed: the page of its gateway (`/unifi-devices/<id>`), or its setup
// (`/new/edge/<edge>`) until core knows the gateway.
import * as React from "react";
import { Link } from "@tanstack/react-router";
import { useEdges } from "@/api/queries";
import type { EdgeView } from "@/api/types";
import type { EdgeTab } from "./search";

/** The part of an edge's page to open. */
export type EdgePart = { tab?: EdgeTab; step?: string };

type EdgePlace = ({ to: "/unifi-devices/$id"; params: { id: string } } | { to: "/new/edge/$edgeId"; params: { edgeId: string } }) & { search: EdgePart };

export function edgePlace(edges: readonly EdgeView[] | undefined, edge: string, search: EdgePart = {}): EdgePlace {
  const id = edges?.find((e) => e.id === edge)?.gateway_id;
  // Until the edges are read it is the setup page, which opens the gateway's page itself.
  return id ? { to: "/unifi-devices/$id", params: { id }, search } : { to: "/new/edge/$edgeId", params: { edgeId: edge }, search };
}

export function EdgeLink({ edge, at, ...rest }: Readonly<{ edge: string; at?: EdgePart } & Omit<React.ComponentProps<"a">, "href">>) {
  return <Link {...edgePlace(useEdges().data, edge, at)} {...rest} />;
}
