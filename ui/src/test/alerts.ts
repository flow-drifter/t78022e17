// Core's catalogue of alert kinds for the tests (`GET alert-kinds`, captured from a real core built
// from 5ef64b0: fixtures/alert-kinds.json). The mock core answers it by default; a test that builds
// an alert by hand takes the kind's area from here, as core files the alert.
import type { AlertKindView } from "@/api/types";
import catalogue from "./fixtures/alert-kinds.json";

export const CATALOGUE = catalogue as AlertKindView[];

/** A kind's entry in the captured catalogue. */
export const kindOf = (kind: string): AlertKindView | undefined => CATALOGUE.find((k) => k.kind === kind);

/** The area core files a kind's alerts under; System health for a kind the catalogue does not list. */
export const areaOfKind = (kind: string): AlertKindView["area"] => kindOf(kind)?.area ?? "health";
