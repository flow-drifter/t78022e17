/**
 * The dataset this page read its data from (`GET identity`'s `dataset`, decision record 0240):
 * the first one it saw. Every change carries it (`X-Picket-Dataset`, api/http.ts), so once an
 * instance recovery replaced the data, core refuses what this page sends (`409 dataset_replaced`)
 * until it is reloaded: a draft made from what the recovery replaced never overwrites what it
 * brought back.
 */
let pageDataset: string | null = null;
let datasetReplacedReported = false;
const datasetReplacedListeners = new Set<() => void>();

function notifyDatasetReplaced() {
  for (const listener of datasetReplacedListeners) listener();
}

/** The page's dataset, once known. */
export function currentPageDataset(): string | null {
  return pageDataset;
}

/** Sets the page's dataset the first time it is known (app-shell.tsx); later ones change nothing. */
export function notePageDataset(dataset: string | undefined): string | null {
  if (pageDataset === null && dataset) pageDataset = dataset;
  return pageDataset;
}

/** Records that core refused a write with `409 dataset_replaced` before identity refreshed. */
export function noteDatasetReplaced() {
  if (datasetReplacedReported) return;
  datasetReplacedReported = true;
  notifyDatasetReplaced();
}

/** True once core refused a write from this page with `409 dataset_replaced`. */
export function isDatasetReplaced(): boolean {
  return datasetReplacedReported;
}

/** Subscribes to `409 dataset_replaced` notices for this page. */
export function subscribeDatasetReplaced(listener: () => void): () => void {
  datasetReplacedListeners.add(listener);
  return () => {
    datasetReplacedListeners.delete(listener);
  };
}

/** For tests: a page that hasn't read its dataset yet. */
export function resetPageDataset() {
  pageDataset = null;
  if (datasetReplacedReported) {
    datasetReplacedReported = false;
    notifyDatasetReplaced();
  }
}
