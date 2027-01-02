export function isComposingKey(event: KeyboardEvent): boolean {
  // eslint-disable-next-line @typescript-eslint/no-deprecated, no-restricted-syntax -- WebKit can end composition before keydown, leaving only keyCode 229.
  return event.isComposing || event.keyCode === 229;
}
