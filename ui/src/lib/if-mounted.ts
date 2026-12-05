import * as React from "react";

/**
 * Wraps a callback so it does nothing once the component that wrapped it is gone: the answer of a
 * save started in a dialog that was dismissed meanwhile must not change what was chosen since.
 */
export function useIfMounted() {
  const mounted = React.useRef(true);
  React.useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);
  return <A extends unknown[]>(fn: (...args: A) => void) =>
    (...args: A) => {
      if (mounted.current) fn(...args);
    };
}
