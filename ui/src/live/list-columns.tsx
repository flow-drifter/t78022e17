import { useState, type ReactNode } from "react";
import { Columns3 } from "lucide-react";
import { Pop, Toggle } from "../../console/primitives";

const keyOf = (list: string) => `picket.columns.${list}`;

/** The columns that this browser leaves out of a list. Some settings of a browser refuse its storage. */
function readHidden(list: string): string[] {
  try {
    const stored: unknown = JSON.parse(localStorage.getItem(keyOf(list)) ?? "[]");
    return Array.isArray(stored) ? stored.filter((name) => typeof name === "string") : [];
  } catch {
    return [];
  }
}

function writeHidden(list: string, hidden: readonly string[]) {
  try {
    if (hidden.length > 0) localStorage.setItem(keyOf(list), JSON.stringify(hidden));
    else localStorage.removeItem(keyOf(list));
  } catch {
    // The choice then lasts until the page is left.
  }
}

/** Which of a list's columns are shown: the menu to choose them, and the table's classes that leave out the others. */
export function useListColumns(list: string, names: readonly string[]): { menu: ReactNode; className: string } {
  const [hidden, setHidden] = useState(() => readHidden(list));
  const choose = (next: string[]) => {
    setHidden(next);
    writeHidden(list, next);
  };
  const left = names.filter((name, i) => i > 0 && hidden.includes(name));
  return {
    // The cells stay, so that a page has to know nothing of the choice.
    className: left.map((name) => `hide-${names.indexOf(name) + 1}`).join(" "),
    menu: (
      <Pop label="Columns" active={left.length > 0} trigger={<Columns3 size={16} />} buttonClass="tool columns-tool">
        {/* The first one names the row and opens it. */}
        {names.slice(1).map((name) => (
          <Toggle
            key={name}
            label={name}
            value={!hidden.includes(name)}
            onChange={(shown) => choose(shown ? hidden.filter((other) => other !== name) : [...hidden, name])}
          />
        ))}
        <p className="column-note">A column that doesn’t fit is left out until there is room.</p>
        <button type="button" className="text-link" onClick={() => choose([])}>
          Reset
        </button>
      </Pop>
    ),
  };
}
