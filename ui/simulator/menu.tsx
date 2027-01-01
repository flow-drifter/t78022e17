// The choice of sample data in the account menu, which only the demo has.
import { Menu } from "@base-ui/react/menu";
import { Check, CloudAlert, Database, RotateCcw } from "lucide-react";
import { useState } from "react";
import "./menu.css";
import { FAULTS, SAMPLES, type Fault, type Sample } from "./samples";

interface Props {
  sample: Sample;
  /** What goes wrong now. The menu asks each time it opens, as it forgets everything when it closes. */
  faults: () => ReadonlySet<Fault>;
  /** Starts again with other sample data, or with the same. */
  load: (sample: Sample) => void;
  /** What goes wrong from now on. Edits stay. */
  change: (faults: ReadonlySet<Fault>) => void;
}

const samples = Object.entries(SAMPLES) as [Sample, string][];
const kinds = Object.entries(FAULTS) as [Fault, string][];

export function DemoMenu({ sample: current, faults, load, change }: Readonly<Props>) {
  const [chosen, setChosen] = useState(faults);
  const toggle = (fault: Fault) => {
    const next = new Set(chosen);
    if (!next.delete(fault)) next.add(fault);
    setChosen(next);
    change(next);
  };
  return (
    <>
      <Menu.Group>
        <Menu.GroupLabel className="demo-menu-title">Demo data</Menu.GroupLabel>
        <Menu.RadioGroup value={current} onValueChange={load}>
          {samples.map(([sample, name]) => (
            <Menu.RadioItem key={sample} value={sample} className="option" closeOnClick>
              <Database size={16} />
              {name}
              <Menu.RadioItemIndicator>
                <Check size={15} />
              </Menu.RadioItemIndicator>
            </Menu.RadioItem>
          ))}
        </Menu.RadioGroup>
        <Menu.Item className="option" onClick={() => load(current)}>
          <RotateCcw size={16} />
          Reset demo data
        </Menu.Item>
      </Menu.Group>
      <Menu.Group>
        <Menu.GroupLabel className="demo-menu-title">What goes wrong</Menu.GroupLabel>
        {kinds.map(([fault, name]) => (
          <Menu.CheckboxItem key={fault} checked={chosen.has(fault)} onCheckedChange={() => toggle(fault)} className="option">
            <CloudAlert size={16} />
            {name}
            <Menu.CheckboxItemIndicator>
              <Check size={15} />
            </Menu.CheckboxItemIndicator>
          </Menu.CheckboxItem>
        ))}
      </Menu.Group>
    </>
  );
}
