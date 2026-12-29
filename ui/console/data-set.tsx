// Which sample records the demo shows, and the account menu's choice between them.
import { Menu } from "@base-ui/react/menu";
import { Check, Database, RotateCcw } from "lucide-react";

const dataSets = { basic: "Basic demo data", full: "Full demo data" };
export type DataSet = keyof typeof dataSets;
const key = "picket.demo.data-set";

export function savedDataSet(): DataSet {
  try {
    return localStorage.getItem(key) === "full" ? "full" : "basic";
  } catch {
    return "basic";
  }
}

export function saveDataSet(dataSet: DataSet) {
  try {
    localStorage.setItem(key, dataSet);
  } catch {
    // Without storage the choice lasts until the page is reloaded.
  }
}

export function DemoDataMenu({ value, load }: Readonly<{ value: DataSet; load: (dataSet: DataSet, message: string) => void }>) {
  return (
    <>
      <Menu.RadioGroup value={value} onValueChange={(next: DataSet) => load(next, dataSets[next] + " loaded")}>
        {(Object.keys(dataSets) as DataSet[]).map((dataSet) => (
          <Menu.RadioItem key={dataSet} value={dataSet} className="option" closeOnClick>
            <Database size={16} />
            {dataSets[dataSet]}
            <Menu.RadioItemIndicator>
              <Check size={15} />
            </Menu.RadioItemIndicator>
          </Menu.RadioItem>
        ))}
      </Menu.RadioGroup>
      <Menu.Item className="option" onClick={() => load(value, "Demo data restored")}>
        <RotateCcw size={16} />
        Reset demo data
      </Menu.Item>
    </>
  );
}
