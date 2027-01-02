// The demo: the live console in front of the simulated Core.
import { createRoot } from "react-dom/client";
import { hrefOf, pageAddress } from "@/lib/address";
import { required } from "@/lib/required";
import "../src/shared/styles.css";
import { LiveApp } from "@/live/app";
import { createCore, routes } from "./index";
import { installNetwork } from "./browser";
import { Dispatcher } from "./http";
import { DemoMenu } from "./menu";
import { keepChoice, readChoice, withoutChoice, type Fault, type Sample } from "./samples";
import { pageClock } from "./time";

/** The browser's storage, which some settings of a browser refuse. */
function browserStorage(): Storage | undefined {
  try {
    return localStorage;
  } catch {
    return undefined;
  }
}

const storage = browserStorage();
const address = pageAddress();
const choice = readChoice(address.search, storage, pageClock.now());
keepChoice(choice, storage);
if (/[?&](sample|faults)=/.test(address.search)) history.replaceState(history.state, "", hrefOf(withoutChoice(address)));
const core = createCore({ ...choice, clock: pageClock });
installNetwork(globalThis, {
  core,
  dispatcher: new Dispatcher(routes),
  report: (error) => console.error(error),
});

/** A new sample is a new installation: the page starts again with it. */
function load(sample: Sample) {
  keepChoice({ ...choice, faults: core.faults, sample, startedAt: pageClock.now() }, storage);
  location.reload();
}

function change(faults: ReadonlySet<Fault>) {
  core.faults = faults;
  // Without Core the page can't start, and the menu that ends it wouldn't be there.
  keepChoice({ ...choice, faults: new Set([...faults].filter((fault) => fault !== "unreachable")) }, storage);
}

createRoot(required(document.getElementById("root"), "root element")).render(
  <LiveApp accountMenu={<DemoMenu sample={choice.sample} faults={() => core.faults} load={load} change={change} />} />,
);
