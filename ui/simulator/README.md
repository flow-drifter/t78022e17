# The demo's simulated Core

`npm run demo` serves the live console (`src/live`) in front of a Core that runs in the browser. The pages are the
ones that Core installs; only what they talk to is replaced: `fetch`, the event socket and uploads (`browser.ts`). Nothing
leaves the page, and what you change lasts until it is reloaded.

```sh
npm run demo                          # development server
npm run demo -- --port 5180 --host    # on a given port, also for other machines
npm run demo:preview                  # the built demo, which loads faster; takes the same options
npm run test:demo                     # every page in Chromium, in every sample and several widths
```

The account menu chooses the sample data, and what goes wrong. Both can be in the address too, such as
`/feeds?sample=full&faults=reads,slow`. The browser keeps the choice.

| Sample | What it has |
| --- | --- |
| `basic` | A household with an office and a cabin, whose gateway is offline. Every ordinary state at least once. |
| `full` | Hundreds of records, very long names, every kind of alert and the rare states. |
| `new` | Core two hours after its installation: no gateways and no queries. |
| `outage` | `basic` after Core was down for some hours, with logs that expired after 12 hours. |

| Fault | What happens |
| --- | --- |
| `reads` | Core answers reads with an error. Sign-in goes on. |
| `conflicts` | Somebody else changes a record just before each save of its settings. |
| `unreachable` | No request reaches Core. |
| `slow` | Each answer takes 2.5 seconds. |

## The offline file

`npm run build:console` writes `target/console/Picket.html`: the demo in one file, with script, styles, font and icon inside
(`offline.config.ts`). Open it from disk or copy it to another machine; it makes no request. A page from disk can't change its
path, so there the address follows a "#": `Picket.html#/feeds?sample=full` (`src/lib/address.ts`).

## How it is made

- `routes.ts` types each route by the types generated from Core's OpenAPI document. A route that is missing, or one that
  answers in an old form, fails `npm run typecheck`. `index.ts` lists the operations that the console never calls.
- `core.ts` holds the configuration, the clock and the events. Entities are kept as they were saved and read back resolved
  over their presets and defaults, by the same rules as Core's.
- `world.ts` has the gateways, networks and devices, and the names that all areas tell of. `areas/` answers the routes.
- The query log is made from the clock: an hour always holds the same queries. So a link to a query opens in a new tab too,
  and new queries arrive while the page is open.
- `testing.ts` gives the tests a Core with a clock set by hand. It checks each request and answer against Core's document.

Sample data uses only names and addresses kept for documentation (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24,
2001:db8::/32, `.example`, example.com, .net and .org) and locally administered MAC addresses. Names and servers of Core's
own presets are the real ones.

When a page needs a route or a state that is missing here, add it to the area and to the sample that shows it.
