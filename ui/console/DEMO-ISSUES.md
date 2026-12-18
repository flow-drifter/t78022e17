# Console review findings

17 December 2026 · Offline console at `dd25273b`

The independent review visited all 26 destinations and sampled nested screens, keyboard navigation, touch, both themes and responsive layouts. The reviewer reproduced issues 1–6 and 9 on a separate build in Chromium and Firefox. The implementation was checked again during triage. There was no physical device, Safari, screen reader or live controller testing. The original observations below are separate from the [feature comparison](DEMO-GAPS.md).

## Resolution

All ten bugs and both clarity issues have been fixed in the offline console. [Regression checks](verify-review.mjs) passed in Chromium and Firefox. Mobile checks used emulated touch and viewport sizes. The review and fixes apply only to the local prototype.

| Finding | Verified behaviour |
| --- | --- |
| 1 | [Edge validation](model.ts#L1441) runs before writing the gateway alias or profiles. Refreshing after a rejected save shows the original values. |
| 2 | [Records](details.tsx#L395) clears selections and edit positions when the saved list changes. Searching and paging the same list preserve selections. |
| 3 | [Deletion](actions.tsx#L223) waits for the operator to apply or cancel pending edits. This covers shared resource editors and [edges](edges.tsx#L442). |
| 4 | [Query filters](app.tsx#L105) travel with the URL. Back restores both dashboard decisions and filters picked in Queries. |
| 5 | [Chart taps](shared.tsx#L836) keep the selected interval visible. A horizontal touch drag of at least eight pixels can zoom the query chart. |
| 6 | [Filter chips](styles.css#L705) scroll within a fifth of the viewport height. Ten device filters leave room for results at 320 × 568. |
| 7 | [Keyboard focus](app.tsx#L574) moves into the inspector, skips covered controls and returns to the selected row on close. |
| 8 | [Import drafts](actions.tsx#L493) survive switching to Export and changing between supported formats. Incompatible changes ask before dropping input. |
| 9 | [Diagnostics](administration.tsx#L196) returns to the newest match on search, filtering and Follow updates. |
| 10 | [Global search](app.tsx#L448) resets the collection only after navigation is accepted. Keep editing retains the draft and filters. |
| 11 | [Empty Queries](collections.tsx#L955) suggests widening the range or resetting zoom. |
| 12 | [Lookup activity](lookup.tsx#L274) shows custom time bounds and a Reset zoom action for inherited zoom. Lookup providers also has a time picker. |

## Original high priority findings

### 1. A rejected gateway save changes the device

In UniFi Devices, open Home gateway settings. Change Name to Test gateway, DNS profile to Kids and Edge name to Office, an existing name. Apply, cancel the error, then rename another device to refresh the list. The rejected name and Kids assignment have persisted. The combined operation should validate both records before changing either.

[Gateway save](edges.tsx) · [Device save](inventory.tsx) · [Name validation](model.ts)

### 2. Replacing feed contents transfers the selection to unrelated rules

In Feeds, open Manual block and select the first record. In Settings, import two lines, `||new.example^` and `||other.example^`, using Replace. Return to Records. The first new rule is already selected and Remove 1 will delete it. A replacement should invalidate stale selections and editing positions.

[Row selection](records.tsx) · [Import](actions.tsx)

### 3. Delete runs before the unsaved changes prompt

Create an unused feed, edit its name without applying, then delete and confirm. The record disappears before the discard prompt. Keep editing cannot recover it. Guard the deletion before it runs, or disable it while dirty. Check the same behaviour on other resource editors and gateway deletion.

[Delete action](actions.tsx) · [Navigation guard](app.tsx) · [Gateway deletion](edges.tsx)

## Original medium priority findings

| Issue | Reproduce and observe | Expected behaviour |
| --- | --- | --- |
| 4. [Back loses the decision filter](collections.tsx) | On Overview choose Blocked, open Query log, select a query, choose Same name and go Back. The URL specifies Blocked while all 497 records return. | Restore the 83 blocked queries with the route. |
| 5. [Touch selects the wrong chart interval](shared.tsx) | At 390 × 844 tap the newest DNS activity bar, then another bar. The oldest interval can appear first and the next tap can hide the tooltip. | Keep the tapped interval selected. Reserve drag zoom for an intentional drag. |
| 6. [Filters hide the results](collections.tsx) | At 320 × 568 select ten devices in Queries and close Filter. The chips consume the available height and the results area collapses to zero. | Collapse excess chips or limit their height so results stay accessible. |
| 7. [Inspector obscures keyboard focus](app.tsx) | At 1366 × 768 open the first query with Enter, then press Shift+Tab twice. Focus moves to hidden table headings under the panel. | Focus the panel on keyboard activation and restore focus on close. Keep focused controls visible. |
| 8. [Import loses pasted rules](actions.tsx) | In Manual block settings paste a rule into Import, open Export and return. Changing the format in New feed can also clear pasted input. | Retain compatible text and confirm before discarding it. |
| 9. [Follow leaves older logs visible](administration.tsx) | Scroll down the first Diagnostics page, search for `manifest` and turn on Follow. The view remains partway down the list. | Start at the newest match after a filter change or enabling Follow. |
| 10. [Cancelled navigation clears filters](app.tsx) | Filter Feeds to Manual, edit Manual block, use global search to navigate to Diagnostics, then choose Keep editing. The draft remains but all 16 feeds appear. | Preserve the eight manual feeds and the workspace when navigation is cancelled. |

## Original clarity findings

- [Empty Queries](collections.tsx) suggests using New in a quiet interval. Offer Reset zoom or a wider range.
- [Lookup activity](lookup.tsx) inherits a narrow custom query range without showing its bounds or providing a local reset. Show the interval and a reset action.
