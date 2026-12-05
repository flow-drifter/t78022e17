# Delta replay gate

The gate passes. Adopt front-coded delta codec 2 for hot, cold and verdict deltas and publish head format 3. IP range deltas kept gzip JSON lines at this gate; #69 later moved them to binary codec 2 (`PKTD\x02\x03`), and `section7.md` (item 4) measures that codec against these JSON lines. Front-coded and plain binary used the same peak live bytes and eight allocations in each real-key case. Front-coded median decode time was 0.90× and 0.93× plain binary. Against JSON, peak live bytes fell 51.0% and 42.8%. The plan’s earlier 81–88% figure measured total allocated bytes across a decode. Lead decision

## Decoder measurements

The input is a complete in-memory gzip blob. Each domain decoder returns the same replay-ready `KeyDelta`. The benchmark checks the full header, operation count, every key, operation kind and value. Peak bytes count live allocations through this boundary, including the returned data. They exclude input preparation and previously resident bytes. Reallocation counts as an allocation. Each format gets 15 timed runs in an optimized build with allocation tracking disabled. The first decoder rotates each round. The table is followed by raw timings in execution order.

| case | encoding | wire B | peak live B | allocations | decode ms median [min–max], 15 runs |
|---|---|---:|---:|---:|---:|
| real HaGeZi diff | JSON lines | 35503 | 518771 | 8235 | 1.586 [1.459–2.385] |
| real HaGeZi diff | plain | 36547 | 254271 | 8 | 0.678 [0.638–0.877] |
| real HaGeZi diff | front-coded | 33223 | 254271 | 8 | 0.609 [0.590–0.782] |
| 100k real-key ops | JSON lines | 780946 | 7555705 | 200044 | 41.096 [38.314–75.916] |
| 100k real-key ops | plain | 815823 | 4323549 | 8 | 17.401 [15.710–29.575] |
| 100k real-key ops | front-coded | 713497 | 4323549 | 8 | 16.156 [14.679–25.626] |
| IPv4 ranges | JSON lines | 36231 | 674418 | 16422 | 2.516 [2.223–2.880] |
| IPv4 ranges | fixed-width binary control | 25796 | 281394 | 11 | 0.266 [0.236–0.357] |
| IPv6 ranges | JSON lines | 34225 | 674415 | 16422 | 2.926 [2.480–6.567] |
| IPv6 ranges | fixed-width binary control | 26281 | 281391 | 11 | 0.303 [0.270–0.999] |

<details><summary>Raw timings in execution order</summary>

```csv
case,round,position,encoding,decode_ms
real HaGeZi diff,1,1,JSON lines,1.661636
real HaGeZi diff,1,2,plain,0.661057
real HaGeZi diff,1,3,front-coded,0.608923
real HaGeZi diff,2,1,plain,0.863943
real HaGeZi diff,2,2,front-coded,0.782209
real HaGeZi diff,2,3,JSON lines,1.585599
real HaGeZi diff,3,1,front-coded,0.590344
real HaGeZi diff,3,2,JSON lines,1.603995
real HaGeZi diff,3,3,plain,0.792966
real HaGeZi diff,4,1,JSON lines,2.101117
real HaGeZi diff,4,2,plain,0.661262
real HaGeZi diff,4,3,front-coded,0.623354
real HaGeZi diff,5,1,plain,0.743139
real HaGeZi diff,5,2,front-coded,0.595521
real HaGeZi diff,5,3,JSON lines,1.562774
real HaGeZi diff,6,1,front-coded,0.606428
real HaGeZi diff,6,2,JSON lines,1.666639
real HaGeZi diff,6,3,plain,0.655452
real HaGeZi diff,7,1,JSON lines,1.472545
real HaGeZi diff,7,2,plain,0.711192
real HaGeZi diff,7,3,front-coded,0.613509
real HaGeZi diff,8,1,plain,0.858272
real HaGeZi diff,8,2,front-coded,0.684463
real HaGeZi diff,8,3,JSON lines,2.384737
real HaGeZi diff,9,1,front-coded,0.597615
real HaGeZi diff,9,2,JSON lines,1.600553
real HaGeZi diff,9,3,plain,0.656526
real HaGeZi diff,10,1,JSON lines,1.494237
real HaGeZi diff,10,2,plain,0.654541
real HaGeZi diff,10,3,front-coded,0.593592
real HaGeZi diff,11,1,plain,0.643645
real HaGeZi diff,11,2,front-coded,0.602831
real HaGeZi diff,11,3,JSON lines,1.487234
real HaGeZi diff,12,1,front-coded,0.605108
real HaGeZi diff,12,2,JSON lines,1.459415
real HaGeZi diff,12,3,plain,0.877262
real HaGeZi diff,13,1,JSON lines,1.558458
real HaGeZi diff,13,2,plain,0.637801
real HaGeZi diff,13,3,front-coded,0.703093
real HaGeZi diff,14,1,plain,0.753442
real HaGeZi diff,14,2,front-coded,0.732971
real HaGeZi diff,14,3,JSON lines,1.573690
real HaGeZi diff,15,1,front-coded,0.610430
real HaGeZi diff,15,2,JSON lines,1.660627
real HaGeZi diff,15,3,plain,0.677604
100k real-key ops,1,1,JSON lines,41.376036
100k real-key ops,1,2,plain,17.905853
100k real-key ops,1,3,front-coded,16.388375
100k real-key ops,2,1,plain,15.709702
100k real-key ops,2,2,front-coded,15.218862
100k real-key ops,2,3,JSON lines,38.885249
100k real-key ops,3,1,front-coded,15.578568
100k real-key ops,3,2,JSON lines,40.117014
100k real-key ops,3,3,plain,17.082101
100k real-key ops,4,1,JSON lines,41.289810
100k real-key ops,4,2,plain,17.938125
100k real-key ops,4,3,front-coded,14.678662
100k real-key ops,5,1,plain,17.347024
100k real-key ops,5,2,front-coded,16.265246
100k real-key ops,5,3,JSON lines,39.202017
100k real-key ops,6,1,front-coded,16.339382
100k real-key ops,6,2,JSON lines,38.931849
100k real-key ops,6,3,plain,17.220634
100k real-key ops,7,1,JSON lines,41.012662
100k real-key ops,7,2,plain,15.842732
100k real-key ops,7,3,front-coded,16.156195
100k real-key ops,8,1,plain,17.408391
100k real-key ops,8,2,front-coded,15.523475
100k real-key ops,8,3,JSON lines,41.095890
100k real-key ops,9,1,front-coded,15.636076
100k real-key ops,9,2,JSON lines,38.314257
100k real-key ops,9,3,plain,16.179558
100k real-key ops,10,1,JSON lines,40.643726
100k real-key ops,10,2,plain,17.401452
100k real-key ops,10,3,front-coded,14.784427
100k real-key ops,11,1,plain,18.311003
100k real-key ops,11,2,front-coded,15.400544
100k real-key ops,11,3,JSON lines,75.916460
100k real-key ops,12,1,front-coded,25.625962
100k real-key ops,12,2,JSON lines,68.930024
100k real-key ops,12,3,plain,29.574524
100k real-key ops,13,1,JSON lines,70.215300
100k real-key ops,13,2,plain,23.470294
100k real-key ops,13,3,front-coded,20.675621
100k real-key ops,14,1,plain,18.312936
100k real-key ops,14,2,front-coded,16.978664
100k real-key ops,14,3,JSON lines,47.861173
100k real-key ops,15,1,front-coded,19.956245
100k real-key ops,15,2,JSON lines,41.632727
100k real-key ops,15,3,plain,17.367955
IPv4 ranges,1,1,JSON lines,2.760745
IPv4 ranges,1,2,fixed-width binary control,0.265515
IPv4 ranges,2,1,fixed-width binary control,0.306776
IPv4 ranges,2,2,JSON lines,2.390166
IPv4 ranges,3,1,JSON lines,2.437760
IPv4 ranges,3,2,fixed-width binary control,0.249407
IPv4 ranges,4,1,fixed-width binary control,0.236298
IPv4 ranges,4,2,JSON lines,2.517226
IPv4 ranges,5,1,JSON lines,2.278560
IPv4 ranges,5,2,fixed-width binary control,0.357212
IPv4 ranges,6,1,fixed-width binary control,0.305913
IPv4 ranges,6,2,JSON lines,2.259546
IPv4 ranges,7,1,JSON lines,2.348711
IPv4 ranges,7,2,fixed-width binary control,0.258517
IPv4 ranges,8,1,fixed-width binary control,0.336508
IPv4 ranges,8,2,JSON lines,2.880300
IPv4 ranges,9,1,JSON lines,2.516093
IPv4 ranges,9,2,fixed-width binary control,0.265828
IPv4 ranges,10,1,fixed-width binary control,0.236315
IPv4 ranges,10,2,JSON lines,2.795325
IPv4 ranges,11,1,JSON lines,2.737496
IPv4 ranges,11,2,fixed-width binary control,0.266483
IPv4 ranges,12,1,fixed-width binary control,0.279349
IPv4 ranges,12,2,JSON lines,2.461208
IPv4 ranges,13,1,JSON lines,2.871030
IPv4 ranges,13,2,fixed-width binary control,0.252627
IPv4 ranges,14,1,fixed-width binary control,0.254478
IPv4 ranges,14,2,JSON lines,2.765048
IPv4 ranges,15,1,JSON lines,2.223006
IPv4 ranges,15,2,fixed-width binary control,0.246795
IPv6 ranges,1,1,JSON lines,2.564378
IPv6 ranges,1,2,fixed-width binary control,0.286084
IPv6 ranges,2,1,fixed-width binary control,0.273830
IPv6 ranges,2,2,JSON lines,2.479678
IPv6 ranges,3,1,JSON lines,2.987000
IPv6 ranges,3,2,fixed-width binary control,0.289184
IPv6 ranges,4,1,fixed-width binary control,0.345805
IPv6 ranges,4,2,JSON lines,2.493092
IPv6 ranges,5,1,JSON lines,2.539841
IPv6 ranges,5,2,fixed-width binary control,0.308943
IPv6 ranges,6,1,fixed-width binary control,0.272786
IPv6 ranges,6,2,JSON lines,2.575131
IPv6 ranges,7,1,JSON lines,2.520012
IPv6 ranges,7,2,fixed-width binary control,0.282274
IPv6 ranges,8,1,fixed-width binary control,0.270245
IPv6 ranges,8,2,JSON lines,2.667795
IPv6 ranges,9,1,JSON lines,3.454115
IPv6 ranges,9,2,fixed-width binary control,0.999155
IPv6 ranges,10,1,fixed-width binary control,0.847031
IPv6 ranges,10,2,JSON lines,3.108255
IPv6 ranges,11,1,JSON lines,3.095962
IPv6 ranges,11,2,fixed-width binary control,0.341598
IPv6 ranges,12,1,fixed-width binary control,0.485703
IPv6 ranges,12,2,JSON lines,6.566568
IPv6 ranges,13,1,JSON lines,4.126459
IPv6 ranges,13,2,fixed-width binary control,0.301491
IPv6 ranges,14,1,fixed-width binary control,0.302594
IPv6 ranges,14,2,JSON lines,3.411573
IPv6 ranges,15,1,JSON lines,2.926037
IPv6 ranges,15,2,fixed-width binary control,0.526399
```

</details>

The IP control uses 4,100 deterministic ranges for each address family with the same metadata and ordered operations. These generated fixtures compare operation encodings only. The binary control reduced wire size, allocation count and decode time. IP deltas continue to use JSON lines under #230. A production range format needs its own specification.

## Live update window

Each row covers three separate edge processes with the overlay budget set to 16 MiB. Each process serves 6,000 UDP queries at 1,000 offered queries/s. A quarter of the queries are blocked names, a quarter blocked subdomains, a quarter unlisted names and a quarter exact-only subdomain misses. The mock core publishes the new feed revision during traffic. The harness compares DNS response codes with the reference before and after the update, checks the response code of each traffic query, and rejects a trial unless offered traffic spans the full update window. All 54,000 replies had the expected response code, with zero timeouts.

| Edge and delta encoding | Peak RSS MiB, median [range] | Update CPU ms, median [range] | DNS p99 ms during update, median [range] | DNS samples in the three windows |
|---|---:|---:|---:|---|
| d309166 JSON | 25.99 [25.80–27.93] | 180.00 [140.00–220.00] | 5.13 [2.16–5.57] | 225, 227, 294 |
| Exact names, JSON | 26.07 [25.64–26.50] | 130.00 [100.00–170.00] | 3.04 [2.54–3.99] | 196, 197, 246 |
| Exact names, front-coded binary | 26.62 [25.87–27.08] | 160.00 [140.00–170.00] | 5.82 [1.90–60.85] | 220, 287, 216 |

The window starts at publication and ends when admin status reports the exact published object as applied, all named parts loaded, the expected bundle head active and a listener bound. The three variants ran sequentially after compilation. RSS includes both endpoints and 10 ms samples. CPU is the child’s user and system time from Linux process counters. DNS latency runs from UDP send to reply. The live front-coded experiment reads the advertised raw size from the gzip trailer in an isolated checkout.

The full activation window showed considerable run-to-run latency variation. Median DNS p99 was 3.04 ms for exact-name JSON and 5.82 ms for front coding, with one front-coded trial at 60.85 ms. The original head-publication window cited in the lead decision is retained below.

<details><summary>Original head-publication window cited in the decision</summary>

These earlier trials ended when the head appeared in admin status.

| Edge and delta encoding | Peak RSS MiB, median [range] | Update CPU ms, median [range] | DNS p99 ms during update, median [range] | DNS samples in the three windows |
|---|---:|---:|---:|---|
| d309166 JSON | 26.86 [26.79–27.21] | 180.00 [180.00–270.00] | 7.19 [3.65–22.16] | 321, 243, 245 |
| Exact names, JSON | 25.86 [25.12–27.25] | 180.00 [170.00–200.00] | 6.08 [2.61–8.77] | 245, 268, 245 |
| Exact names, front-coded binary | 26.97 [25.12–27.54] | 160.00 [150.00–160.00] | 2.04 [1.72–3.91] | 244, 226, 244 |

</details>

## Reproduce

Use Linux and the pinned Rust toolchain. `tools/plan153/run.sh <work-dir>` verifies the pinned feeds and writes the decoder table to `<work-dir>/delta-gate.md`. For each of `baseline`, `json` and `front`, run `tools/plan153/live_delta.sh <case> <feed-dir> <scratch-dir>` from the repository root. The historical checkouts require d309166 (baseline) and 46ee5e7 (JSON and front-coded controls) in local Git history. The live script creates a disposable checkout and a distinct Cargo target directory per case.
