| case | ops | encoding | wire B | decoded B (uncompressed) | allocations | bytes allocated | decode ms median [min–max], 15 runs |
|---|---|---|---|---|---|---|---|
| real HaGeZi diff | 4100 | gzip JSON lines (today) | 35503 | 183924 | 8210 | 1467923 | 1.445 [1.406–1.742] |
| real HaGeZi diff | 4100 | gzip binary ops, keys front-coded (wire size only) | 34321 | 57886 | - | - | - |
| real HaGeZi diff | 4100 | gzip binary ops | 37533 | 80943 | 9 | 272885 | 0.521 [0.507–0.654] |
| 100k real-key ops | 100000 | gzip JSON lines (today) | 780946 | 4672792 | 200010 | 31718161 | 34.683 [27.230–39.908] |
| 100k real-key ops | 100000 | gzip binary ops, keys front-coded (wire size only) | 732447 | 1358460 | - | - | - |
| 100k real-key ops | 100000 | gzip binary ops | 830526 | 2072790 | 9 | 3773365 | 10.257 [9.418–12.777] |
