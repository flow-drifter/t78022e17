# fixtures/cron

`croner4-next-runs.txt` holds the next 20 run times of cron patterns, recorded from croner 4.0.3
through `picket_lookup::selftest::next_runs` (its header says how). It is the record of croner 4
and isn't regenerated from a later croner.

Used by `crates/picket-lookup/src/selftest.rs`: its golden test requires every pattern
`picket-lookup`'s cron grammar (`src/cron.rs`) accepts to keep these times. The patterns it
refuses are refused at save time (#198).
