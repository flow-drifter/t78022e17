CREATE TABLE histograms (
    series_id INTEGER NOT NULL,
    ts INTEGER NOT NULL,
    buckets TEXT NOT NULL,
    sum REAL NOT NULL,
    count INTEGER NOT NULL
) STRICT;
CREATE TABLE outbox_applied (
    source TEXT PRIMARY KEY,
    last_id INTEGER NOT NULL
) STRICT;
CREATE TABLE points (
    series_id INTEGER NOT NULL,
    ts INTEGER NOT NULL,
    value REAL NOT NULL
) STRICT;
CREATE TABLE samples (
    edge_id TEXT NOT NULL,
    ts INTEGER NOT NULL,
    boot TEXT NOT NULL,
    up_ms INTEGER NOT NULL
) STRICT;
CREATE TABLE series (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    labels_json TEXT NOT NULL,
    UNIQUE (name, labels_json)
) STRICT;
CREATE INDEX histograms_series_ts ON histograms(series_id, ts);
CREATE INDEX histograms_ts ON histograms(ts);
CREATE INDEX points_series_ts ON points(series_id, ts);
CREATE INDEX points_ts ON points(ts);
CREATE INDEX samples_edge_boot ON samples(edge_id, boot, ts);
CREATE INDEX samples_edge_ts ON samples(edge_id, ts);
CREATE INDEX samples_ts ON samples(ts);
