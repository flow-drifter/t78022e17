//! The query logs and the work that reads them: analysis and attribution, alert evidence,
//! progress and bounds across restarts, the tiering dry run, query preview and the transition
//! check.

mod analysis;
mod attribution;
mod closed_indexes;
mod damaged_partition;
mod evidence;
mod evidence_capture;
mod export;
mod integrated_replay;
mod killed;
mod overblock;
mod progress;
mod query_preview;
mod retro_probes;
mod room;
mod tier_query;
mod transition_check;
mod trial_retry;
mod work_bounds;
mod work_recovery;
