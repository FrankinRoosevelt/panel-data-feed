# panel-data-feed

Personal scheduled data sync jobs.

- Every 6 hours from 08:00 (UTC+8): refresh source list, filter, update state.
- State is kept in `state/` and committed back after each run.
