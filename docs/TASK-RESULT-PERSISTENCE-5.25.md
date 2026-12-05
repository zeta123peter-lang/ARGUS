# Task result persistence — 5.25.0

Task status text and audit output are now distinct. `TaskRecord::message` remains a short operator-facing status, while `TaskRecord::resultJson` carries the structured finding array. SQLite stores this in `tasks.result_json`; initialization checks existing schema and adds the column when upgrading an older task database.

On cooperative cancellation, the scheduler records the handler's final structured output before marking the task `CANCELLED`. The UI imports any returned partial findings into the finding repository and labels the run as cancelled with partial results retained. A forced process termination cannot guarantee partial results that the engine had not yet returned.

The current engine APIs generally report progress at phase boundaries rather than per individual network probe/request; fine-grained live progress remains future work.
