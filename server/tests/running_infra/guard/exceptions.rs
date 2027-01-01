//! Each change that needs no History entry in its own transaction, with its reason.

/// A change that needs no entry in its own transaction.
pub struct Exception {
    /// With its schema, for example `access.sessions`.
    pub table: &'static str,
    /// `INSERT`, `UPDATE` or `DELETE`.
    pub change: &'static str,
    /// An `UPDATE` is an exception only when it changes no other column. Not used for the other changes.
    pub columns: &'static [&'static str],
    pub reason: &'static str,
}

/// NOTE: a table for data that is no change by a person, for example the reports of an Agent, needs a row here.
pub const EXCEPTIONS: [Exception; 35] = [
    Exception {
        table: "access.local_accounts",
        change: "UPDATE",
        columns: &["failed_attempts", "blocked_until"],
        reason: "the count of an attempt: its refusal or its sign-in has the entry, and a failed check of it (503) decides nothing",
    },
    Exception {
        table: "inventory.inventories",
        change: "INSERT",
        columns: &[],
        reason: "the first report of an Agent, which is no change by a person",
    },
    Exception {
        table: "inventory.inventories",
        change: "UPDATE",
        columns: &[
            "reported_at",
            "agent_version",
            "facts",
            "session_id",
            "request_number",
        ],
        reason: "each further report of an Agent",
    },
    Exception {
        table: "inventory.evaluated",
        change: "INSERT",
        columns: &[],
        reason: "the Inventory of the first evaluation, which no person made",
    },
    Exception {
        table: "inventory.evaluated",
        change: "UPDATE",
        columns: &["reported_at", "facts"],
        reason: "the Inventory of each further evaluation",
    },
    Exception {
        table: "machines.machines",
        change: "UPDATE",
        columns: &["last_reported_at", "reporting_since"],
        reason: "the time of a report of an Agent, and of the first one after a gap",
    },
    Exception {
        table: "machines.agent_sessions",
        change: "INSERT",
        columns: &[],
        reason: "a start of an Agent, which is no change by a person",
    },
    Exception {
        table: "machines.agent_sessions",
        change: "UPDATE",
        columns: &["replaced_at", "used_numbers"],
        reason: "the number of each request of an Agent, and the end of a session after the next start",
    },
    Exception {
        table: "machines.agent_sessions",
        change: "DELETE",
        columns: &[],
        reason: "a session that another one replaced long ago",
    },
    Exception {
        table: "machines.server_presence",
        change: "UPDATE",
        columns: &["seen_at"],
        reason: "each sign of the Server itself",
    },
    Exception {
        table: "machines.server_absences",
        change: "INSERT",
        columns: &[],
        reason: "a time without the Server, which no person made",
    },
    Exception {
        table: "machines.server_absences",
        change: "UPDATE",
        columns: &["ended_at"],
        reason: "an absence whose end was in the future, because of a wrong clock",
    },
    Exception {
        table: "machines.server_absences",
        change: "DELETE",
        columns: &[],
        reason: "an absence that was in the future as a whole, because of a wrong clock",
    },
    Exception {
        table: "vulndata.data_versions",
        change: "INSERT",
        columns: &[],
        reason: "new data that the Server got by itself, which is no change by a person",
    },
    Exception {
        table: "vulndata.data_versions",
        change: "UPDATE",
        columns: &["is_active", "activated_at"],
        reason: "the end of the data before",
    },
    Exception {
        table: "vulndata.last_check",
        change: "INSERT",
        columns: &[],
        reason: "the first check of the source by the Server itself",
    },
    Exception {
        table: "vulndata.last_check",
        change: "UPDATE",
        columns: &["ended_at", "result"],
        reason: "each further check of the source",
    },
    Exception {
        table: "vulndata.packages",
        change: "INSERT",
        columns: &[],
        reason: "a package that a Machine reported",
    },
    Exception {
        table: "vulndata.packages",
        change: "DELETE",
        columns: &[],
        reason: "the end of the results for old data",
    },
    Exception {
        table: "vulndata.vulnerability_sets",
        change: "INSERT",
        columns: &[],
        reason: "what Grype found for a package",
    },
    Exception {
        table: "vulndata.vulnerability_sets",
        change: "DELETE",
        columns: &[],
        reason: "the end of the results for old data",
    },
    Exception {
        table: "vulndata.results",
        change: "INSERT",
        columns: &[],
        reason: "the result of a package for one version of the data",
    },
    Exception {
        table: "vulndata.results",
        change: "DELETE",
        columns: &[],
        reason: "the end of the results for old data",
    },
    Exception {
        table: "vulndata.ended_releases",
        change: "INSERT",
        columns: &[],
        reason: "what the data says about a release",
    },
    Exception {
        table: "vulndata.ended_releases",
        change: "DELETE",
        columns: &[],
        reason: "the end of the results for old data",
    },
    Exception {
        table: "findings.lists",
        change: "INSERT",
        columns: &[],
        reason: "the Findings of an evaluation, which no person made",
    },
    Exception {
        table: "findings.lists",
        change: "DELETE",
        columns: &[],
        reason: "a list that nothing names any more",
    },
    Exception {
        table: "findings.findings",
        change: "INSERT",
        columns: &[],
        reason: "new Findings of an evaluation, whose change has a row of its own",
    },
    Exception {
        table: "findings.findings",
        change: "UPDATE",
        columns: &["packages", "list_id"],
        reason: "other packages, severities or fixes in an evaluation",
    },
    Exception {
        table: "findings.findings",
        change: "DELETE",
        columns: &[],
        reason: "the end of Findings in an evaluation, whose change has a row of its own",
    },
    Exception {
        table: "findings.changes",
        change: "INSERT",
        columns: &[],
        reason: "each change of a Finding by an evaluation. Nobody can change or delete it, so it has no other exception",
    },
    Exception {
        table: "findings.accepted_findings",
        change: "UPDATE",
        columns: &["ended_at", "returned_at", "returned_by"],
        reason: "the end of an acceptance in an evaluation, whose change has a row of its own. NOTE: the guard cannot see End now and Yes without an entry, so `ended_by_person.rs` and `moved.rs` plant an entry that fails",
    },
    Exception {
        table: "findings.evaluations",
        change: "INSERT",
        columns: &[],
        reason: "the first evaluation of a Machine",
    },
    Exception {
        table: "findings.evaluations",
        change: "UPDATE",
        columns: &[
            "data_version_id",
            "state",
            "is_release_ended",
            "finding_count",
            "no_data_count",
            "match_failed_count",
            "updates",
            "update_count",
            "system",
            "release",
            "restart",
        ],
        reason: "each further evaluation",
    },
    Exception {
        table: "findings.evaluations",
        change: "DELETE",
        columns: &[],
        reason: "a Machine whose record goes on without a report",
    },
];
