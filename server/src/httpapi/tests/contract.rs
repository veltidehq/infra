//! `api/openapi.yaml` declares the access of each operation and the action of each change. No test here needs a database.

#[path = "../../../tests/contract/mod.rs"]
pub mod openapi;

use openapi::Access;
use serde_json::json;

use super::super::operations::{self, OPERATIONS};
use crate::history::{Action, Person};

const DECLARED: &str = "      x-access:\n        permission: manage_machines\n        limited_to_machines: false\n        recent_sign_in: true\n";

const SECURITY: &str = "security:\n  - session: []\n";

const ACTIONS: &str =
    "components:\n  schemas:\n    HistoryAction:\n      enum: [sign_in, sign_out, password_set]\n";

const RECORDED: &str = "      x-history: sign_in\n";

const PROOFS: &str = "/api/v1/join-proofs";
const PROOF: &str = "/api/v1/join-proofs/{id}";
const MACHINES: &str = "/api/v1/machines";
const INVENTORY: &str = "/api/v1/machines/{id}/inventory";
const FINDINGS: &str = "/api/v1/machines/{id}/findings";
const FINDINGS_PAGE: &str = "/api/v1/machines/{id}/findings/page";
const UPDATES: &str = "/api/v1/machines/{id}/updates";
const UPDATE_PAGE: &str = "/api/v1/machines/{id}/updates/findings";
const BY_VULNERABILITY: &str = "/api/v1/findings/by-vulnerability";
const BY_MACHINE: &str = "/api/v1/findings/by-machine";
const VULNERABILITY: &str = "/api/v1/vulnerabilities/{id}";
const DESCRIPTION: &str = "/api/v1/vulnerabilities/{id}/description";
const AFFECTED: &str = "/api/v1/vulnerabilities/{id}/machines";
const CHANGES: &str = "/api/v1/vulnerabilities/{id}/changes";
const ACCEPTANCES: &str = "/api/v1/vulnerabilities/{id}/acceptances";
const ACCEPTANCE: &str = "/api/v1/vulnerabilities/{id}/acceptances/{acceptance}";
const RISK_SETTINGS: &str = "/api/v1/settings/accepted-risks";
const MACHINE: &str = "/api/v1/machines/{id}";
const IDENTITY: &str = "/api/v1/machines/{id}/identity";
const REPLACEMENT: &str = "/api/v1/machines/{id}/replacement";

/// A contract with one operation, whose `x-access` is the text of `access`.
fn planted(access: &str) -> String {
    planted_change(access, RECORDED)
}

/// A contract with one change, whose `x-history` is the text of `history`.
fn planted_change(access: &str, history: &str) -> String {
    let answers =
        "responses:\n        \"403\":\n          description: \"`forbidden`: no permission.\"";
    let change = format!("  /api/v1/machines:\n    post:\n{access}{history}      {answers}\n");
    format!("{SECURITY}{ACTIONS}paths:\n{change}")
}

fn access(permission: &str, recent_sign_in: bool) -> Access {
    Access {
        permission: permission.to_owned(),
        limited_to_machines: false,
        recent_sign_in,
    }
}

/// The same access, only for the Machines of the person (AD-17).
fn limited(access: Access) -> Access {
    Access {
        limited_to_machines: true,
        ..access
    }
}

#[test]
fn each_operation_declares_its_access() {
    let operations = openapi::read(&openapi::file().unwrap()).unwrap();
    let declared: Vec<_> = operations
        .iter()
        .map(|operation| (&*operation.method, &*operation.path, &operation.access))
        .collect();
    // A change of a proof needs the password entry of the last 15 minutes. The list needs the permission only.
    for (method, path, permission, recent_sign_in) in [
        ("GET", "/api/v1/sign-in-methods", "public", false),
        ("POST", "/api/v1/sessions", "public", false),
        ("GET", "/api/v1/sessions/current", "signed_in", false),
        ("DELETE", "/api/v1/sessions/current", "signed_in", false),
        ("GET", "/api/v1/history-entries", "view", false),
        // Public data, which says nothing about a Machine.
        ("GET", DESCRIPTION, "view", false),
        // The form to accept a risk needs the limit, and only an Administrator changes it.
        ("GET", RISK_SETTINGS, "view", false),
        ("PUT", RISK_SETTINGS, "manage_settings", false),
        ("GET", PROOFS, "manage_machines", false),
        ("POST", PROOFS, "manage_machines", true),
        ("DELETE", PROOF, "manage_machines", true),
    ] {
        let expected = (method, path, &access(permission, recent_sign_in));
        assert!(declared.contains(&expected), "{expected:?} in {declared:?}");
    }
    for path in [
        MACHINES,
        INVENTORY,
        FINDINGS,
        FINDINGS_PAGE,
        UPDATES,
        UPDATE_PAGE,
        BY_VULNERABILITY,
        BY_MACHINE,
        VULNERABILITY,
        AFFECTED,
        CHANGES,
    ] {
        let expected = ("GET", path, &limited(access("view", false)));
        assert!(declared.contains(&expected), "{expected:?} in {declared:?}");
    }
    // A stolen key must end at once, so neither of the two needs a recent sign-in.
    for path in [MACHINE, IDENTITY] {
        let expected = ("DELETE", path, &limited(access("manage_machines", false)));
        assert!(declared.contains(&expected), "{expected:?} in {declared:?}");
    }
    for (method, path) in [("POST", ACCEPTANCES), ("DELETE", ACCEPTANCE)] {
        let expected = (method, path, &limited(access("accept_risk", false)));
        assert!(declared.contains(&expected), "{expected:?} in {declared:?}");
    }
    // Both answers to "Is this the new web-09?".
    for method in ["POST", "DELETE"] {
        let access = &limited(access("manage_machines", false));
        let expected = (method, REPLACEMENT, access);
        assert!(declared.contains(&expected), "{expected:?} in {declared:?}");
    }
}

#[test]
fn each_change_declares_its_action() {
    let contract = openapi::file().unwrap();
    let operations = openapi::read(&contract).unwrap();
    let declared: Vec<_> = operations
        .iter()
        .map(|one| (&*one.method, &*one.path, one.history.as_deref()))
        .collect();
    for expected in [
        ("GET", "/api/v1/sign-in-methods", None),
        ("POST", "/api/v1/sessions", Some("sign_in")),
        ("GET", "/api/v1/sessions/current", None),
        ("DELETE", "/api/v1/sessions/current", Some("sign_out")),
        ("GET", "/api/v1/history-entries", None),
        ("GET", PROOFS, None),
        ("POST", PROOFS, Some("join_proof_created")),
        ("DELETE", PROOF, Some("join_proof_withdrawn")),
        ("GET", MACHINES, None),
        ("GET", INVENTORY, None),
        ("GET", FINDINGS, None),
        ("GET", FINDINGS_PAGE, None),
        ("GET", UPDATES, None),
        ("GET", UPDATE_PAGE, None),
        ("GET", BY_VULNERABILITY, None),
        ("GET", BY_MACHINE, None),
        ("GET", VULNERABILITY, None),
        ("GET", DESCRIPTION, None),
        ("GET", AFFECTED, None),
        ("GET", CHANGES, None),
        ("DELETE", IDENTITY, Some("agent_revoked")),
        ("DELETE", MACHINE, Some("machine_removed")),
        ("POST", REPLACEMENT, Some("record_continued")),
        ("DELETE", REPLACEMENT, Some("replacement_declined")),
        ("POST", ACCEPTANCES, Some("risk_accepted")),
        ("DELETE", ACCEPTANCE, Some("risk_ended")),
        ("GET", RISK_SETTINGS, None),
        ("PUT", RISK_SETTINGS, Some("acceptance_limit_changed")),
    ] {
        assert!(declared.contains(&expected), "{expected:?} in {declared:?}");
    }
    // The command on the host sets the password, the first start makes the identity, an Agent joins at its own port, and the
    // Server itself finds a conflict there. So no operation has these four.
    let actions = openapi::history_actions(&contract).unwrap();
    let expected = [
        "sign_in",
        "sign_out",
        "password_set",
        "join_proof_created",
        "join_proof_withdrawn",
        "server_identity_created",
        "machine_joined",
        "agent_revoked",
        "machine_removed",
        "identity_conflict",
        "record_continued",
        "replacement_declined",
        "risk_accepted",
        "risk_ended",
        "acceptance_limit_changed",
    ];
    assert_eq!(actions, expected);
    // `infra` is the Server itself, which makes its identity and finds a conflict with nobody there. `agent` is the Agent of a Machine.
    let persons = openapi::history_persons(&contract).unwrap();
    let expected = [
        "local_account",
        "host_command",
        "not_signed_in",
        "infra",
        "agent",
    ];
    assert_eq!(persons, expected);
}

#[test]
fn a_change_without_an_action_fails_the_same_check() {
    let action = |action: &str| format!("      x-history: {action}\n");
    for known in ["sign_in", "sign_out", "password_set"] {
        let read = openapi::read(&planted_change(DECLARED, &action(known))).unwrap();
        assert_eq!(read[0].history.as_deref(), Some(known));
    }
    let wrong = [
        (String::new(), "no x-history"),
        (action("machine_added"), "unknown action machine_added"),
        (action("Sign in"), "unknown action Sign in"),
        // No word says "this change needs no entry".
        (action("none"), "unknown action none"),
        (action("[sign_in, sign_out]"), "x-history is not one word"),
        (action("true"), "x-history is not one word"),
        (action(""), "x-history is not one word"),
    ];
    for (history, expected) in wrong {
        let problem = openapi::read(&planted_change(DECLARED, &history)).unwrap_err();
        let names_both =
            problem.starts_with("POST /api/v1/machines: ") && problem.contains(expected);
        assert!(names_both, "{expected}: {problem}");
    }

    // A read changes nothing, so an action there is a mistake.
    let as_read = |contract: String| contract.replace("    post:", "    get:");
    let read = openapi::read(&as_read(planted_change(DECLARED, ""))).unwrap();
    assert_eq!((&*read[0].method, &read[0].history), ("GET", &None));
    let problem = openapi::read(&as_read(planted(DECLARED))).unwrap_err();
    assert_eq!(problem, "GET /api/v1/machines: a GET has no x-history");

    let without_list = planted(DECLARED).replace(ACTIONS, "");
    let problem = openapi::read(&without_list).unwrap_err();
    let expected = "POST /api/v1/machines: the contract has no HistoryAction";
    assert_eq!(problem, expected);
    // The check reads each operation, not only the first one.
    let later = format!("  /api/v1/later:\n    delete:\n{DECLARED}      responses: {{}}\n");
    let problem = openapi::read(&(planted(DECLARED) + &later)).unwrap_err();
    assert_eq!(problem, "DELETE /api/v1/later: no x-history");
}

#[test]
fn the_server_enforces_what_the_contract_declares() {
    let word = |permission| json!(permission).as_str().unwrap().to_owned();
    let mut enforced: Vec<_> = OPERATIONS
        .iter()
        .map(|row| {
            let access = match row.access {
                operations::Access::Public => access("public", false),
                operations::Access::SignedIn {
                    permission,
                    limited_to_machines,
                    needs_recent_sign_in,
                } => Access {
                    permission: permission.map_or_else(|| "signed_in".to_owned(), word),
                    limited_to_machines,
                    recent_sign_in: needs_recent_sign_in,
                },
            };
            let action = row.action().map(|action| action.name().to_owned());
            let address = (row.path.to_owned(), row.method().to_string());
            (address, access, action)
        })
        .collect();
    let mut declared = Vec::new();
    for operation in openapi::read(&openapi::file().unwrap()).unwrap() {
        // Each refusal is also an answer of the operation, so a reader of the contract sees it.
        let access = &operation.access;
        let is_sign_in = (&*operation.method, &*operation.path) == ("POST", "/api/v1/sessions");
        let is_list = operation.path == "/api/v1/history-entries";
        let is_create = (&*operation.method, &*operation.path) == ("POST", PROOFS);
        let is_withdraw = operation.path == PROOF;
        let is_about_one =
            operation.path.starts_with(MACHINE) || operation.path.starts_with(VULNERABILITY);
        let pages = [
            FINDINGS_PAGE,
            UPDATE_PAGE,
            BY_VULNERABILITY,
            BY_MACHINE,
            CHANGES,
        ];
        let is_page = pages.contains(&&*operation.path);
        let is_acceptance = operation.path == ACCEPTANCES;
        let is_new_limit = (&*operation.method, &*operation.path) == ("PUT", RISK_SETTINGS);
        let is_yes = (&*operation.method, &*operation.path) == ("POST", REPLACEMENT);
        let needs_permission = openapi::PERMISSIONS.contains(&&*access.permission);
        for (is_possible, status, code) in [
            (true, 503, "not_ready"),
            (access.permission != "public", 401, "signed_out"),
            (needs_permission, 403, "forbidden"),
            (access.recent_sign_in, 403, "sign_in_too_old"),
            (operation.method != "GET", 403, "wrong_origin"),
            (is_sign_in || is_list, 400, "invalid_request"),
            (is_create || is_withdraw, 400, "invalid_request"),
            (is_create || is_acceptance, 400, "end_not_permitted"),
            (is_acceptance || is_new_limit, 400, "invalid_request"),
            (is_withdraw || is_about_one, 404, "not_found"),
            (is_yes || is_page, 400, "invalid_request"),
            (is_yes, 409, "replacement_not_open"),
            (is_sign_in, 401, "sign_in_refused"),
            (is_sign_in, 429, "too_many_attempts"),
        ] {
            let is_named = !is_possible || operation.declares(status, code);
            assert!(is_named, "{} {}: {code}", operation.method, operation.path);
        }
        let address = (operation.path, operation.method);
        declared.push((address, operation.access, operation.history));
    }
    enforced.sort_by_key(|(address, ..)| address.clone());
    declared.sort_by_key(|(address, ..)| address.clone());
    assert_eq!(enforced, declared, "OPERATIONS, then api/openapi.yaml");
}

#[test]
fn a_wrong_declaration_fails_the_same_check() {
    let good = openapi::read(&planted(DECLARED)).unwrap();
    let [operation] = &good[..] else {
        panic!("not one operation: {good:?}");
    };
    assert_eq!(
        (&*operation.method, &*operation.path),
        ("POST", "/api/v1/machines")
    );
    assert_eq!(operation.access, access("manage_machines", true));
    assert!(operation.declares(403, "forbidden"));
    assert!(!operation.declares(403, "wrong_origin"));
    assert!(!operation.declares(404, "forbidden"));

    let with = |from: &str, to: &str| DECLARED.replace(from, to);
    for permission in openapi::PERMISSIONS {
        let declared = with("manage_machines", permission);
        let read = openapi::read(&planted(&declared)).unwrap();
        assert_eq!(read[0].access, access(permission, true));
    }
    let only_own = openapi::read(&planted(&with("machines: false", "machines: true"))).unwrap();
    let expected = limited(access("manage_machines", true));
    assert_eq!(only_own[0].access, expected);
    let no_session = "      security: []\n";
    let public = with("manage_machines", "public").replace("in: true", "in: false");
    let open = openapi::read(&planted(&(public.clone() + no_session))).unwrap();
    assert_eq!(open[0].access, access("public", false));
    let signed_in = openapi::read(&planted(&with("manage_machines", "signed_in"))).unwrap();
    assert_eq!(signed_in[0].access, access("signed_in", true));

    let without = |line: &str| DECLARED.replace(&format!("        {line}\n"), "");
    let wrong = [
        (String::new(), "no x-access"),
        (without("permission: manage_machines"), "no permission"),
        (
            without("limited_to_machines: false"),
            "no limited_to_machines",
        ),
        (without("recent_sign_in: true"), "no recent_sign_in"),
        (
            with("manage_machines", "manage_everything"),
            "unknown permission manage_everything",
        ),
        (
            with("manage_machines", "Manage Machines"),
            "unknown permission Manage Machines",
        ),
        (with("manage_machines", "12"), "permission is not a word"),
        (
            public.replace("machines: false", "machines: true") + no_session,
            "nobody whose Machines limit it",
        ),
        (
            with("machines: false", "machines: none"),
            "limited_to_machines is not true or false",
        ),
        (
            with("in: true", "in: \"true\""),
            "recent_sign_in is not true or false",
        ),
        (
            with("manage_machines", "public"),
            "nobody with a recent sign-in",
        ),
        (with("recent_sign_in:", "recent:"), "unknown field recent"),
        (public, "a public operation needs `security: []`"),
        (
            DECLARED.to_owned() + no_session,
            "`security: []` is only for a public operation",
        ),
        (
            DECLARED.to_owned() + "      security:\n        - {}\n",
            "an operation can only have `security: []`",
        ),
    ];
    for (declared, expected) in wrong {
        assert_ne!(declared, DECLARED, "{expected}");
        let problem = openapi::read(&planted(&declared)).unwrap_err();
        let names_both =
            problem.starts_with("POST /api/v1/machines: ") && problem.contains(expected);
        assert!(names_both, "{expected}: {problem}");
    }
    // The check reads each operation, not only the first one.
    let later = "  /api/v1/later:\n    get:\n      responses: {}\n";
    let problem = openapi::read(&(planted(DECLARED) + later)).unwrap_err();
    assert_eq!(problem, "GET /api/v1/later: no x-access");
    assert_eq!(
        openapi::read(&format!("{SECURITY}paths: {{}}")).unwrap_err(),
        "the contract has no operations"
    );
    // `{}` beside the session, or in its place, says that a request without a session is good too.
    for security in [
        "",
        "security:\n  - {}\n",
        "security:\n  - session: []\n  - {}\n",
    ] {
        let open = planted(DECLARED).replace(SECURITY, security);
        let problem = openapi::read(&open).unwrap_err();
        assert_eq!(
            problem,
            "the contract does not ask for a session by default"
        );
    }
}

/// A wrong word in the list of the reader would show only at the first operation that uses it.
#[test]
fn the_reader_and_the_server_name_the_same_permissions() {
    let of_the_server = crate::access::Role::Administrator.permissions();
    assert_eq!(json!(of_the_server), json!(openapi::PERMISSIONS));
}

/// The database refuses a word that only the Server knows, and the interface has no words for it.
#[test]
fn the_contract_and_the_server_name_the_same_actions_and_persons() {
    let file = openapi::file().unwrap();
    let declared = openapi::history_actions(&file).unwrap();
    assert_eq!(Action::ALL.map(Action::name).to_vec(), declared);
    let declared = openapi::history_persons(&file).unwrap();
    assert_eq!(Person::ALL.map(Person::name).to_vec(), declared);
}
