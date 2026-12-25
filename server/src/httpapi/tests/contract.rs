//! `api/openapi.yaml` declares the access of each operation. No test here needs a database.

#[path = "../../../tests/contract/mod.rs"]
mod openapi;

use openapi::Access;

const DECLARED: &str = "      x-access:\n        permission: manage_machines\n        limited_to_machines: false\n        recent_sign_in: true\n";

/// A contract with one operation, whose `x-access` is the text of `access`.
fn planted(access: &str) -> String {
    let answers =
        "responses:\n        \"403\":\n          description: \"`forbidden`: no permission.\"";
    format!("paths:\n  /api/v1/machines:\n    post:\n{access}      {answers}\n")
}

fn access(permission: &str, recent_sign_in: bool) -> Access {
    Access {
        permission: permission.to_owned(),
        limited_to_machines: false,
        recent_sign_in,
    }
}

#[test]
fn each_operation_declares_its_access() {
    let operations = openapi::read(&openapi::file().unwrap()).unwrap();
    let declared: Vec<_> = operations
        .iter()
        .map(|operation| (&*operation.method, &*operation.path, &operation.access))
        .collect();
    for (method, path, permission) in [
        ("GET", "/api/v1/sign-in-methods", "public"),
        ("POST", "/api/v1/sessions", "public"),
        ("GET", "/api/v1/sessions/current", "signed_in"),
        ("DELETE", "/api/v1/sessions/current", "signed_in"),
    ] {
        let expected = (method, path, &access(permission, false));
        assert!(declared.contains(&expected), "{expected:?} in {declared:?}");
    }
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
    let open = with("manage_machines", "public").replace("in: true", "in: false");
    let open = openapi::read(&planted(&open)).unwrap();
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
            with("machines: false", "machines: true"),
            "cannot enforce limited_to_machines",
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
        openapi::read("paths: {}").unwrap_err(),
        "the contract has no operations"
    );
}
