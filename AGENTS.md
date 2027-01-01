# AGENTS.md

Rules for every coding agent in this repository. `project-context.md` has the general rules,
`_bmad/custom/story-lifecycle.md` has the steps of a story, and `docs/agent-readiness.md` has the
reason for each check.

## Commands

| Command | Use |
| --- | --- |
| `mise install` | Install the pinned tools |
| `mise run check` | The project gate. It must pass before each handoff |
| `mise run check:<step>` | One step: `pins`, `workflows`, `structure`, `secrets`, `tasks`, `rust`, `web` |
| `mise run check:agent` | Lint and build the static Agent, also on macOS. Its tests run only on Linux. Not part of the gate |
| `mise run package:agent` | Build the `deb` and the `rpm` of the Agent for this architecture in `target/packages/`. Not part of the gate. Install them only in a container that you throw away |
| `mise run check:machines` | The tests on real virtual machines, one for each distribution. Only on x86-64, with Docker or Podman under the name `docker`. Not part of the gate or of CI |
| `mise run dev` | The dev loop: the Server on Okteto at `http://127.0.0.1:8082`, with each change of the Server and the interface |
| `mise run e2e` | The end-to-end tests of `web/e2e/` against the dev loop |
| `gh run view --log-failed` | Read a failed CI run |

- Run Cargo and npm with the pinned tools: `mise x -- cargo ...`. `npm run format` in `web/` repairs the format.
- `web/package.json` needs the scripts `lint`, `check`, `build` and `test:unit`.
- `npm run test:unit` runs Vitest and then the browser tests (`web/src/*.browser.ts`) on the files in `web/build/`: build first.
  The first run downloads Chromium for Playwright, about 100 MB.
- **The Agent runs only on Linux.** On macOS the step `rust` leaves out each crate whose name ends in
  `agent`, so give the Agent's crate such a name and no other crate. No Linux code in `protocol` or `server`.
- **Container tests run only in CI.** Start the name of a Rust test with `container_` when it needs
  PostgreSQL, Docker or a Linux distribution. Locally, say that these tests did not run.
- **Tests on virtual machines run only with `mise run check:machines`.** Start the name with `machine_`. Each one makes its own machine with QEMU in a
  container and throws it away. Add a name to run one: `mise run check:machines machine_rocky_linux`. The first run loads about 5 GB into
  `~/.cache/infra-machines`. A machine needs 2 GB of memory, and without `/dev/kvm` a test needs 4 to 25 minutes.
  RHEL runs only with `INFRA_RHEL_IMAGE=<path of the qcow2 file>`, because Red Hat gives it only to people with an account. Run them after a change of
  `agent/src/packages/`, `agent/src/facts/` or `deploy/agent/`.
- `container_sign_in` and `container_vulnerability_data` also run on this Mac with a PostgreSQL server that you can throw away:
  `INFRA_TEST_DATABASE_URL=postgres://<user>@<host>:<port>/<database> mise x -- cargo nextest run --workspace --exclude '*agent' --locked --profile containers -E 'binary(container_sign_in) + binary(container_vulnerability_data)'`.
  Each test makes its own database there. A test that fails keeps it.
- **No test loads Vulnerability Data from the internet.** `server/tests/pretend_source/` is the source, and `server/tests/pretend_data/` makes small data with a few real vulnerabilities. Its `make.py` copies them from the unpacked real data.
  A test with `Infra` gets a source that refuses the connection. The tests need the program of Grype from `mise install`, not the shim of mise.
- `server/tests/many_machines/` makes 1,000 Machines with real packages, always the same ones. For a measurement with all data, set `INFRA_TEST_REAL_DATA=<folder>` with
  `latest.json` and its file as `db.tar.zst`, and run `test(1000_machines)` with `--no-capture`. It also measures the Findings (`server/tests/findings/measured.rs`). It matches the data two times, the second time as new data. It needs 20 to 30 minutes, 1 GB of memory and 8 GB of disk.
- **CI during a story:** when a story changes the Agent or the database, you may push its current change as
  the bookmark `ci/story-<n>` (`jj git push --bookmark ci/story-<n>`) and read the result. Daniel permitted
  this exception to `jj-vcs.md` on 2026-12-24. The rules for `develop` and `main` do not change.

## Dev loop

- Keep `mise run dev` running while you write code, and look at each change there. Copy `mise.local.toml.example` to
  `mise.local.toml` one time. Use `mise run dev --deploy` after a change in `deploy/`.
- **The Agent never runs there.** Okteto gets only the Server and PostgreSQL.
- The Server does not start without a master key. `deploy/dev/stack.yaml` has one for test data. For a start on this Mac, set
  `INFRA_MASTER_KEY="$(openssl rand -base64 32)"` and keep it: another key does not fit the same database.
- **A checkout for development has no `deploy/.env`,** because the sync of the dev loop and each tool here can read it. Keep the master key of an
  install outside the checkout, and start with `docker compose --env-file <file> -f deploy/compose.yaml up --build`.
- The dev loop loads the real Vulnerability Data, 250 MB, into its own volume. The deployment for `e2e` has no source.
- The dev database keeps its data. A saved migration runs at once, so finish it before you save it: PostgreSQL refuses
  a migration that changes after it ran.
- Each `okteto` and `kubectl` command names its context and namespace. Never use the current context, because this Mac
  has contexts of other systems. Change only `infra-dev`.
- **The CI job `e2e` runs only after a push to `develop`,** on our own runners. A pull request and `ci/story-<n>` skip it.
  A story closes only when `e2e` passed for its commit on `develop`; skipped is not passed.

## Layout

- `api/openapi.yaml`: the API contract. Change it first, then run `npm run generate` in `web/`.
- `protocol/`: the five operations, the messages, limits and names of a join, of a session, of a request for work and of a renewal, and `read`, which reads each message; later also the Plan and its comparison. `report.rs` has the closed list of the fields of a report, and a test compares it. No network, file or
  database code. `modules.json` lists the crates that it may use.
- `server/`: the Rust server. `src/<module>/`, `migrations/<number>_<module>_<what>.sql`, and `tests/` for
  tests of the whole program. `src/main/` has the settings, the database lock and River, which are a part of `main.rs`. `access` has the local account, sessions and permissions. `httpapi` has the routes, the access list and `GET /machines`, which joins the answers of `machines` and `findings`.
- `server/src/secrets/`: the master key and the only encryption. It has no table. A new kind of secret needs its own `Purpose`.
- `server/src/machines/`: the certificate authority of the Server, which `main.rs` opens before the listeners, the certificates that it signs, the proofs to join, the join and the list. `agents.rs` has the check of an identity and the renewal, `sessions.rs` the session of each start of an Agent, the numbers of its requests and the conflict of two Agents with one identity, `ended.rs` the end of an Agent and of a Machine, `replacement.rs` the hardware ID of a join, the question if a new Machine is an older one, and the change of both Machines for the answers, `client_certificate.rs` what a certificate says and when it ends.
  `presence.rs` records when the Server ran, and the SQL function `machines.time_with_server` leaves its absences out, for `list.rs`, which decides which Machines do not report, and for `reporting.rs`: since when a Machine reports without a gap, what a report proves about a fix, why nothing confirms one now, and the locks of one Machine (`hold`) and of several in the order of their IDs (`hold_all`). Only `inventory::save` sets the last report, with `machines::record_report`.
- `server/src/agentapi/`: the Agent port with its own TLS. One function there, `respond`, decides about each request, and `work.rs` has the answers to an Agent that joined. `client_check.rs` checks the client certificate in the handshake and permits one that ended, `places.rs` has the limits.
- `server/src/inventory/`: the last good report of each Machine: when the next one is due, `save`, which takes the newer one by its session and its number and never by a clock, `move_report` to the record that goes on, and the answer for its page. `evaluated.rs` keeps the last evaluated Inventory of each Machine, because a new report takes the place of the one before: only an evaluation writes it, after it took the row of the Machine. `software.rs` gives each package with its gap and its offered version, and which of them are for a match. `package_lists.rs` says when the package lists were published. `systems.rs` is the only place that decides which systems Infra supports and which release each one has, and `assessed.rs` which packages Infra will not assess. `kernels.rs` is the only place that decides which installed kernels count and if the old one still runs. `restart.rs` is the only place that decides what must restart so that no process uses an old version, and `old_versions.rs` gives each package its old versions in use, also of a package that somebody removed.
- `server/src/actions/`: the commands that change a Machine in several modules, in one transaction: Remove, and Yes to the question if a new Machine is an older one. It takes its rows in the order of a report: the Inventory, the Machine, the identity. Then `findings::close` closes the Findings of the Machine that ended, and `findings::end_for_new_agent` ends the accepted risks of the record that goes on.
- `server/src/outbound/`: the only module that sends requests. It checks each address after the name lookup and after each redirect, and `addresses.rs` has the forbidden ones.
- `server/src/vulndata/`: the Vulnerability Data. `check.rs` has one check of the source and its loop, `listing.rs` what the source says, `versions.rs` the rows, the files and `activate`, the only way to active data, and `answer.rs` the answer for Settings.
  `grype.rs` has the four uses of Grype, and `program.rs` is the only way to start it: `infra-server run-limited` limits its own memory and then becomes Grype.
  `matching.rs` has `match_packages`: the line of all jobs for the 2 places, the parts and their halves. `package.rs` has the release of a package, the check of each text, its key and its entry in the input, with `package/kernel.rs` for the source of a kernel and which package brings one,
  `found.rs` the template and the reader of the answer, `results.rs` the rows, `assessment.rs` the results of one Machine for an evaluation, with the mark of an ended release, and `vendor.rs` whose word a severity is for each system. `description.rs` has the description of one CVE for a person: one run at a time beside the matches, and the answers in memory. No other code compares versions, and a saved result never changes.
- `server/src/findings/`: the Findings of each Machine. `jobs.rs` has the two River jobs: `inventory::ReportSaved` matches and evaluates one Machine, and `vulndata::DataActivated` removes the old results and starts this for each Machine. `turns.rs` keeps it to one at a time for each Machine.
  `finding.rs` says what a Finding is and `state.rs` its five states. `evaluate.rs` has the one pure function that makes the Findings, `ended.rs` what fixes and confirms one, how new data closes it, and how it comes back, `fix.rs` the six words of a fix and what each update closes, `silent.rs` the Findings of a package without an answer, `restarts.rs` the Findings that only an old version in use has, and `kernels.rs` which kernel can have an open Finding. The fix `installed` and the state `restart_needed` always go together, and an ended Finding has no fix in an answer. An evaluation takes the row of its Machine first, so none writes after a removal. An evaluation has one or two steps, each with one new input: first new data with the last evaluated Inventory, and then the report. `steps.rs` decides which steps run and with which Inventory. `News` says which one it is, and only a report that no evaluation used before has a proof of a fix. `changed.rs` has the groups of the changes, also of another fix, severity or exploited mark. `saved.rs` saves both steps in one transaction, `closing.rs` closes the Findings at the end of a Machine, `written.rs` writes the rows and the changes of both, `rows.rs` has the form of the rows, and `lists.rs` the lists that many Machines share. Nobody can change a row of `findings.changes`.
  `accept.rs` accepts the risk of one CVE on some Machines, and `accepted.rs` is the only place that says which acceptance counts, with the view `findings.accepted_now`, which each read uses. `returned.rs` is the same for the Findings that are back, with the view `findings.returned_now`: no Finding is in both, and it has at most one row without `ended_at`. `acceptance_ends.rs` has each end: in an evaluation with the Finding or because it got worse, End now by a person, and the new Agent of a record. The end date needs no job. `longest_acceptance.rs` has the longest time with its two operations, and decides which days are permitted. No acceptance changes a state, a date or `findings.changes`.
  `answer.rs` has the operations, `forms.rs` the forms of their answers, `update_forms.rs` the ones of the offered updates, `confirmation.rs` what a fixed Finding waits for, `groups.rs` the groups, the collapsed rows and the pages, and `assessments.rs` what the list of the Machines says about each one, with its restart.
  The page about all Machines: `filter.rs` reads the parameters, `moment.rs` reads the rows of all Machines at one moment, only with the states or the CVE of the question, and `short_lists.rs` keeps the shared lists in memory for an hour after their last use. `overview.rs` has the pure function from them to the vulnerabilities, to the ones that the list leaves out because of an accepted risk, and to the numbers of each Machine,
  with `machine_set.rs` for one bit for each Machine. `overview/numbers.rs` has the numbers of each Machine and of each severity. `browse.rs` makes the groups, the rows and the pages, `browse_answer.rs` and `browse_forms.rs` the two answers, `summary.rs` the one for Home, which takes each number from the functions of the lists, and `vulnerability.rs` the detail of one CVE.
  `affected.rs` has the Machines of one CVE with their states, versions and offers, and `recorded.rs` its saved changes, for the tabs of a CVE.
  The sender puts a job into its own transaction with the client that only inserts. River has its own schema `river` and its own migrations: `src/main/jobs.rs`.
- `server/src/history/`: the entries of the History, the limit of refusals and the list. `history::record` is the only function that writes an entry, and for an accepted risk one for each Machine.
- `agent/`: the program on each Machine, which runs as root. `join.rs` and `run.rs` are its two commands: `run/session.rs` has the session of one start and the number of each request, `link/` is the connection and the check of the
  Server, `identity.rs` the file with the key, `service.rs` the start of the systemd service. `facts/` and `packages/` (`apt`, `rpm` with `dnf` and `version_lock`, `snap`) read the Machine for a report. `facts/kernel.rs` reads the kernel of the next start and the version that the running one says about itself. `facts/used_files.rs` finds the replaced and removed files that a process still runs, and `packages/old_versions.rs` their packages (`owners.rs`, or for a removed package only the log) and their versions from the log of the package system (`logs.rs`). Both folders work with a pure function for each text, and `program.rs` is the only way in which they start a program. `pretend_server.rs` is a Server with real TLS for its unit tests.
- `web/`: the SvelteKit interface. The server sends the static files of `web/build/`.
  `src/app.css` has the design tokens, `src/lib/text.ts` all UI text with `report-words.ts` for the gaps of a report, `data-words.ts` for the Vulnerability Data and `finding-words.ts` for the Findings and the updates, `state-words.ts` for the five states with their icons, `restart-words.ts` for what must restart and `vulnerability-words.ts` for one CVE, `home-words.ts` for Home, `risk-words.ts` for an accepted risk, its end and its longest time, `src/lib/shell/` the layout, the sign-in page and `Confirmation.svelte` for each confirmation in place, `StaleText.svelte` for words about old data, `TroubleText.svelte` for a problem that a person must solve, `QuestionText.svelte` for a question, `Severity.svelte`, `ExploitedText.svelte` (`ExploitedPill.svelte` in a detail) and `StatusChip.svelte` for a Finding, `RiskText.svelte` for its accepted risk, `Tabs.svelte` for the tabs of a detail and `SpokenWords.svelte` for words only for a screen reader, `DataLine.svelte` for missing or old Vulnerability Data, `Pager.svelte` for the pages of a list, `src/lib/attention.svelte.ts` the number for the badge of the page Findings, `src/lib/machines.svelte.ts` the one list of Machines for the badge and the page Machines, `src/lib/api/` the client with the checks of each answer, `risks.ts` there with the calls for accepted risks and `finding-summary.ts` with the one for Home, and `src/lib/ui/` the shadcn components.
  `src/routes/(home)/` is Home, and `src/routes/+page.svelte` only shows its `Home.svelte`: `summary.ts` has its sentence and what it knows, `links.ts` the address behind each number and the choice in `/?cve=` or `/?machine=`, `home-lists.svelte.ts` the open rows and the newest numbers, and `HomeList.svelte` the list column. The detail is the frame and the Overview of the other two pages, so a change there is a change of Home too. Home counts nothing itself: a new number needs the function of its list. For its browser tests, `web/src/pretend-home.ts` plants the same Machines in all answers.
  `src/routes/machines/rows.ts` has the five groups with their conditions, the filter and what changed in an open list, `MachineList.svelte` shows them, and `open-machine.svelte.ts` is what the page of a Machine and the list tell each other. `[id]/MachineFrame.svelte` has what is above each tab of a Machine: the menu, its trouble, what is not assessed, and the tabs. `[id]/findings/` and `[id]/updates/` are two of the tabs. `machine-answer.svelte.ts` asks for both of them, and `ManyFindings.svelte` is the row that opens pages. `findings/choice.ts` has the choice between the Findings of now and the ended ones, and the accepted ones, whose word in the address is not the one of the filter. `[id]/MachineMenu.svelte` has Revoke and Remove, `[id]/Conflict.svelte` the words about two Agents with one identity, and `[id]/Replacement.svelte` the question if a new Machine is an older one, with both answers. A row has its place from the list that the person opened, and its text from the newest one.
  `src/routes/findings/` is the page about all Machines: `filter.ts` has the address and the question for it, `findings-list.svelte.ts` the open list and its newest numbers, `VulnerabilityList.svelte` and `MachineList.svelte` the two lists, `ManyVulnerabilities.svelte` the row that opens pages, `AcceptedLine.svelte` the number of the accepted ones below a list, and `[id]/VulnerabilityFrame.svelte` what is above each tab of a CVE. `[id]/Overview.svelte`, `[id]/machines/` and `[id]/history/` are its tabs, and `vulnerability-answer.svelte.ts` asks for them.
  `[id]/accept/` is the form "Accept the risk", a tab that is there only while it is open: `answers.ts` says which answer is missing, `Accept.svelte` keeps the Machines of the first answer and asks the Server for the last day. `[id]/Acceptances.svelte` has the decisions on the Overview with End now. After both, `OpenVulnerability.onchanged` makes the list and the badge ask again at once. `src/routes/settings/actions/` is the panel with the longest time.
  `[id]/machines/table.ts` has the order of the table, which only a person changes. The first one has the open Machines first, also beside the Overview.
  For its browser tests, `web/src/all-findings.ts` is the pretend Server, `listed-findings.ts` makes its rows, `one-vulnerability.ts` the answers for the tabs of a CVE, `pretend-acceptance.ts` accepts a risk and ends it, and `pretend-risk-settings.ts` has its longest time.
- `okteto.yaml` and `deploy/dev/`: the dev loop and the deployment for the end-to-end tests, never for an install.
- `deploy/`: the Dockerfile, the Compose file, and in `agent/` the packages of the Agent with its service and their two scripts. `README.md` says how to start Infra and lists the settings.
- Planned: `talos-reader/`, and charts in `deploy/`.

## Agent safety

- **Never install or start the Agent on this Mac or on a host with live systems.** A test that installs
  packages, restarts services, reboots or runs a script uses only a throwaway container or virtual machine.
- The Agent has exactly five operations: `report`, `update`, `reboot`, `run_script` and `upgrade_agent`.
- Every operation except `report` goes through `policy`, then `journal`, then `executor`.
- The Agent sends only observations. The Server decides.

## Code rules

- Follow `_bmad/custom/locality-of-behaviour.md`: code that changes together stays together. One folder in `server/src/` for each module, with its
  handlers, logic, SQL and tests. No `utils/`, `helpers/` or `common/`.
- A module calls only the modules that `mise-tasks/check/modules.json` permits. That file copies the
  dependency diagram of the architecture. Change the architecture first, with Daniel's agreement.
- A module reads and writes only its own database schema, and SQL always names the schema. No `search_path`,
  and no table alias with the name of another module.
- **A new API operation** needs `x-access` in `api/openapi.yaml` and the same row in `OPERATIONS` in
  `server/src/httpapi/operations.rs`. Without the row, the Server answers `not_found` to everybody. A test compares the two.
- **A change gets its History entry in the same transaction:** call `history::record` with the open transaction, after the change.
  Two checks fail without it. (1) An operation that is not a `GET` needs `x-history` in `api/openapi.yaml` and the same action in `OPERATIONS`.
  (2) `server/tests/running_infra/guard.rs` watches each table in each `container_` test with `Infra`, and names the table and the change.
  A new action or person also goes in the contract, `history::Action` or `history::Person`, the check of the table (a new migration), `text.ts` and `web/src/lib/api/history-checks.ts`.
- **An operation that shows Machines** has `limited_to_machines: true` in the contract and in `OPERATIONS`. Its handler takes `Extension<Scope>`,
  which only `access::Session` makes. A change of one Machine gives `Outcome::DoneToMachine`, because nobody can add the Machine to an entry later.
- A table for data that is no change by a person, for example the reports of an Agent, needs a named exception with its reason in `EXCEPTIONS` of `guard.rs`.
- A refusal (401, 403 or 429) of a change gets its entry from the layer in `httpapi/refused.rs`. Give a new error its code with `history::Reason` in the `into_response` of its error enum, or the entry says `unknown`.
- A `GET` writes nothing to the database, because another site can start it.
- A result that must go the other way is a River job, not a call.
- `main.rs` does all the wiring. No global state. `anyhow` only in `main.rs`; each module has one
  error enum.
- No `unwrap`, `expect` or `unsafe` outside tests. No skipped or ignored tests.
- Add a shadcn component in `web/` with `mise x -- npx shadcn-svelte add <name>`. Then change its classes to our tokens,
  because the default colours, sizes and shadows of Tailwind are off. Remove the parts that nothing uses.
- UI colours only through the roles in `app.css`. A new type size also goes in `web/src/lib/cn.ts`.
  A component with `tv` needs `{ twMerge: false }`, as in `button.svelte`, or it loses its type size.
- Generated code goes in a folder with the name `generated/`. Never edit it by hand.
- Pin every version exactly: tools, crates, npm packages, images by digest, actions by commit.
- Never write a token, secret, script text or script output to a log.
- Each source file opens with one comment line that says what it is for. Keep it below 300 lines; the gate warns above
  300 and refuses more than 500. Split at a natural boundary, never into `part2` or `misc`.

## Limits

- Use jj, never git (`_bmad/custom/jj-vcs.md`).
- Never switch off or weaken a check to finish. If a check is wrong, tell Daniel, or ask for Vera.
- This repository is public. `_bmad-output/` holds the plans and stays private: never copy text from
  it that describes an attack or a customer.
