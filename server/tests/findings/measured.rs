//! How much space the Findings of 1,000 Machines need, how long their evaluation and new data take, and how fast the answers are.

use std::time::{Duration, Instant};

use sqlx::Executor;
use uuid::Uuid;

use super::ended_by_person::ENDED_ENTRIES;
use crate::TestResult;
use crate::pretend_data::Data;
use crate::vulnerability_data::Site;

const COUNTS: &str = "SELECT format('%s Findings in %s rows with %s lists, %s changes',
    (SELECT sum(finding_count) FROM findings.evaluations), (SELECT count(*) FROM findings.findings),
    (SELECT count(*) FROM findings.lists), (SELECT count(*) FROM findings.changes))";
const EVALUATED: &str = "SELECT count(*) FROM findings.evaluations WHERE state = 'assessed'";
/// Another text after each write, also when the new row has the same content.
const ROWS: &str = "SELECT md5(string_agg(one.place, ' ' ORDER BY one.place)) FROM (
    SELECT concat(ctid, xmin) AS place FROM findings.findings
    UNION ALL SELECT concat('l', ctid, xmin) FROM findings.lists
    UNION ALL SELECT concat('c', ctid, xmin) FROM findings.changes
    UNION ALL SELECT concat('e', ctid, xmin) FROM findings.evaluations) AS one";
/// In a source package that no Machine has.
const ON_ALL_MACHINES: &str = "WITH list AS (INSERT INTO findings.lists (digest, findings)
        VALUES (sha256('a'), '[{\"id\": \"CVE-2099-1000\", \"severity\": \"High\", \"fix\": \"held\"}]') RETURNING id)
    INSERT INTO findings.findings (machine_id, source_package, state, since, packages, list_id)
    SELECT machine_id, 'planted', 'open', now(), '[]', list.id FROM findings.evaluations, list";
const PLANTED_DECISION: &str =
    "SELECT id::text FROM findings.acceptances WHERE vulnerability_id = 'CVE-2099-1000'";
const NO_ACCEPTANCE: &str =
    "DELETE FROM findings.accepted_findings WHERE source_package = 'planted'";
const NOT_ON_ALL_MACHINES: &str = "DELETE FROM findings.findings WHERE source_package = 'planted'";
const ALL_MACHINES: &str = "SELECT machine_id FROM findings.evaluations";
const LARGEST: &str = "SELECT machine_id, finding_count FROM findings.evaluations ORDER BY finding_count DESC LIMIT 1";
/// One row for each Finding, and an own list in each row. Both without the changes.
const OTHER_FORMS: &str = "CREATE SCHEMA measured;
    CREATE TABLE measured.one_row_each AS SELECT machine_id, source_package, one ->> 'id' AS id, one ->> 'severity' AS severity,
            (one ->> 'score')::real AS score, coalesce((one ->> 'is_exploited')::boolean, false) AS is_exploited,
            one ->> 'fix' AS fix, state, since, one -> 'places' AS places
        FROM findings.findings JOIN findings.lists AS list ON list.id = list_id, jsonb_array_elements(list.findings) AS one;
    ALTER TABLE measured.one_row_each ADD PRIMARY KEY (machine_id, source_package, id);
    CREATE TABLE measured.own_lists AS SELECT machine_id, source_package, state, since, packages, list.findings || '[]' AS findings
        FROM findings.findings JOIN findings.lists AS list ON list.id = list_id;
    ALTER TABLE measured.own_lists ADD PRIMARY KEY (machine_id, source_package, state, since);";
const THEIR_SIZES: &str = "SELECT format('one row for each Finding %s kB, own lists %s kB, rows and shared lists %s kB',
    pg_total_relation_size('measured.one_row_each') / 1024, pg_total_relation_size('measured.own_lists') / 1024,
    (pg_total_relation_size('findings.findings') + pg_total_relation_size('findings.lists')) / 1024)";
/// The Machines whose last evaluation had the data with this checksum.
const EVALUATED_WITH: &str = "SELECT count(*) FROM findings.evaluations JOIN vulndata.data_versions AS data ON data.id = data_version_id
    WHERE data.checksum = $1";
/// Only of the last version, because the first one can also come after an evaluation without data.
const CHANGES_OF_DATA: &str = "SELECT coalesce(string_agg(format('%s to %s: %s', old_state, new_state, number), ', '), 'none') FROM (
    SELECT coalesce(old_state, 'nothing') AS old_state, new_state, count(*) AS number FROM findings.changes
    JOIN vulndata.data_versions AS data ON data.id = data_version_id AND data.is_active WHERE cause = 'new_data' GROUP BY 1, 2 ORDER BY 1, 2) AS one";
const FIXED_BY_DATA: &str =
    "SELECT count(*) FROM findings.findings WHERE state IN ('fixed', 'confirmed')";
const SPACE: &str = "SELECT string_agg(format('%s %s kB', name, pg_total_relation_size(name::regclass) / 1024), ', ')
    FROM unnest(ARRAY['findings.findings', 'findings.lists', 'findings.changes', 'inventory.inventories', 'inventory.evaluated']) AS name";
/// With all real data, the match alone needs up to 12 minutes.
const LONGEST: Duration = Duration::from_secs(10 * 60);
/// New data needs each match again.
const LONGEST_NEW_DATA: Duration = Duration::from_secs(25 * 60);
/// The limit of the Server for one answer.
const ANSWER_LIMIT: Duration = Duration::from_secs(2);

impl Site {
    /// The slowest of three answers. The first one can find an empty cache.
    async fn time_of(&mut self, path: &str) -> TestResult<(Duration, usize)> {
        let (mut slowest, mut length) = (Duration::ZERO, 0);
        for _ in 0..3 {
            let begin = Instant::now();
            let answer = self.browser.get(path).await?;
            slowest = slowest.max(begin.elapsed());
            length = answer.body.len();
            assert_eq!(answer.status, 200, "{path}");
        }
        Ok((slowest, length))
    }

    /// The page Findings and Home. After a start, the first request reads each list, and it can be too late for its limit with real data.
    async fn measure_all_machines(&mut self) -> TestResult {
        let by_cve = "/api/v1/findings/by-vulnerability";
        for attempt in 1.. {
            let begin = Instant::now();
            let status = self.browser.get(by_cve).await?.status;
            println!(
                "{by_cve}: request {attempt} after the start: {:?}, {status}",
                begin.elapsed()
            );
            if status == 200 {
                break;
            }
            assert!(
                attempt < 2,
                "{by_cve}: the first request did not help the next one"
            );
        }
        for path in [
            by_cve,
            "/api/v1/findings/summary",
            &format!("{by_cve}?search=libssl"),
            &format!("{by_cve}?system=ubuntu-24.04&severity=medium&page=2"),
            &format!("{by_cve}?group=medium&source_package=linux"),
            "/api/v1/findings/by-machine",
            "/api/v1/vulnerabilities/CVE-2024-53104",
            "/api/v1/vulnerabilities/CVE-2024-53104/machines",
            "/api/v1/vulnerabilities/CVE-2024-53104/changes",
            "/api/v1/vulnerabilities/CVE-2024-53104/description",
        ] {
            let (time, length) = self.time_of(path).await?;
            println!("{path}: {time:?}, {length} bytes");
            assert!(time < ANSWER_LIMIT, "{path}: {time:?}");
        }
        Ok(())
    }

    /// One vulnerability on all Machines, and the one of a kernel. Then each list again.
    async fn measure_acceptance(&mut self) -> TestResult {
        self.infra.database.change(ON_ALL_MACHINES).await?;
        let all: Vec<Uuid> = sqlx::query_scalar(ALL_MACHINES)
            .fetch_all(&self.infra.database.pool)
            .await?;
        assert_eq!(all.len(), 1000);
        let begin = Instant::now();
        assert_eq!(self.accept("CVE-2099-1000", &all).await?, 1000);
        println!("accepted on 1000 Machines: {:?}", begin.elapsed());
        assert!(begin.elapsed() < ANSWER_LIMIT, "{:?}", begin.elapsed());
        assert!(self.accept("CVE-2024-53104", &all).await? > 100);
        self.measure_all_machines().await?;
        let acceptance = self.infra.database.text(PLANTED_DECISION).await?;
        let begin = Instant::now();
        assert_eq!(self.end_now("CVE-2099-1000", &acceptance).await?.0, 204);
        println!("ended on 1000 Machines: {:?}", begin.elapsed());
        assert!(begin.elapsed() < ANSWER_LIMIT, "{:?}", begin.elapsed());
        assert_eq!(self.infra.database.number(ENDED_ENTRIES).await?, 1000);
        // Each one is back now, and the lists say so.
        self.measure_all_machines().await?;
        // The next evaluation would end it as a change of the data.
        self.infra.database.change(NO_ACCEPTANCE).await?;
        self.infra.database.change(NOT_ON_ALL_MACHINES).await
    }

    /// The match of all packages with new data, and then the step of the data for each Machine.
    async fn measure_new_data(&mut self, newer: &Data, is_real: bool) -> TestResult {
        println!(
            "before new data: {}",
            self.infra.database.text(SPACE).await?
        );
        self.source.publish(newer);
        self.infra.stop_program()?;
        self.start_again_with(&[]).await?;
        let begin = Instant::now();
        let is_there = || async {
            let there = sqlx::query_scalar(EVALUATED_WITH).bind(newer.checksum());
            there.fetch_one(&self.infra.database.pool).await
        };
        let mut evaluated: i64 = 0;
        while evaluated < 1000 {
            assert!(
                begin.elapsed() < LONGEST_NEW_DATA,
                "{evaluated} evaluations"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
            evaluated = is_there().await?;
        }
        println!(
            "new data for all Machines with its check: {:?}",
            begin.elapsed()
        );
        self.wait_for_jobs(LONGEST).await?;
        println!("after new data: {}", self.infra.database.text(SPACE).await?);
        let changes = self.infra.database.text(CHANGES_OF_DATA).await?;
        println!("changes of the new data: {changes}");
        // The real data comes a second time with the same content.
        assert_eq!(changes == "none", is_real, "{changes}");
        assert_eq!(self.infra.database.number(FIXED_BY_DATA).await?, 0);
        Ok(())
    }

    /// Call it after the first evaluation of all 1,000 Machines. `newer` is the next version of the data.
    pub async fn measure_findings(&mut self, is_real: bool, newer: &Data) -> TestResult {
        println!("{}", self.infra.database.text(COUNTS).await?);
        assert_eq!(self.infra.database.number(EVALUATED).await?, 1000);
        let rows = self.infra.database.text(ROWS).await?;

        // Each start evaluates all Machines again.
        self.infra.stop_program()?;
        let begin = Instant::now();
        self.start_again_with(&[]).await?;
        self.wait_for_jobs(LONGEST).await?;
        println!(
            "a second evaluation without changes and the start: {:?}",
            begin.elapsed()
        );
        assert!(
            self.infra.database.text(ROWS).await? == rows,
            "a write without news"
        );

        let largest = sqlx::query_as(LARGEST).fetch_one(&self.infra.database.pool);
        let (machine, count): (Uuid, i32) = largest.await?;
        println!("the largest Machine has {count} Findings");
        for path in ["", "/findings", "/updates", "/inventory"] {
            let path = if path.is_empty() {
                "/api/v1/machines".to_owned()
            } else {
                format!("/api/v1/machines/{machine}{path}")
            };
            let (time, length) = self.time_of(&path).await?;
            println!("{path}: {time:?}, {length} bytes");
            assert!(time < ANSWER_LIMIT, "{path}: {time:?}");
        }
        self.measure_all_machines().await?;
        self.measure_acceptance().await?;
        self.measure_new_data(newer, is_real).await?;
        // The largest Machine goes last, because Remove closes each of its Findings.
        let begin = Instant::now();
        self.remove(machine).await?;
        println!("Remove: {:?}", begin.elapsed());
        assert!(begin.elapsed() < ANSWER_LIMIT, "Remove is too slow");
        if is_real {
            let pool = &self.infra.database.pool;
            pool.execute(sqlx::raw_sql(OTHER_FORMS)).await?;
            println!("{}", self.infra.database.text(THEIR_SIZES).await?);
            pool.execute(sqlx::raw_sql("DROP SCHEMA measured CASCADE"))
                .await?;
        }
        Ok(())
    }
}
