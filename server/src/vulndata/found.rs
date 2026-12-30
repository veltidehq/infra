//! What Grype found for a package: the template of its answer, and the one entry for each vulnerability.
//! NOTE: the JSON of Grype has 42 MB for one kernel, so the template takes only the fields that Infra keeps.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// One line of JSON for each match. It never changes, so no data of a Machine can be a part of it.
pub const TEMPLATE: &str = "{{range .Matches}}\
{{$own := list}}{{range .Vulnerability.Cvss}}{{$own = append $own .Metrics.BaseScore}}{{end}}\
{{$exploited := list}}{{range .Vulnerability.KnownExploited}}{{$exploited = append $exploited .CVE}}{{end}}\
{{$related := list}}{{range .RelatedVulnerabilities}}\
{{$scores := list}}{{range .Cvss}}{{$scores = append $scores .Metrics.BaseScore}}{{end}}\
{{$related = append $related (list .ID $scores)}}{{end}}\
{{toJson (list .Artifact.ID .Vulnerability.ID .Vulnerability.Severity $own .Vulnerability.Fix.State \
.Vulnerability.Fix.Versions $exploited $related)}}
{{end}}";
const CVE: &str = "CVE-";

/// The result of one package for one version of the data.
#[derive(Clone, Debug, PartialEq)]
pub enum State {
    /// The list can be empty: then the package has no known vulnerability.
    Assessed(Vec<Vulnerability>),
    /// The vendor has no data for the release.
    NoData,
    MatchFailed,
}

/// From the vendor, the least first.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub enum Severity {
    #[serde(alias = "")]
    Unknown,
    Negligible,
    Low,
    Medium,
    High,
    Critical,
}

/// The best answer first, because two advisories can name the same CVE.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum FixState {
    Fixed,
    #[serde(alias = "")]
    Unknown,
    WontFix,
    NotFixed,
}

/// NOTE: the database keeps this, so a later field needs a default.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Vulnerability {
    /// The CVE, or the advisory when it names none.
    pub id: String,
    pub severity: Severity,
    /// The highest CVSS score of the vendor, or else of the CVE itself.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub score: Option<f64>,
    pub fix: FixState,
    /// Each version with a fix. NOTE: several advisories can repair one CVE step by step, and only Grype compares versions.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub fixed_in: Vec<String>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub is_exploited: bool,
}

#[derive(Deserialize)]
struct Match {
    /// The place of the package in the input.
    package: String,
    id: String,
    severity: Severity,
    scores: Vec<f64>,
    fix: FixState,
    fixed_in: Option<Vec<String>>,
    /// The CVEs of this vulnerability that somebody uses.
    exploited: Vec<String>,
    /// Each entry of the CVE itself, with its scores.
    related: Vec<(String, Vec<f64>)>,
}

/// The vulnerabilities of each package of an input with `packages` entries. The error has no part of the answer.
pub fn read(said: &[u8], packages: usize) -> Result<Vec<Vec<Vulnerability>>, &'static str> {
    let mut found = vec![BTreeMap::new(); packages];
    let lines = said.split(|sign| *sign == b'\n');
    for line in lines.filter(|line| !line.trim_ascii().is_empty()) {
        // An unknown word fails here, so that Infra never shows a guess.
        let one: Match = serde_json::from_slice(line).map_err(|_| "a match is not readable")?;
        let place: usize = one.package.parse().map_err(|_| "a match has no place")?;
        let of_package = found.get_mut(place).ok_or("a match has no package")?;
        for vulnerability in one.vulnerabilities() {
            of_package
                .entry(vulnerability.id.clone())
                .and_modify(|known: &mut Vulnerability| known.add(&vulnerability))
                .or_insert(vulnerability);
        }
    }
    let lists = found.into_iter().map(|one| one.into_values().collect());
    Ok(lists.collect())
}

impl Match {
    fn vulnerabilities(&self) -> Vec<Vulnerability> {
        let mut ids: Vec<&str> = vec![&self.id];
        if !self.id.starts_with(CVE) {
            let related = self.related.iter().map(|(id, _)| id.as_str());
            let cves: Vec<_> = related.filter(|id| id.starts_with(CVE)).collect();
            if !cves.is_empty() {
                ids = cves;
            }
        }
        let one = |id: &str| {
            let related = self.related.iter().filter(|(other, _)| other == id);
            Vulnerability {
                id: id.to_owned(),
                severity: self.severity,
                score: highest(&self.scores).or_else(|| {
                    let scores: Vec<_> = related.flat_map(|(_, scores)| scores).copied().collect();
                    highest(&scores)
                }),
                fix: self.fix,
                fixed_in: self.fixed_in.clone().unwrap_or_default(),
                is_exploited: self.exploited.iter().any(|exploited| exploited == id),
            }
        };
        ids.into_iter().map(one).collect()
    }
}

/// Without a score, some vendors write 0.
fn highest(scores: &[f64]) -> Option<f64> {
    let scores = scores.iter().copied().filter(|score| *score > 0.0);
    scores.max_by(f64::total_cmp)
}

impl Vulnerability {
    /// The same one from another advisory: the worst of both, and the fixes of both.
    fn add(&mut self, other: &Self) {
        self.severity = self.severity.max(other.severity);
        let scores = [self.score, other.score].into_iter().flatten();
        self.score = scores.max_by(f64::total_cmp);
        self.fix = self.fix.max(other.fix);
        self.fixed_in.extend_from_slice(&other.fixed_in);
        self.fixed_in.sort();
        self.fixed_in.dedup();
        self.is_exploited |= other.is_exploited;
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    fn read_lines(lines: &[Value]) -> Result<Vec<Vec<Vulnerability>>, &'static str> {
        let text: Vec<_> = lines.iter().map(Value::to_string).collect();
        read(text.join("\n").as_bytes(), 3)
    }

    #[test]
    fn each_match_belongs_to_its_package() {
        let found = read_lines(&[
            json!([
                "2",
                "CVE-2",
                "High",
                [7.5, 8.1],
                "fixed",
                ["1.2"],
                ["CVE-2"],
                [["CVE-2", [9.8]]]
            ]),
            json!(["0", "CVE-1", "", [], "", null, [], [["CVE-1", [4.0, 5.5]]]]),
            json!(["2", "CVE-1", "Negligible", [0], "wont-fix", [], [], []]),
        ]);
        let found = found.unwrap();
        let expected = json!([
            [{"id": "CVE-1", "severity": "Unknown", "score": 5.5, "fix": "unknown"}],
            [],
            [
                {"id": "CVE-1", "severity": "Negligible", "fix": "wont-fix"},
                {"id": "CVE-2", "severity": "High", "score": 8.1, "fix": "fixed", "fixed_in": ["1.2"], "is_exploited": true},
            ],
        ]);
        assert_eq!(json!(found), expected);
        // An empty answer is one empty line.
        assert_eq!(read(b"\n", 1), Ok(vec![Vec::new()]));
        assert_eq!(read(b"", 1), Ok(vec![Vec::new()]));
    }

    #[test]
    fn an_advisory_gives_one_entry_for_each_of_its_cves() {
        let related = json!([["CVE-1", [5.0]], ["CVE-2", [9.0]]]);
        let found = read_lines(&[
            json!([
                "0",
                "ALAS2023-2",
                "Medium",
                [],
                "fixed",
                ["1.10"],
                ["CVE-2"],
                related
            ]),
            json!([
                "0",
                "ALAS2023-1",
                "High",
                [],
                "fixed",
                ["1.9"],
                [],
                [["CVE-1", [5.0]]]
            ]),
            json!(["0", "ALAS2023-3", "Low", [], "fixed", ["1.3"], [], []]),
        ]);
        let expected = json!([
            {"id": "ALAS2023-3", "severity": "Low", "fix": "fixed", "fixed_in": ["1.3"]},
            // Both fixes stay, because only the last of them repairs all of it.
            {"id": "CVE-1", "severity": "High", "score": 5.0, "fix": "fixed", "fixed_in": ["1.10", "1.9"]},
            {"id": "CVE-2", "severity": "Medium", "score": 9.0, "fix": "fixed", "fixed_in": ["1.10"], "is_exploited": true},
        ]);
        assert_eq!(json!(found.unwrap()[0]), expected);
    }

    /// In each order, because Grype can say them in each one.
    #[test]
    fn two_advisories_for_one_cve_give_the_worst_of_both() {
        let related = |score: f64| json!([["CVE-1", [score]]]);
        let one = json!([
            "0",
            "A-1",
            "Low",
            [],
            "fixed",
            ["1.2"],
            ["CVE-1"],
            related(4.0)
        ]);
        let other = json!(["0", "A-2", "High", [], "not-fixed", [], [], related(7.0)]);
        let expected = json!([{"id": "CVE-1", "severity": "High", "score": 7.0, "fix": "not-fixed",
            "fixed_in": ["1.2"], "is_exploited": true}]);
        for lines in [[one.clone(), other.clone()], [other, one]] {
            assert_eq!(json!(read_lines(&lines).unwrap()[0]), expected);
        }
    }

    #[test]
    fn an_answer_that_infra_does_not_know_fails() {
        let good = json!(["0", "CVE-1", "High", [], "fixed", [], [], []]);
        assert!(read_lines(std::slice::from_ref(&good)).is_ok());
        for (place, bad) in [
            (0, json!("3")),
            (0, json!("-1")),
            (0, json!("a")),
            (2, json!("Severe")),
            (2, json!("high")),
            (4, json!("maybe")),
            (5, json!("1.2")),
            (7, json!(null)),
        ] {
            let mut line = good.clone();
            line[place] = bad.clone();
            assert!(read_lines(&[line]).is_err(), "{place} {bad}");
        }
        assert!(read(b"[\"0\", \"CVE-1\"", 1).is_err(), "a part of a line");
    }
}
