//! What Grype found for a package: the template of its answer, and the one entry for each vulnerability.
//! NOTE: the JSON of Grype has 42 MB for one kernel, so the template takes only the fields that Infra keeps.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// One line of JSON for each match, and then one for each alert. It never changes, so no data of a Machine can be a part of it.
pub const TEMPLATE: &str = "{{range .Matches}}\
{{$own := list}}{{range .Vulnerability.Cvss}}{{$own = append $own .Metrics.BaseScore}}{{end}}\
{{$exploited := list}}{{range .Vulnerability.KnownExploited}}{{$exploited = append $exploited .CVE}}{{end}}\
{{$related := list}}{{range .RelatedVulnerabilities}}\
{{$scores := list}}{{range .Cvss}}{{$scores = append $scores .Metrics.BaseScore}}{{end}}\
{{$related = append $related (list .ID $scores)}}{{end}}\
{{toJson (list .Artifact.ID .Vulnerability.ID .Vulnerability.Severity $own .Vulnerability.Fix.State \
.Vulnerability.Fix.Versions $exploited $related)}}
{{end}}{{range .AlertsByPackage}}{{range .Alerts}}{{toJson .Type}}
{{end}}{{end}}";
/// The alert of each package of a release that its vendor does not support any more. Infra has no use for the other alerts.
const RELEASE_ENDED: &str = "distro-eol";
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
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct Vulnerability {
    /// The CVE, or the advisory when it names none.
    pub id: String,
    pub severity: Severity,
    /// The highest CVSS score of the vendor, or else of the CVE itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub score: Option<f64>,
    pub fix: FixState,
    /// Each version with a fix. NOTE: several advisories can repair one CVE step by step, and only Grype compares versions.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fixed_in: Vec<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub is_exploited: bool,
}

/// What Grype said about packages of one release.
#[derive(Debug, PartialEq)]
pub struct Found {
    pub is_release_ended: bool,
    /// The vulnerabilities of each package.
    pub of_packages: Vec<Vec<Vulnerability>>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Line {
    Alert(String),
    Match(Match),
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

/// The answer for an input with `packages` entries. The error has no part of it.
pub fn read(said: &[u8], packages: usize) -> Result<Found, &'static str> {
    let mut is_release_ended = false;
    let mut found = vec![BTreeMap::new(); packages];
    let lines = said.split(|sign| *sign == b'\n');
    for line in lines.filter(|line| !line.trim_ascii().is_empty()) {
        // An unknown word fails here, so that Infra never shows a guess.
        let line = serde_json::from_slice(line).map_err(|_| "a match is not readable")?;
        let one = match line {
            Line::Match(one) => one,
            Line::Alert(kind) => {
                is_release_ended |= kind == RELEASE_ENDED;
                continue;
            }
        };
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
    Ok(Found {
        is_release_ended,
        of_packages: lists.collect(),
    })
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
mod tests;
