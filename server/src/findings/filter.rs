//! The parameters of the page Findings. System, severity, exploited, the search and the state of a Finding select Findings, and
//! then "Needs attention" and the group select rows.

use axum::extract::Query;
use axum::extract::rejection::QueryRejection;
use serde::Deserialize;

use super::Error;
use super::accepted::Which;
use super::forms::word_of;
use super::groups::{Group, Wanted};
use super::state::{FindingState, NOW};
use crate::vulndata::{Severity, Vendor};

const SEARCH_LIMIT: usize = 100;
pub const SEVERITIES: [Severity; 6] = [
    Severity::Critical,
    Severity::High,
    Severity::Medium,
    Severity::Low,
    Severity::Negligible,
    Severity::Unknown,
];

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Asked {
    state: Option<ListState>,
    severity: Option<String>,
    is_exploited: Option<bool>,
    system: Option<String>,
    search: Option<String>,
    group: Option<Group>,
    source_package: Option<String>,
    page: Option<usize>,
}

/// NOTE: each story with a new state of a Finding adds its own.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum ListState {
    #[default]
    MainList,
    NeedsAttention,
    RestartNeeded,
    /// Each Finding of now with an accepted risk. The three lists before leave them out.
    Accepted,
    Fixed,
    Confirmed,
    Closed,
}

/// Which Findings of one Machine a page shows. The closed ones are only of new data, because a removed Machine has no page.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum OfMachine {
    #[default]
    MainList,
    Accepted,
    Fixed,
    Confirmed,
    Closed,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Filter {
    pub state: ListState,
    pub severity: Option<Severity>,
    pub is_exploited: Option<bool>,
    /// For example `ubuntu-24.04`.
    pub system: Option<String>,
    /// In small letters.
    pub search: Option<String>,
    pub group: Option<Group>,
    /// Only with a group: the vulnerabilities of one collapsed row.
    pub source_package: Option<String>,
    /// From 1.
    pub page: usize,
}

impl OfMachine {
    pub const fn wanted(self) -> Wanted {
        let (states, which): (&[_], _) = match self {
            Self::MainList => (NOW, Which::NotAccepted),
            Self::Accepted => (NOW, Which::Accepted),
            Self::Fixed => (&[FindingState::Fixed], Which::All),
            Self::Confirmed => (&[FindingState::Confirmed], Which::All),
            Self::Closed => (&[FindingState::Closed], Which::All),
        };
        Wanted { states, which }
    }
}

impl ListState {
    /// The states that a Finding must have. NOTE: `NeedsAttention` is about the whole vulnerability, so it selects rows.
    pub const fn of_findings(self) -> &'static [FindingState] {
        match self {
            Self::MainList | Self::NeedsAttention | Self::Accepted => NOW,
            Self::RestartNeeded => &[FindingState::RestartNeeded],
            Self::Fixed => &[FindingState::Fixed],
            Self::Confirmed => &[FindingState::Confirmed],
            Self::Closed => &[FindingState::Closed],
        }
    }

    pub const fn which(self) -> Which {
        match self {
            Self::MainList | Self::NeedsAttention | Self::RestartNeeded => Which::NotAccepted,
            Self::Accepted => Which::Accepted,
            Self::Fixed | Self::Confirmed | Self::Closed => Which::All,
        }
    }

    /// The states that the database gives for it. An ID of an open one is still a whole ID below "Restart needed".
    pub const fn to_read(self) -> &'static [FindingState] {
        match self {
            Self::RestartNeeded => NOW,
            other => other.of_findings(),
        }
    }
}

impl Filter {
    pub fn read(asked: Result<Query<Asked>, QueryRejection>) -> Result<Self, Error> {
        let Query(asked) = asked.map_err(|_| Error::InvalidRequest)?;
        let is_good = asked.system.as_deref().is_none_or(is_system)
            && asked.page != Some(0)
            && (asked.source_package.is_none() || asked.group.is_some());
        if !is_good {
            return Err(Error::InvalidRequest);
        }
        Ok(Self {
            state: asked.state.unwrap_or_default(),
            severity: asked.severity.as_deref().map(read_severity).transpose()?,
            is_exploited: asked.is_exploited,
            system: asked.system,
            search: asked.search.as_deref().map_or(Ok(None), read_search)?,
            group: asked.group,
            source_package: asked.source_package,
            page: asked.page.unwrap_or(1),
        })
    }

    /// The list of the Machines has no groups.
    pub fn read_without_group(asked: Result<Query<Asked>, QueryRejection>) -> Result<Self, Error> {
        let filter = Self::read(asked)?;
        let has_group = filter.group.is_some();
        (!has_group).then_some(filter).ok_or(Error::InvalidRequest)
    }
}

fn read_severity(word: &str) -> Result<Severity, Error> {
    let mut all = SEVERITIES.into_iter();
    all.find(|one| word_of(*one) == word)
        .ok_or(Error::InvalidRequest)
}

/// The ID of a system that Infra supports, and the numbers of a release.
fn is_system(id: &str) -> bool {
    let is_number = |one: &str| !one.is_empty() && one.bytes().all(|sign| sign.is_ascii_digit());
    let parts = id.split_once('-');
    parts.is_some_and(|(system, release)| {
        Vendor::of(system).is_some() && release.split('.').all(is_number)
    })
}

/// An empty text is no search.
fn read_search(text: &str) -> Result<Option<String>, Error> {
    let text = text.trim();
    // PostgreSQL has no text with the sign 0.
    if text.chars().count() > SEARCH_LIMIT || text.contains('\0') {
        return Err(Error::InvalidRequest);
    }
    Ok((!text.is_empty()).then(|| text.to_lowercase()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(query: &str) -> Result<Filter, Error> {
        let address = format!("/findings?{query}").parse().unwrap();
        Filter::read(Query::try_from_uri(&address))
    }

    #[test]
    fn each_parameter_is_read() {
        let first = Filter {
            page: 1,
            ..Filter::default()
        };
        for query in ["", "state=main_list&page=1", "search=", "search=%20+"] {
            assert_eq!(read(query).unwrap(), first, "{query}");
        }
        let query = "state=needs_attention&severity=high&is_exploited=false&system=ubuntu-24.04\
            &search=+LibSSL%20&group=exploited&source_package=openssl&page=3";
        let expected = Filter {
            state: ListState::NeedsAttention,
            severity: Some(Severity::High),
            is_exploited: Some(false),
            system: Some("ubuntu-24.04".to_owned()),
            search: Some("libssl".to_owned()),
            group: Some(Group::Exploited),
            source_package: Some("openssl".to_owned()),
            page: 3,
        };
        assert_eq!(read(query).unwrap(), expected);
        let state = read("state=restart_needed").unwrap().state;
        assert_eq!(state.of_findings(), [FindingState::RestartNeeded]);
        for other in ["main_list", "needs_attention"] {
            let state = read(&format!("state={other}")).unwrap().state;
            assert_eq!(state.of_findings(), NOW);
        }
        let accepted = read("state=accepted").unwrap().state;
        assert_eq!(
            (accepted.of_findings(), accepted.which()),
            (NOW, Which::Accepted)
        );
        for ended in [
            FindingState::Fixed,
            FindingState::Confirmed,
            FindingState::Closed,
        ] {
            let state = read(&format!("state={}", ended.word())).unwrap().state;
            assert_eq!(
                (state.of_findings(), state.to_read()),
                (&[ended][..], &[ended][..])
            );
        }
        // Signs count, not bytes.
        assert!(read(&format!("search={}", "%C3%BC".repeat(100))).is_ok());
    }

    #[test]
    fn each_supported_system_has_a_filter_and_a_vendor() {
        for (id, _, release) in crate::inventory::RELEASES {
            let system = release.replace(' ', "-");
            let filter = read(&format!("system={system}")).unwrap();
            assert_eq!(filter.system, Some(system));
            assert!(Vendor::of(id).is_some(), "{id}");
        }
    }

    #[test]
    fn a_wrong_value_is_refused() {
        let long = format!("search={}", "a".repeat(101));
        for query in [
            "state=open",
            "severity=red",
            "severity=High",
            "severity=",
            "is_exploited=yes",
            "system=ubuntu",
            "system=fedora-43",
            "system=ubuntu-",
            "system=ubuntu-24.x",
            "group=all",
            "source_package=linux",
            "page=0",
            "page=-1",
            "page=x",
            "search=%00",
            "severity=high&severity=low",
            "tag=web",
            &long,
        ] {
            let read = read(query);
            assert!(matches!(read, Err(Error::InvalidRequest)), "{query}");
        }
    }

    #[test]
    fn the_list_of_the_machines_has_no_group() {
        let read = |query: &str| {
            let address = format!("/findings?{query}").parse().unwrap();
            Filter::read_without_group(Query::try_from_uri(&address))
        };
        assert!(read("severity=high&page=2").is_ok());
        assert!(matches!(read("group=high"), Err(Error::InvalidRequest)));
    }
}
