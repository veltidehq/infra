//! The answer for Home: the numbers of the Main List and the first rows of "Needs attention", from one moment.

use axum::extract::rejection::QueryRejection;
use axum::extract::{Extension, Query, State};
use serde::Deserialize;
use sqlx::PgPool;

use super::Error;
use super::answer::{Answer, json};
use super::browse::{Counts, page};
use super::browse_answer::calculate;
use super::browse_forms::{OfSeverity, Summary};
use super::filter::{Filter, ListState, SEVERITIES};
use super::forms::word_of;
use super::moment::{About, Moment};
use super::short_lists::ShortLists;
use crate::history::Scope;

/// An unknown parameter is refused as in the lists, because its number would not be the asked one.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NoParameter {}

impl Moment {
    /// NOTE: each number comes from the function that makes its list, so that both agree.
    fn summary(&self) -> Answer {
        let with_state = |state| Filter {
            state,
            page: 1,
            ..Filter::default()
        };
        let main = with_state(ListState::MainList);
        let attention = with_state(ListState::NeedsAttention);
        // Both lists have the same Findings, and the second one only leaves rows out.
        let overview = self.overview(&main);
        let first = self.chosen(&overview.vulnerabilities, &attention);
        let (_, groups) = page(&first, &self.ids, false, attention.page);
        let of_severity = |severity| OfSeverity {
            severity: word_of(severity),
            finding_count: overview.with_severity(severity),
        };
        json(Summary {
            counts: Counts::of(&self.chosen(&overview.vulnerabilities, &main)),
            exploited_count: overview.exploited(),
            severities: SEVERITIES.into_iter().map(of_severity).collect(),
            accepted_count: self.accepted_count(&overview, &main),
            machines: self.machine_counts(),
            groups: groups
                .into_iter()
                .map(|one| self.shown_group(one, &overview))
                .collect(),
        })
    }
}

/// NOTE: without the scope from the access check, axum does not run this. Now the only scope is all Machines.
pub async fn summary(
    State(pool): State<PgPool>,
    Extension(_scope): Extension<Scope>,
    Extension(lists): Extension<ShortLists>,
    asked: Result<Query<NoParameter>, QueryRejection>,
) -> Answer {
    asked.map_err(|_| Error::InvalidRequest)?;
    let about = About::States(ListState::MainList.to_read(), None);
    calculate(&pool, &lists, about, Moment::summary).await
}

#[cfg(test)]
pub mod tests;
