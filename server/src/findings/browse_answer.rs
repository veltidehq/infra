//! The two answers for the page Findings and its badge: by CVE and by Machine.

use std::cmp::Reverse;
use std::collections::BTreeMap;
use std::sync::Arc;

use axum::extract::rejection::QueryRejection;
use axum::extract::{Extension, Query, State};
use sqlx::PgPool;

use super::accepted::Which;
use super::answer::{Answer, json};
use super::browse::{Counts, OfGroup, Place, Row, chosen, has_state, page};
use super::browse_forms::{
    ByMachine, ByVulnerability, MachineCounts, MachineRow, Many, ShownGroup, ShownRow, ShownSystem,
    ShownVulnerability,
};
use super::filter::{Asked, Filter, ListState};
use super::forms::word_of;
use super::moment::{About, Moment, filter_id};
use super::overview::{Choice, Numbers, Overview, Vulnerability, overview};
use super::returned;
use super::short_lists::ShortLists;
use super::{Error, in_time};
use crate::history::Scope;
use crate::inventory::SystemRelease;

impl Moment {
    fn systems(&self) -> Vec<ShownSystem<'_>> {
        let mut systems: BTreeMap<_, (&SystemRelease, usize)> = BTreeMap::new();
        let known = self.machines.iter().filter(|one| !one.is_removed);
        for one in known.filter_map(|one| one.release.as_ref()) {
            // The length first, so that 9 is before 10.
            let key = (&one.system, one.release.len(), &one.release);
            systems.entry(key).or_insert((one, 0)).1 += 1;
        }
        let shown = systems
            .into_values()
            .map(|(one, machine_count)| ShownSystem {
                id: filter_id(one),
                system: &one.system,
                release: &one.release,
                machine_count,
            });
        shown.collect()
    }

    pub fn machine_counts(&self) -> MachineCounts {
        MachineCounts {
            all: self.machines.iter().filter(|one| !one.is_removed).count(),
            not_assessed: self.not_assessed,
            waiting: self.waiting,
        }
    }

    /// Whether the ID with each number fits. A whole ID finds only itself, and not each longer one, so that a link to its
    /// Machines is right. NOTE: `ids` also has IDs that no Machine has any more, and none of them is a whole one.
    fn fitting_ids(&self, search: &str) -> Vec<bool> {
        let mut ids = self.ids.iter();
        let whole = ids.position(|id| id.eq_ignore_ascii_case(search));
        let whole = whole.filter(|whole| {
            let mut entries = self.pairs.iter().flat_map(|pair| pair.list.iter());
            entries.any(|one| one.vulnerability as usize == *whole)
        });
        let fits = |(number, id): (usize, &Arc<str>)| match whole {
            Some(whole) => number == whole,
            None => id.to_ascii_lowercase().contains(search),
        };
        self.ids.iter().enumerate().map(fits).collect()
    }

    pub fn overview(&self, filter: &Filter) -> Overview {
        let search = filter.search.as_deref();
        let choice = Choice {
            severity: filter.severity,
            is_exploited: filter.is_exploited,
            states: Some(filter.state.of_findings()),
            which: filter.state.which(),
            fits: search.map_or_else(Vec::new, |search| self.fitting_ids(search)),
            machines: filter.system.as_deref().map(|id| self.with_system(id)),
            only: None,
        };
        overview(&self.pairs, &choice)
    }

    /// How many Findings the list of the accepted ones has with the same other filters. `None` when this list leaves none out.
    pub fn accepted_count(&self, all: &Overview, filter: &Filter) -> Option<usize> {
        let accepted = Filter {
            state: ListState::Accepted,
            ..filter.clone()
        };
        let own = self.chosen(&all.left_out, &accepted);
        (filter.state.which() == Which::NotAccepted).then_some(Counts::of(&own).findings)
    }

    fn source_of(&self, filter: &Filter) -> Option<u32> {
        let place = self.sources.binary_search(filter.source_package.as_ref()?);
        u32::try_from(place.ok()?).ok()
    }

    pub fn chosen<'a>(&self, all: &'a [Vulnerability], filter: &Filter) -> Vec<&'a Vulnerability> {
        match (&filter.source_package, self.source_of(filter)) {
            // A package that no Finding has is no row, and not each row.
            (Some(_), None) => Vec::new(),
            (_, source) => chosen(all, filter, source),
        }
    }

    /// `overview` has the vulnerability.
    pub fn shown<'a>(
        &'a self,
        one: &Vulnerability,
        overview: &'a Overview,
    ) -> ShownVulnerability<'a> {
        let returned = self.returned.get(&one.id);
        let returned =
            returned.and_then(|all| returned::newest(all, overview.not_accepted(one.id)));
        let (returned_risk, returned_machine_count) = returned.unzip();
        let first = one.risks.first().and_then(|one| self.decisions.get(*one));
        ShownVulnerability {
            id: self.ids.get(one.id as usize).map_or("", |id| &**id),
            severity: word_of(one.severity),
            score: one.score.map(f64::from),
            is_exploited: one.is_exploited,
            source_packages: one.sources.iter().map(|one| self.name_of(*one)).collect(),
            machine_count: one.machine_count,
            fixes: one.fixes,
            accepted_risk: first.map(|one| &one.risk),
            accepted_risk_count: one.risks.len(),
            returned_risk,
            returned_machine_count: returned_machine_count.unwrap_or_default(),
        }
    }

    pub fn shown_group<'a>(&'a self, one: OfGroup, overview: &'a Overview) -> ShownGroup<'a> {
        let row = |row: Row| match row {
            Row::One(one) => ShownRow {
                source_package: self.name_of(one.sources.first().copied().unwrap_or(u32::MAX)),
                vulnerability: Some(self.shown(one, overview)),
                many: None,
            },
            Row::Many {
                source,
                count,
                machine_count,
                fixes,
                ..
            } => ShownRow {
                source_package: self.name_of(source),
                vulnerability: None,
                many: Some(Many {
                    count,
                    machine_count,
                    fixes,
                }),
            },
        };
        ShownGroup {
            group: one.group,
            count: one.count,
            more: one.more,
            rows: one.rows.into_iter().map(row).collect(),
        }
    }

    pub fn by_vulnerability(&self, filter: &Filter) -> Answer {
        let overview = self.overview(filter);
        let chosen = self.chosen(&overview.vulnerabilities, filter);
        let are_single = self.source_of(filter).is_some();
        let (place, groups) = page(&chosen, &self.ids, are_single, filter.page);
        json(ByVulnerability {
            counts: Counts::of(&chosen),
            accepted_count: self.accepted_count(&overview, filter),
            systems: self.systems(),
            machines: self.machine_counts(),
            place,
            groups: groups
                .into_iter()
                .map(|one| self.shown_group(one, &overview))
                .collect(),
        })
    }

    fn by_machine(&self, filter: &Filter) -> Answer {
        let overview = self.overview(filter);
        let numbers = overview.of_machines(self.machines.len(), |one| has_state(one, filter.state));
        let rows = self.machines.iter().zip(numbers);
        let mut rows: Vec<_> = rows.filter(|(_, numbers)| numbers.findings > 0).collect();
        rows.sort_by_key(
            |(
                machine,
                Numbers {
                    attention,
                    findings,
                },
            )| {
                (
                    Reverse(*attention),
                    Reverse(*findings),
                    &machine.name,
                    machine.id,
                )
            },
        );
        let place = Place::new(filter.page, rows.len());
        json(ByMachine {
            counts: Counts::of(&self.chosen(&overview.vulnerabilities, filter)),
            accepted_count: self.accepted_count(&overview, filter),
            systems: self.systems(),
            machines: self.machine_counts(),
            rows: place.rows(rows).into_iter().map(MachineRow::from).collect(),
            place,
        })
    }
}

/// The calculation needs the CPU, so it keeps no other answer waiting.
pub async fn calculate(
    pool: &PgPool,
    lists: &ShortLists,
    about: About<'_>,
    answer: impl FnOnce(&Moment) -> Answer + Send + 'static,
) -> Answer {
    let read = async {
        let moment = Moment::read(pool, lists, about).await?;
        let answer = tokio::task::spawn_blocking(move || answer(&moment)).await;
        answer.map_err(|_| Error::Database("a calculation failed".to_owned()))?
    };
    in_time(read).await
}

/// NOTE: without the scope from the access check, axum does not run this. Now the only scope is all Machines.
pub async fn by_vulnerability(
    State(pool): State<PgPool>,
    Extension(_scope): Extension<Scope>,
    Extension(lists): Extension<ShortLists>,
    asked: Result<Query<Asked>, QueryRejection>,
) -> Answer {
    let filter = Filter::read(asked)?;
    let (filter_state, search) = (filter.state, filter.search.clone());
    let answer = move |moment: &Moment| moment.by_vulnerability(&filter);
    let about = About::States(filter_state.to_read(), search.as_deref());
    calculate(&pool, &lists, about, answer).await
}

/// NOTE: without the scope from the access check, axum does not run this. Now the only scope is all Machines.
pub async fn by_machine(
    State(pool): State<PgPool>,
    Extension(_scope): Extension<Scope>,
    Extension(lists): Extension<ShortLists>,
    asked: Result<Query<Asked>, QueryRejection>,
) -> Answer {
    let filter = Filter::read_without_group(asked)?;
    let (filter_state, search) = (filter.state, filter.search.clone());
    let answer = move |moment: &Moment| moment.by_machine(&filter);
    let about = About::States(filter_state.to_read(), search.as_deref());
    calculate(&pool, &lists, about, answer).await
}

#[cfg(test)]
pub mod tests;
