//! Which steps an evaluation has, and with which Inventory. New data comes first with the last evaluated one, and then a new report.

use uuid::Uuid;

use crate::inventory::{Evaluated, Software};
use crate::vulndata::Assessment;

/// An Inventory with what the data says about its packages.
pub struct Assessed<'a> {
    pub software: &'a Software,
    pub assessment: Assessment,
}

/// The steps of one evaluation, which run in this order. At least one is there.
pub struct Steps<'a> {
    /// New data, with the last evaluated Inventory.
    pub data: Option<&'a Assessed<'a>>,
    /// The last report, also when nothing is new, because another version of Infra can evaluate it in another way.
    pub report: Option<&'a Assessed<'a>>,
    /// Only a report that no evaluation used yet proves a fix.
    pub is_report_new: bool,
}

/// What is new for a Machine since its last evaluation.
#[derive(Debug, Eq, PartialEq)]
pub struct New {
    pub is_data_new: bool,
    pub is_report_new: bool,
    /// Whether the step for the data needs the evaluated Inventory and not the one of the report.
    pub needs_older: bool,
}

impl New {
    /// `last_data` is the data of the last evaluation, and the outer `None` is no evaluation. `data` is the one of now.
    pub fn of(
        last_data: Option<Option<Uuid>>,
        data: Option<Uuid>,
        evaluated: Option<Evaluated>,
    ) -> Self {
        // Without an evaluation, nobody knows which data the evaluated Inventory had.
        let is_data_new =
            last_data.map_or_else(|| evaluated.is_some(), |last_data| last_data != data);
        let is_report_new = evaluated.is_none_or(|last| !last.is_this_report);
        let has_older = evaluated.is_some_and(|last| !last.has_these_facts);
        Self {
            is_data_new,
            is_report_new,
            needs_older: is_data_new && is_report_new && has_older,
        }
    }

    pub const fn has_report_step(&self) -> bool {
        self.is_report_new || !self.is_data_new
    }
}

impl Steps<'_> {
    /// Whether the vendor gives no more security updates, by the last step that says it. Without a package of the vendor, the last
    /// answer stays.
    pub fn is_release_ended(&self, was_ended: Option<bool>) -> bool {
        let of = |step: Option<&Assessed>| step?.assessment.is_release_ended;
        let is_ended = of(self.report).or_else(|| of(self.data));
        is_ended.or(was_ended).unwrap_or(false)
    }
}

#[cfg(test)]
mod tests {
    use super::super::evaluate::tests::planted::Machine;
    use super::*;

    const OLD: Option<Uuid> = Some(Uuid::from_u128(1));
    const NOW: Option<Uuid> = Some(Uuid::from_u128(2));

    #[test]
    fn each_step_runs_only_when_its_input_is_new() {
        let last = |is_this_report, has_these_facts| {
            Some(Evaluated {
                is_this_report,
                has_these_facts,
            })
        };
        // The data is new, the report is new, the older Inventory is necessary, and the report has a step.
        for (last_data, evaluated, expected, why) in [
            (None, None, [false, true, false, true], "the first report"),
            (
                Some(NOW),
                last(true, true),
                [false, false, false, true],
                "a start",
            ),
            (
                Some(OLD),
                last(true, true),
                [true, false, false, false],
                "data",
            ),
            (
                Some(None),
                last(true, true),
                [true, false, false, false],
                "the first data",
            ),
            (
                Some(NOW),
                last(false, false),
                [false, true, false, true],
                "a report",
            ),
            (
                Some(OLD),
                last(false, true),
                [true, true, false, true],
                "both, the same facts",
            ),
            (
                Some(OLD),
                last(false, false),
                [true, true, true, true],
                "both",
            ),
            (
                Some(OLD),
                None,
                [true, true, false, true],
                "the first start of this version",
            ),
            (
                None,
                last(false, false),
                [true, true, true, true],
                "a record without a report before",
            ),
        ] {
            let new = New::of(last_data, NOW, evaluated);
            let steps = [
                new.is_data_new,
                new.is_report_new,
                new.needs_older,
                new.has_report_step(),
            ];
            assert_eq!(steps, expected, "{why}");
        }
    }

    #[test]
    fn the_last_step_says_if_the_release_ended() {
        let software = Machine::software(None);
        let assessed = |is_release_ended| Assessed {
            software: &software,
            assessment: Assessment {
                data_version: NOW,
                is_release_ended,
                answers: Vec::new(),
            },
        };
        for (data, report, was_ended, expected) in [
            (Some(true), Some(false), Some(true), false),
            (Some(true), None, None, true),
            (None, None, Some(true), true),
            (None, None, None, false),
        ] {
            let steps = [data, report].map(assessed);
            let steps = Steps {
                data: Some(&steps[0]),
                report: Some(&steps[1]),
                is_report_new: true,
            };
            assert_eq!(steps.is_release_ended(was_ended), expected);
        }
    }
}
