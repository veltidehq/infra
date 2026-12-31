//! A set of Machines with one bit for each, by its place in the list of all Machines.

#[derive(Clone, Debug, Default, PartialEq)]
pub struct MachineSet(Vec<u64>);

const BITS: usize = u64::BITS as usize;

impl MachineSet {
    pub fn insert(&mut self, place: usize) {
        let word = place / BITS;
        if self.0.len() <= word {
            self.0.resize(word + 1, 0);
        }
        self.0[word] |= 1 << (place % BITS);
    }

    pub fn len(&self) -> usize {
        self.0.iter().map(|word| word.count_ones() as usize).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.0.iter().all(|word| *word == 0)
    }

    /// Adds the other ones, and says how many of them are new.
    pub fn add(&mut self, others: &Self) -> usize {
        if self.0.len() < others.0.len() {
            self.0.resize(others.0.len(), 0);
        }
        let mut new = 0;
        for (own, other) in self.0.iter_mut().zip(&others.0) {
            new += (other & !*own).count_ones() as usize;
            *own |= other;
        }
        new
    }

    pub fn both(&self, others: &Self) -> Self {
        let both = self.0.iter().zip(&others.0).map(|(own, other)| own & other);
        Self(both.collect())
    }

    pub fn without(&self, others: &Self) -> Self {
        let others = others.0.iter().chain(std::iter::repeat(&0));
        let rest = self.0.iter().zip(others).map(|(own, other)| own & !other);
        Self(rest.collect())
    }

    /// The places, the lowest first.
    pub fn places(&self) -> impl Iterator<Item = usize> {
        self.0.iter().enumerate().flat_map(|(place, word)| {
            let mut rest = *word;
            std::iter::from_fn(move || {
                let next = (rest != 0).then(|| rest.trailing_zeros() as usize)?;
                rest &= rest - 1;
                Some(place * BITS + next)
            })
        })
    }
}

impl FromIterator<usize> for MachineSet {
    fn from_iter<T: IntoIterator<Item = usize>>(places: T) -> Self {
        let mut set = Self::default();
        places.into_iter().for_each(|place| set.insert(place));
        set
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_machine_counts_one_time() {
        let mut set: MachineSet = [0, 63, 64, 200, 64].into_iter().collect();
        assert_eq!(set.places().collect::<Vec<_>>(), [0, 63, 64, 200]);
        assert_eq!(set.add(&[1, 63, 500].into_iter().collect()), 2);
        assert_eq!(set.len(), 6);
        let few: MachineSet = [1, 2].into_iter().collect();
        assert_eq!(few.clone().add(&set), 5);
        for both in [set.both(&few), few.both(&set)] {
            assert_eq!(both.places().collect::<Vec<_>>(), [1]);
        }
        assert_eq!(few.without(&set).places().collect::<Vec<_>>(), [2]);
        assert_eq!(set.without(&few).len(), 5);
        assert!(set.both(&MachineSet::default()).is_empty());
        assert!(few.both(&[70].into_iter().collect()).is_empty());
    }
}
