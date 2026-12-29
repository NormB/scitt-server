// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
use std::path::Path;

use rusqlite::{Connection, params_from_iter, types::Value};
use scitt::tree::Hash;

use super::{Signed, copy};
use crate::{Error, files};

/// An entry of a copy.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Found {
    /// Its number in the log.
    pub number: u64,
    /// Its identifier.
    pub id: Hash,
    /// The time of its registration, as the operator says it, in seconds since
    /// 1970.
    pub time: u64,
    /// Who signed the statement, or the name of the log.
    pub issuer: String,
    /// What it is about.
    pub subject: String,
}

/// What to look for in a copy. An entry has to fit all that is set.
#[derive(Debug, Clone, Default)]
pub struct Filter {
    issuer: Option<String>,
    subject: Option<String>,
    digest: Option<Vec<u8>>,
    id: Option<Hash>,
}

impl Filter {
    /// Entries of this issuer.
    #[must_use]
    pub fn issuer(mut self, name: &str) -> Self {
        self.issuer = Some(name.to_owned());
        self
    }

    /// Entries about this subject. With `*` at its end it stands for all
    /// subjects that begin so. Together with an issuer, each entry of the issuer
    /// is looked at, which takes a while if there are many.
    #[must_use]
    pub fn subject(mut self, subject: &str) -> Self {
        self.subject = Some(subject.to_owned());
        self
    }

    /// Entries about what has this digest. Its length says of which hash it is, and
    /// only statements with a digest of this hash are found.
    #[must_use]
    pub fn digest(mut self, digest: &[u8]) -> Self {
        self.digest = Some(digest.to_vec());
        self
    }

    /// The entry with this identifier.
    #[must_use]
    pub const fn id(mut self, id: Hash) -> Self {
        self.id = Some(id);
        self
    }

    /// The query with its values, for the entries below `size`.
    fn query(&self, size: u64) -> Result<(String, Vec<Value>), Error> {
        let size = i64::try_from(size).map_err(|_| Error::new("the copy is too large"))?;
        let mut conditions = vec!["claim.number < ?1".to_owned()];
        let mut values = vec![Value::Integer(size)];
        let mut add = |condition: &str, value| {
            values.push(value);
            conditions.push(format!("{condition} ?{}", values.len()));
        };
        // Every query goes through an index in its order, so that the first entry
        // comes at once and nothing is sorted.
        let mut order = "claim.number";
        // Few entries have one digest, and an issuer can have most of the log: the
        // plus keeps SQLite from the index of the other column.
        let (issuer_is, subject_from, subject_to, subject_is) = if self.digest.is_some() {
            ("+issuer =", "+subject >=", "+subject <", "+subject =")
        } else {
            ("issuer =", "subject >=", "subject <", "subject =")
        };
        if let Some(digest) = &self.digest {
            add("digest =", Value::Blob(digest.clone()));
        }
        if let Some(issuer) = &self.issuer {
            add(issuer_is, Value::Text(issuer.clone()));
        }
        if let Some(subject) = self.subject.as_deref().filter(|subject| *subject != "*") {
            if let Some(start) = subject.strip_suffix('*') {
                if self.issuer.is_none() && self.digest.is_none() && self.id.is_none() {
                    order = "subject, claim.number";
                }
                add(subject_from, Value::Text(start.to_owned()));
                if let Some(end) = after_all(start) {
                    add(subject_to, Value::Text(end));
                }
            } else {
                add(subject_is, Value::Text(subject.to_owned()));
            }
        }
        if let Some(id) = &self.id {
            add("id =", Value::Blob(id.to_vec()));
        }
        let conditions = conditions.join(" AND ");
        let sql = format!("{SELECT} WHERE {conditions} ORDER BY {order}");
        Ok((sql, values))
    }
}

/// The first text after all that begin with `start`, `None` if there is none.
fn after_all(start: &str) -> Option<String> {
    let mut end = start.to_owned();
    while let Some(last) = end.pop() {
        if let Some(next) = (last..=char::MAX).nth(1) {
            end.push(next);
            return Some(end);
        }
    }
    None
}

const SELECT: &str = "SELECT claim.number, id, time, issuer, subject
    FROM claim JOIN entry ON entry.number = claim.number";

fn found(row: &rusqlite::Row<'_>) -> rusqlite::Result<Found> {
    Ok(Found {
        number: row.get(0)?,
        id: row.get(1)?,
        time: row.get(2)?,
        issuer: row.get(3)?,
        subject: row.get(4)?,
    })
}

/// The entries from `first` on up to `size`, in order.
pub(crate) fn claims_after(
    db: &Connection,
    first: u64,
    size: u64,
    mut each: impl FnMut(&Found) -> Result<(), Error>,
) -> Result<(), Error> {
    let sql =
        format!("{SELECT} WHERE claim.number >= ?1 AND claim.number < ?2 ORDER BY claim.number");
    let mut query = db.prepare(&sql)?;
    let mut rows = query.query([first, size])?;
    while let Some(row) = rows.next()? {
        each(&found(row)?)?;
    }
    Ok(())
}

/// How new the copy is in which [`search`] looked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SearchedCopy {
    size: u64,
    time: u64,
}

impl SearchedCopy {
    /// The number of entries.
    #[must_use]
    pub const fn size(self) -> u64 {
        self.size
    }

    /// The time of the newest checkpoint, in seconds since 1970. What was logged
    /// later is not in the copy.
    #[must_use]
    pub const fn time(self) -> u64 {
        self.time
    }
}

/// Looks in the copy that [`follow`](super::follow()) keeps in `directory`, without a
/// network, and gives `each` what it finds, in the order of the log. For the
/// beginning of a subject alone the order is that of the subjects. `follow` can run
/// meanwhile.
///
/// # Errors
///
/// [`Error`] if there is no copy with a checkpoint, or if `each` fails.
pub fn search(
    directory: &Path,
    filter: &Filter,
    mut each: impl FnMut(&Found) -> std::io::Result<()>,
) -> Result<SearchedCopy, Error> {
    let path = directory.join(files::COPY);
    if !files::is_file(&path)? {
        return Err(Error::new(format!("{}: there is no copy of a log", directory.display())));
    }
    let db = copy::open_to_read(&path)?;
    if filter.digest.is_some() && !copy::has_digests(&db)? {
        return Err(Error::new(
            "an older version made this copy, and it has no digests: run scitt-server follow once, \
             which adds them",
        ));
    }
    let newest = newest(&db)?;
    let (sql, values) = filter.query(newest.size)?;
    let mut query = db.prepare(&sql)?;
    let mut rows = query.query(params_from_iter(values))?;
    while let Some(row) = rows.next()? {
        each(&found(row)?).map_err(|error| Error::new(format!("the output: {error}")))?;
    }
    Ok(SearchedCopy { size: newest.size, time: newest.time })
}

/// The newest checkpoint of a copy.
pub(crate) fn newest(db: &Connection) -> Result<Signed, Error> {
    let none = || Error::new("the copy has not reached a checkpoint yet: run follow again");
    let key = copy::key(db)?.ok_or_else(none)?;
    Signed::read(crate::store::checkpoint_of(db, None)?.ok_or_else(none)?, &key)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// SRV-734: no query reads the whole copy, or sorts what it finds.
    #[test]
    fn a_search_uses_an_index() {
        let db = Connection::open_in_memory().expect("a database");
        db.execute_batch(crate::store::TABLES).expect("the tables");
        db.execute_batch(copy::TABLES).expect("the tables");
        for filter in [
            Filter::default().issuer("a"),
            Filter::default().subject("a"),
            Filter::default().subject("a*"),
            Filter::default().subject("*"),
            Filter::default().issuer("a").subject("*"),
            Filter::default().id([1; 32]),
            Filter::default().issuer("a").subject("b*"),
            Filter::default().digest(&[1; 32]),
            Filter::default().digest(&[1; 32]).issuer("a").subject("b"),
            Filter::default().digest(&[1; 32]).subject("b*"),
        ] {
            let (sql, values) = filter.query(1000).expect("a query");
            let mut query = db.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).expect("a plan");
            let row = |row: &rusqlite::Row<'_>| row.get::<_, String>(3);
            let plan = query.query_map(params_from_iter(values), row).expect("a plan");
            let plan = plan.collect::<Result<Vec<_>, _>>().expect("a plan").join("; ");
            assert!(!plan.contains("SCAN"), "{filter:?}: {plan}");
            assert!(!plan.contains("TEMP B-TREE"), "{filter:?}: {plan}");
            let by_number = plan.contains("claim USING INTEGER PRIMARY KEY (rowid<?)");
            let is_all = filter.subject.as_deref() == Some("*") && filter.issuer.is_none();
            assert_eq!(by_number, is_all, "{filter:?}: {plan}");
            let by_digest = plan.contains("claim USING INDEX claim_digest (digest=?");
            assert_eq!(by_digest, filter.digest.is_some(), "{filter:?}: {plan}");
        }
    }

    #[test]
    fn the_end_of_a_beginning_is_after_every_text_with_it() {
        for (start, end) in [
            ("a", Some("b")),
            ("", None),
            ("a\u{d7ff}", Some("a\u{e000}")),
            ("a\u{10ffff}", Some("b")),
            ("\u{10ffff}", None),
        ] {
            assert_eq!(after_all(start).as_deref(), end, "{start:?}");
        }
    }
}
