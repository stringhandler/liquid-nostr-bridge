//! Durable bridge state.
//!
//! SQLite is the source of truth: it records which outputs have already been turned
//! into events, so a restart republishes nothing, and it retains the events themselves
//! so the local relay can answer queries for things discovered before it booted.

use std::path::Path;

use anyhow::{Context, Result};
use elements::OutPoint;
use nostr::{Event, JsonUtil};
use rusqlite::{params, Connection};

pub struct Store {
    conn: Connection,
}

impl Store {
    pub fn open(dir: &Path) -> Result<Self> {
        std::fs::create_dir_all(dir)
            .with_context(|| format!("could not create {}", dir.display()))?;
        let path = dir.join("bridge.sqlite");
        let conn = Connection::open(&path)
            .with_context(|| format!("could not open {}", path.display()))?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             CREATE TABLE IF NOT EXISTS published (
                outpoint   TEXT PRIMARY KEY,
                event_id   TEXT NOT NULL,
                height     INTEGER NOT NULL,
                event_json TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                forwarded  INTEGER NOT NULL DEFAULT 0
             );
             CREATE INDEX IF NOT EXISTS published_event_id ON published(event_id);",
        )
        .context("could not initialise the database schema")?;
        Ok(Store { conn })
    }

    /// Whether this output has already been turned into an event.
    pub fn is_published(&self, outpoint: &OutPoint) -> Result<bool> {
        let n: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM published WHERE outpoint = ?1",
            params![outpoint.to_string()],
            |r| r.get(0),
        )?;
        Ok(n > 0)
    }

    /// Record an output as published. Idempotent, so a crash between publishing and
    /// recording costs at most one duplicate rather than a loop.
    ///
    /// `forwarded` is tracked separately from discovery: an event that is stored and
    /// served locally but that no relay accepted stays queued for retry, rather than
    /// being quietly dropped.
    pub fn record(
        &self,
        outpoint: &OutPoint,
        height: u32,
        event: &Event,
        forwarded: bool,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO published
                (outpoint, event_id, height, event_json, created_at, forwarded)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                outpoint.to_string(),
                event.id.to_hex(),
                height,
                event.as_json(),
                event.created_at.as_secs() as i64,
                forwarded as i64,
            ],
        )?;
        Ok(())
    }

    /// Events that were discovered but that no relay has accepted yet.
    pub fn pending_forward(&self) -> Result<Vec<(String, Event)>> {
        let mut stmt = self.conn.prepare(
            "SELECT outpoint, event_json FROM published WHERE forwarded = 0 \
             ORDER BY created_at ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })?;

        let mut pending = Vec::new();
        for row in rows {
            let (outpoint, json) = row?;
            match Event::from_json(&json) {
                Ok(event) => pending.push((outpoint, event)),
                Err(e) => log::warn!("{outpoint}: stored event is unparseable: {e}"),
            }
        }
        Ok(pending)
    }

    pub fn mark_forwarded(&self, outpoint: &str) -> Result<()> {
        self.conn.execute(
            "UPDATE published SET forwarded = 1 WHERE outpoint = ?1",
            params![outpoint],
        )?;
        Ok(())
    }

    /// Every event recorded so far, oldest first, for repopulating the relay at boot.
    pub fn all_events(&self) -> Result<Vec<Event>> {
        let mut stmt = self
            .conn
            .prepare("SELECT event_json FROM published ORDER BY created_at ASC")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;

        let mut events = Vec::new();
        for row in rows {
            let json = row?;
            match Event::from_json(&json) {
                Ok(e) => events.push(e),
                // A row we can no longer parse should not stop the service starting.
                Err(e) => log::warn!("skipping unparseable stored event: {e}"),
            }
        }
        Ok(events)
    }

    pub fn count(&self) -> Result<i64> {
        Ok(self
            .conn
            .query_row("SELECT COUNT(*) FROM published", [], |r| r.get(0))?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nostr::prelude::*;
    use std::str::FromStr;

    fn event(content: &str) -> Event {
        EventBuilder::text_note(content)
            .sign_with_keys(&Keys::generate())
            .unwrap()
    }

    fn outpoint() -> OutPoint {
        OutPoint::from_str(
            "0000000000000000000000000000000000000000000000000000000000000001:0",
        )
        .unwrap()
    }

    #[test]
    fn records_and_recalls() {
        let dir = tempdir();
        let store = Store::open(&dir).unwrap();
        let op = outpoint();
        let ev = event("hello");

        assert!(!store.is_published(&op).unwrap());
        store.record(&op, 100, &ev, true).unwrap();
        assert!(store.is_published(&op).unwrap());
        assert_eq!(store.count().unwrap(), 1);
        assert_eq!(store.all_events().unwrap()[0].id, ev.id);
    }

    /// Success criterion 4: a restart must republish nothing.
    #[test]
    fn survives_reopen() {
        let dir = tempdir();
        let op = outpoint();
        let ev = event("persisted");
        {
            let store = Store::open(&dir).unwrap();
            store.record(&op, 1, &ev, true).unwrap();
        }
        let reopened = Store::open(&dir).unwrap();
        assert!(reopened.is_published(&op).unwrap());
        assert_eq!(reopened.all_events().unwrap().len(), 1);
    }

    /// A failed forward must stay queued, not be silently dropped.
    #[test]
    fn unforwarded_events_stay_pending() {
        let dir = tempdir();
        let store = Store::open(&dir).unwrap();
        let op = outpoint();
        let ev = event("not yet forwarded");

        store.record(&op, 1, &ev, false).unwrap();
        let pending = store.pending_forward().unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].1.id, ev.id);

        store.mark_forwarded(&pending[0].0).unwrap();
        assert!(store.pending_forward().unwrap().is_empty());
    }

    #[test]
    fn recording_twice_is_idempotent() {
        let dir = tempdir();
        let store = Store::open(&dir).unwrap();
        let op = outpoint();
        let ev = event("once");
        store.record(&op, 1, &ev, true).unwrap();
        store.record(&op, 1, &ev, true).unwrap();
        assert_eq!(store.count().unwrap(), 1);
    }

    fn tempdir() -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!(
            "lrp-store-test-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&p);
        p
    }
}
