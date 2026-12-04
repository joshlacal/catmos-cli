//! Bluesky block record (`app.bsky.graph.block`) helpers.
//!
//! Minimal bridge to `com.atproto.repo.*` endpoints on the user's PDS so the
//! CLI can create, delete, and list the authenticated user's own block records.
//! Used by the `catmos block add|remove|list` subcommands and by startup
//! reconciliation to auto-leave MLS groups containing blocked users.
//!
//! Routing:
//! - CAB sessions sign requests to the account PDS with DPoP.
//! - Legacy OAuth sessions go through nest (`nest_url`), which already understands
//!   `com.atproto.repo.createRecord` / `deleteRecord` and will signal the
//!   moderation cache on the server side.
//! - AppPassword sessions go directly to the user's PDS (`pds_url`).

use serde::Deserialize;

use crate::error::{CatmosError, Result};

use super::service::ChatService;

const BLOCK_COLLECTION: &str = "app.bsky.graph.block";

#[derive(Debug, Deserialize)]
struct CreateRecordResp {
    uri: String,
    #[allow(dead_code)]
    #[serde(default)]
    cid: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ListRecordsResp {
    #[serde(default)]
    records: Vec<ListRecordEntry>,
    #[serde(default)]
    cursor: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ListRecordEntry {
    uri: String,
    #[serde(default)]
    value: serde_json::Value,
}

impl ChatService {
    /// Publish an `app.bsky.graph.block` record for `subject_did`.
    ///
    /// Returns the AT-URI of the created record. Callers should verify there
    /// isn't already a block via `list_own_blocks` if they want dedup.
    pub async fn create_block(&self, subject_did: &str) -> Result<String> {
        let body = serde_json::json!({
            "repo": self.did(),
            "collection": BLOCK_COLLECTION,
            "record": {
                "$type": BLOCK_COLLECTION,
                "subject": subject_did,
                "createdAt": chrono::Utc::now().to_rfc3339(),
            }
        });

        let parsed: CreateRecordResp = self
            .xrpc_procedure("com.atproto.repo.createRecord", &body)
            .await?;
        Ok(parsed.uri)
    }

    /// Delete all `app.bsky.graph.block` records whose subject is `subject_did`.
    ///
    /// Returns the number of records deleted. The ATProto data model allows
    /// multiple block records per subject (one per rkey), so we iterate.
    pub async fn remove_block(&self, subject_did: &str) -> Result<usize> {
        let records = self.list_block_records().await?;
        let matches: Vec<String> = records
            .into_iter()
            .filter_map(|(rkey, subject)| (subject == subject_did).then_some(rkey))
            .collect();

        if matches.is_empty() {
            return Ok(0);
        }

        let mut deleted = 0usize;
        let mut failure = None;
        for rkey in &matches {
            match self.delete_block_record(rkey).await {
                Ok(()) => deleted += 1,
                Err(error) => {
                    tracing::warn!("delete block rkey={rkey} failed: {error}");
                    failure = Some(error);
                }
            }
        }
        if let Some(error) = failure {
            let permission = if matches!(self.auth, crate::auth::AuthMethod::Cab { .. }) {
                " Removing a block requires OAuth delete access to app.bsky.graph.block. If this profile only authorized block creation, run `catmos login` again and retry."
            } else {
                ""
            };
            return Err(CatmosError::Xrpc(format!(
                "Removed {deleted} of {} block records. {error}.{permission}",
                matches.len()
            )));
        }
        Ok(deleted)
    }

    /// List the subject DIDs of all block records authored by this account.
    pub async fn list_own_blocks(&self) -> Result<Vec<String>> {
        Ok(self
            .list_block_records()
            .await?
            .into_iter()
            .map(|(_rkey, subject)| subject)
            .collect())
    }

    /// Internal: return (rkey, subject_did) for every block record.
    async fn list_block_records(&self) -> Result<Vec<(String, String)>> {
        let mut out = Vec::new();
        let mut cursor: Option<String> = None;
        loop {
            let page = self.list_block_records_page(cursor.as_deref()).await?;
            for entry in page.records {
                let rkey = entry
                    .uri
                    .rsplit('/')
                    .next()
                    .unwrap_or(&entry.uri)
                    .to_string();
                let subject = entry
                    .value
                    .get("subject")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
                if let Some(subject) = subject {
                    out.push((rkey, subject));
                }
            }
            match page.cursor {
                Some(c) if !c.is_empty() => cursor = Some(c),
                _ => break,
            }
        }
        Ok(out)
    }

    async fn list_block_records_page(&self, cursor: Option<&str>) -> Result<ListRecordsResp> {
        let did = self.did().to_string();
        let limit = "100".to_string();

        let mut params: Vec<(&str, &str)> = vec![
            ("repo", did.as_str()),
            ("collection", BLOCK_COLLECTION),
            ("limit", limit.as_str()),
        ];
        if let Some(c) = cursor {
            params.push(("cursor", c));
        }

        self.xrpc_query("com.atproto.repo.listRecords", &params)
            .await
    }

    async fn delete_block_record(&self, rkey: &str) -> Result<()> {
        let body = serde_json::json!({
            "repo": self.did(),
            "collection": BLOCK_COLLECTION,
            "rkey": rkey,
        });

        self.xrpc_exchange(
            "com.atproto.repo.deleteRecord",
            &[],
            Some(&serde_json::to_vec(&body)?),
        )
        .await?;
        Ok(())
    }
}
