//! Provider layer for the Rust-side Bitcoin scanner pipeline.

use crate::bitcoin::types::{PrevoutMetadata, RawTxScanRequest, ScanSummary, SignatureRecord};
use anyhow::{bail, Context, Result};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use std::collections::HashSet;
use std::process::Command;

const DEFAULT_EXPLORER_BASE_URLS: [&str; 2] =
    ["https://mempool.space/api", "https://blockstream.info/api"];

pub trait SignatureRecordProvider {
    fn name(&self) -> &'static str;
    fn load_records(&self, target: &str) -> Result<Vec<SignatureRecord>>;
}

#[derive(Debug, Clone, Default)]
pub struct JsonFileRecordProvider;

impl SignatureRecordProvider for JsonFileRecordProvider {
    fn name(&self) -> &'static str {
        "json-file"
    }

    fn load_records(&self, target: &str) -> Result<Vec<SignatureRecord>> {
        let content = std::fs::read_to_string(target)?;
        Ok(serde_json::from_str(&content)?)
    }
}

pub trait RawTxRecordProvider {
    fn name(&self) -> &'static str;
    fn load_requests(&self, target: &str) -> Result<Vec<RawTxScanRequest>>;
}

#[derive(Debug, Clone, Default)]
pub struct JsonRawTxRecordProvider;

impl RawTxRecordProvider for JsonRawTxRecordProvider {
    fn name(&self) -> &'static str {
        "rawtx-json"
    }

    fn load_requests(&self, target: &str) -> Result<Vec<RawTxScanRequest>> {
        let content = std::fs::read_to_string(target)?;
        Ok(serde_json::from_str(&content)?)
    }
}

pub trait ExplorerTransport {
    fn get_text(&self, url: &str) -> Result<String>;
}

#[derive(Debug, Clone, Default)]
pub struct CurlExplorerTransport;

impl ExplorerTransport for CurlExplorerTransport {
    fn get_text(&self, url: &str) -> Result<String> {
        let output = Command::new("curl")
            .args([
                "--silent",
                "--show-error",
                "--fail",
                "--location",
                "--retry",
                "3",
                "--connect-timeout",
                "8",
                "--max-time",
                "20",
                url,
            ])
            .output()
            .with_context(|| format!("failed to spawn curl for {url}"))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            bail!("curl request failed for {url}: {stderr}");
        }

        Ok(String::from_utf8(output.stdout)
            .with_context(|| format!("explorer response was not UTF-8 for {url}"))?
            .trim()
            .to_string())
    }
}

#[derive(Debug, Clone)]
pub struct ExplorerRawTxProvider<T = CurlExplorerTransport> {
    base_urls: Vec<String>,
    transport: T,
}

impl Default for ExplorerRawTxProvider<CurlExplorerTransport> {
    fn default() -> Self {
        Self::new(
            DEFAULT_EXPLORER_BASE_URLS
                .iter()
                .map(|value| value.to_string())
                .collect(),
        )
    }
}

impl ExplorerRawTxProvider<CurlExplorerTransport> {
    pub fn new(base_urls: Vec<String>) -> Self {
        Self::new_with_transport(base_urls, CurlExplorerTransport)
    }
}

impl<T> ExplorerRawTxProvider<T> {
    pub fn new_with_transport(base_urls: Vec<String>, transport: T) -> Self {
        let mut urls = Vec::new();
        let mut seen = HashSet::new();
        for base_url in base_urls {
            let normalized = base_url.trim().trim_end_matches('/').to_string();
            if normalized.is_empty() || !seen.insert(normalized.clone()) {
                continue;
            }
            urls.push(normalized);
        }
        if urls.is_empty() {
            urls = DEFAULT_EXPLORER_BASE_URLS
                .iter()
                .map(|value| value.to_string())
                .collect();
        }
        Self {
            base_urls: urls,
            transport,
        }
    }
}

impl<T: ExplorerTransport> ExplorerRawTxProvider<T> {
    fn api_get_text(&self, path: &str) -> Result<String> {
        let mut errors = Vec::new();
        for base_url in &self.base_urls {
            let url = format!("{base_url}{path}");
            match self.transport.get_text(&url) {
                Ok(body) => return Ok(body),
                Err(err) => errors.push(format!("{base_url}: {err}")),
            }
        }
        bail!("{}", errors.join(" | "))
    }

    fn api_get_json<D: DeserializeOwned>(&self, path: &str) -> Result<D> {
        let body = self.api_get_text(path)?;
        serde_json::from_str(&body).with_context(|| format!("invalid explorer JSON for {path}"))
    }
}

impl<T: ExplorerTransport> RawTxRecordProvider for ExplorerRawTxProvider<T> {
    fn name(&self) -> &'static str {
        "explorer"
    }

    fn load_requests(&self, target: &str) -> Result<Vec<RawTxScanRequest>> {
        let address = target.trim();
        if address.is_empty() {
            bail!("address target is empty");
        }

        let mut requests = Vec::new();
        let mut seen_txids = HashSet::new();
        let mut last_txid: Option<String> = None;
        let mut page_index = 0usize;
        let mut tx_seen = 0usize;
        let mut matched_total = 0usize;

        loop {
            let suffix = match last_txid.as_deref() {
                Some(txid) => format!("/address/{address}/txs/chain/{txid}"),
                None => format!("/address/{address}/txs/chain"),
            };
            let page: Vec<ExplorerAddressTx> = self.api_get_json(&suffix)?;
            if page.is_empty() {
                break;
            }
            page_index += 1;
            tx_seen += page.len();
            let mut matched_in_page = 0usize;

            for tx in &page {
                let spends_target = tx.vin.iter().any(|vin| {
                    vin.prevout
                        .as_ref()
                        .and_then(|prevout| prevout.scriptpubkey_address.as_deref())
                        == Some(address)
                });
                if !spends_target || !seen_txids.insert(tx.txid.clone()) {
                    continue;
                }
                matched_in_page += 1;
                matched_total += 1;

                let rawtx = self
                    .api_get_text(&format!("/tx/{}/hex", tx.txid))
                    .with_context(|| format!("failed to fetch rawtx for {}", tx.txid))?;

                requests.push(RawTxScanRequest {
                    rawtx,
                    txid: Some(tx.txid.clone()),
                    address: Some(address.to_string()),
                    timestamp: tx.status.as_ref().and_then(|status| status.block_time),
                    block_height: tx.status.as_ref().and_then(|status| status.block_height),
                    provider: Some(self.name().to_string()),
                    prevouts: tx
                        .vin
                        .iter()
                        .map(|vin| PrevoutMetadata {
                            scriptpubkey: vin
                                .prevout
                                .as_ref()
                                .and_then(|prevout| prevout.scriptpubkey.clone()),
                            value: vin.prevout.as_ref().and_then(|prevout| prevout.value),
                        })
                        .collect(),
                });
            }

            eprintln!(
                "[explorer] page {}: read {} txs total, {} matching spend txs on this page ({} queued)",
                page_index,
                tx_seen,
                matched_in_page,
                matched_total
            );

            last_txid = page.last().map(|tx| tx.txid.clone());
        }

        eprintln!(
            "[explorer] completed: {} matching spending txs queued for {}",
            requests.len(),
            address
        );

        Ok(requests)
    }
}

#[derive(Debug, Clone, Deserialize)]
struct ExplorerAddressTx {
    txid: String,
    #[serde(default)]
    vin: Vec<ExplorerVin>,
    #[serde(default)]
    status: Option<ExplorerStatus>,
}

#[derive(Debug, Clone, Deserialize)]
struct ExplorerVin {
    #[serde(default)]
    prevout: Option<ExplorerPrevout>,
}

#[derive(Debug, Clone, Deserialize)]
struct ExplorerPrevout {
    #[serde(default)]
    scriptpubkey: Option<String>,
    #[serde(default)]
    scriptpubkey_address: Option<String>,
    #[serde(default)]
    value: Option<u64>,
}

#[derive(Debug, Clone, Deserialize)]
struct ExplorerStatus {
    #[serde(default)]
    block_time: Option<u64>,
    #[serde(default)]
    block_height: Option<u64>,
}

pub fn load_records_with_summary<P: SignatureRecordProvider>(
    provider: &P,
    target: &str,
) -> Result<(Vec<SignatureRecord>, ScanSummary)> {
    let records = provider.load_records(target)?;
    let summary = ScanSummary {
        target: target.to_string(),
        records_total: records.len(),
        provider_name: provider.name().to_string(),
    };
    Ok((records, summary))
}

pub fn load_rawtx_requests_with_summary<P: RawTxRecordProvider>(
    provider: &P,
    target: &str,
) -> Result<(Vec<RawTxScanRequest>, ScanSummary)> {
    let requests = provider.load_requests(target)?;
    let summary = ScanSummary {
        target: target.to_string(),
        records_total: requests.len(),
        provider_name: provider.name().to_string(),
    };
    Ok((requests, summary))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    #[derive(Debug, Clone)]
    struct FakeTransport {
        responses: Arc<HashMap<String, String>>,
        calls: Arc<Mutex<Vec<String>>>,
    }

    impl FakeTransport {
        fn new(responses: HashMap<String, String>) -> Self {
            Self {
                responses: Arc::new(responses),
                calls: Arc::new(Mutex::new(Vec::new())),
            }
        }

        fn calls(&self) -> Vec<String> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl ExplorerTransport for FakeTransport {
        fn get_text(&self, url: &str) -> Result<String> {
            self.calls.lock().unwrap().push(url.to_string());
            self.responses
                .get(url)
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("missing fake response for {url}"))
        }
    }

    #[test]
    fn test_explorer_provider_loads_paginated_rawtx_requests() {
        let base = "https://mock.example/api";
        let address = "1RustExplorerDemo";
        let responses = HashMap::from([
            (
                format!("{base}/address/{address}/txs/chain"),
                r#"[
                  {
                    "txid":"tx-a",
                    "vin":[
                      {
                        "prevout":{
                          "scriptpubkey":"76a914111111111111111111111111111111111111111188ac",
                          "scriptpubkey_address":"1RustExplorerDemo",
                          "value":125000
                        }
                      }
                    ],
                    "status":{"block_time":1712345678,"block_height":840001}
                  }
                ]"#
                .to_string(),
            ),
            (
                format!("{base}/address/{address}/txs/chain/tx-a"),
                r#"[
                  {
                    "txid":"tx-b",
                    "vin":[
                      {
                        "prevout":{
                          "scriptpubkey":"00142222222222222222222222222222222222222222",
                          "scriptpubkey_address":"1RustExplorerDemo",
                          "value":250000
                        }
                      },
                      {
                        "prevout":{
                          "scriptpubkey":"76a914333333333333333333333333333333333333333388ac",
                          "scriptpubkey_address":"1OtherAddress",
                          "value":50000
                        }
                      }
                    ],
                    "status":{"block_time":1712345680,"block_height":840002}
                  }
                ]"#
                .to_string(),
            ),
            (
                format!("{base}/address/{address}/txs/chain/tx-b"),
                "[]".to_string(),
            ),
            (format!("{base}/tx/tx-a/hex"), "010000000001".to_string()),
            (format!("{base}/tx/tx-b/hex"), "020000000001".to_string()),
        ]);
        let transport = FakeTransport::new(responses);
        let provider =
            ExplorerRawTxProvider::new_with_transport(vec![base.to_string()], transport.clone());

        let requests = provider.load_requests(address).unwrap();
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0].txid.as_deref(), Some("tx-a"));
        assert_eq!(requests[0].provider.as_deref(), Some("explorer"));
        assert_eq!(requests[0].prevouts.len(), 1);
        assert_eq!(requests[0].prevouts[0].value, Some(125000));
        assert_eq!(requests[1].txid.as_deref(), Some("tx-b"));
        assert_eq!(requests[1].prevouts.len(), 2);
        assert_eq!(requests[1].block_height, Some(840002));

        let calls = transport.calls();
        assert!(calls
            .iter()
            .any(|url| url.ends_with("/address/1RustExplorerDemo/txs/chain")));
        assert!(calls.iter().any(|url| url.ends_with("/tx/tx-a/hex")));
        assert!(calls.iter().any(|url| url.ends_with("/tx/tx-b/hex")));
    }
}
