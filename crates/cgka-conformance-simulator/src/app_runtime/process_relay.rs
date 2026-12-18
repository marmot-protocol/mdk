//! Process-backed relay ownership and control using retained-relay semantics.
use super::process_io::{ProcessClient, WireError};
use crate::relay_control::{RelayActionEvents, RelayActionExpectation, RelayControl};
use crate::{ScenarioMessageSelectorV2, SubjectError};
use nostr_sdk::local_relay::LocalRelay;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;

pub(crate) struct RelayProcess {
    client: ProcessClient,
    publications: std::sync::Mutex<Option<Vec<nostr::prelude::Event>>>,
    _root: TempDir,
}
#[derive(Clone)]
pub(crate) struct RelayBackend(Arc<RelayProcess>);

pub(crate) struct ProxyBackend(Arc<RelayProcess>);

impl RelayBackend {
    pub async fn start() -> Result<(Self, ProxyBackend, String), SubjectError> {
        let root = tempfile::Builder::new()
            .prefix("marmot-app-relay-")
            .tempdir()
            .map_err(super::environment_error)?;
        fs_private::create_dir_all_private(root.path()).map_err(super::environment_error)?;
        let client = ProcessClient::spawn("relay", root.path()).map_err(|e| e.subject())?;
        let url: String = client
            .call_async("initialize", json!({}))
            .await
            .map_err(|e| e.subject())?;
        let process = Arc::new(RelayProcess {
            client,
            publications: std::sync::Mutex::new(None),
            _root: root,
        });
        Ok((Self(process.clone()), ProxyBackend(process), url))
    }
    pub async fn shutdown(&self) -> Result<(), SubjectError> {
        if self
            .0
            .publications
            .lock()
            .expect("relay cache lock")
            .is_some()
        {
            return Ok(());
        }
        let publications = self.diagnostic_publications().await;
        let close = self.0.client.call_async::<()>("close", json!([])).await;
        let exit = self.0.client.reap();
        *self.0.publications.lock().expect("relay cache lock") = Some(publications?);
        close.map_err(|e| e.subject())?;
        exit.map_err(|e| e.subject())?;
        Ok(())
    }
    pub fn pid(&self) -> Option<u32> {
        Some(self.0.client.pid())
    }
    /// Every endpoint of the relay process; both proxy the same retained store.
    pub async fn relay_urls(&self) -> Result<Vec<String>, SubjectError> {
        self.remote("relay_urls", json!([])).await
    }
    pub async fn traffic(
        &self,
        since: &[u64],
        events: bool,
    ) -> Result<Vec<crate::relay_fault_proxy::RelayTrafficV1>, SubjectError> {
        self.remote("traffic", json!([since, events])).await
    }
    /// Admitted event ids and kinds in admission order.
    pub async fn publication_ids(&self) -> Result<Vec<(String, u16)>, SubjectError> {
        self.remote("publication_ids", json!([])).await
    }
    async fn remote<T: serde::de::DeserializeOwned + Send + 'static>(
        &self,
        method: &str,
        args: Value,
    ) -> Result<T, SubjectError> {
        self.0
            .client
            .call_async(method, args)
            .await
            .map_err(|e| e.subject())
    }
    pub async fn publication_cursor(&self) -> Result<usize, SubjectError> {
        self.remote("cursor", json!([])).await
    }
    pub async fn diagnostic_publications(
        &self,
    ) -> Result<Vec<nostr::prelude::Event>, SubjectError> {
        if let Some(events) = self
            .0
            .publications
            .lock()
            .expect("relay cache lock")
            .as_ref()
        {
            return Ok(events.clone());
        }
        self.remote("publications", json!([])).await
    }
    async fn wait(
        &self,
        mode: &str,
        action: &str,
        before: usize,
        e: RelayActionExpectation<'_>,
    ) -> Result<usize, SubjectError> {
        self.remote(
            "wait",
            json!([
                mode,
                action,
                before,
                e.include_welcomes,
                e.expected_publications,
                e.expected_event_ids,
                e.timeout.as_millis() as u64
            ]),
        )
        .await
    }
    /// Admitted action-addressable event ids since `before`; never waits.
    pub async fn action_publication_ids(
        &self,
        before: usize,
        include_welcomes: bool,
    ) -> Result<Vec<String>, SubjectError> {
        self.remote("action_publication_ids", json!([before, include_welcomes]))
            .await
    }
    pub async fn record_action_publication_ids(
        &self,
        action: &str,
        before: usize,
        include_welcomes: bool,
        event_ids: &BTreeSet<String>,
    ) -> Result<usize, SubjectError> {
        self.remote(
            "record_action_publication_ids",
            json!([action, before, include_welcomes, event_ids]),
        )
        .await
    }
    pub async fn wait_for_action_events(
        &self,
        action: &str,
        before: usize,
        e: RelayActionExpectation<'_>,
    ) -> Result<(), SubjectError> {
        self.wait("count", action, before, e).await.map(|_| ())
    }
    pub async fn wait_for_exact_action_events(
        &self,
        action: &str,
        before: usize,
        e: RelayActionExpectation<'_>,
    ) -> Result<(), SubjectError> {
        self.wait("exact", action, before, e).await.map(|_| ())
    }
    pub async fn wait_for_at_least_action_events(
        &self,
        action: &str,
        before: usize,
        e: RelayActionExpectation<'_>,
    ) -> Result<usize, SubjectError> {
        self.wait("at_least", action, before, e).await
    }
    pub async fn set_action_event_visibility(
        &self,
        selector: &ScenarioMessageSelectorV2,
        visible: bool,
    ) -> Result<(), SubjectError> {
        self.remote("visibility", json!([selector, visible])).await
    }
}
impl ProxyBackend {
    /// Withhold history requests from one endpoint's relay, or forward them.
    pub async fn stall_history(&self, endpoint: usize, stalled: bool) -> Result<(), SubjectError> {
        self.0
            .client
            .call_async("stall_history", json!([endpoint, stalled]))
            .await
            .map_err(|e| e.subject())
    }
    /// Serve `document` as one endpoint's NIP-11 document, or none.
    pub async fn set_information(
        &self,
        endpoint: usize,
        document: Option<String>,
    ) -> Result<(), SubjectError> {
        self.0
            .client
            .call_async("information", json!([endpoint, document]))
            .await
            .map_err(|e| e.subject())
    }
    pub async fn interrupt(&self, duration: Duration) -> Result<(u64, u64), SubjectError> {
        self.0
            .client
            .call_async("interrupt", json!([duration.as_millis() as u64]))
            .await
            .map_err(|e| e.subject())
    }
}
pub(super) struct RelayServer {
    _relay: LocalRelay,
    // Two endpoints over one retained store: every event is held by both.
    // The first is the default endpoint and the only one interrupted.
    proxies: [crate::relay_fault_proxy::RelayFaultProxy; 2],
    control: RelayControl,
    events: RelayActionEvents,
}
impl RelayServer {
    pub async fn start() -> Result<Self, WireError> {
        let control = RelayControl::new();
        let relay = control.relay_builder().build();
        relay
            .run()
            .await
            .map_err(|_| WireError::environment("app_relay_start_failed"))?;
        let url = relay.url().await.to_string();
        let upstream = url
            .strip_prefix("ws://")
            .and_then(|s| s.trim_end_matches('/').parse().ok())
            .ok_or_else(|| WireError::environment("app_relay_address_invalid"))?;
        let proxy = move || async move {
            crate::relay_fault_proxy::RelayFaultProxy::start(upstream)
                .await
                .map_err(|_| WireError::environment("app_relay_proxy_failed"))
        };
        Ok(Self {
            _relay: relay,
            proxies: [proxy().await?, proxy().await?],
            control,
            events: Default::default(),
        })
    }
    pub async fn handle(&mut self, method: &str, args: Value) -> Result<Value, WireError> {
        fn decode<T: serde::de::DeserializeOwned>(v: Value) -> Result<T, WireError> {
            serde_json::from_value(v)
                .map_err(|_| WireError::environment("app_process_invalid_arguments"))
        }
        fn encode<T: serde::Serialize>(v: T) -> Result<Value, WireError> {
            serde_json::to_value(v).map_err(|_| WireError::environment("app_process_result_encode"))
        }
        match method {
            "initialize" => encode(self.proxies[0].url()),
            "relay_urls" => encode(self.proxies.each_ref().map(|proxy| proxy.url())),
            "traffic" => {
                let (since, events): (Vec<u64>, bool) = decode(args)?;
                let first = |index: usize| since.get(index).copied().unwrap_or(0);
                let traffic =
                    |index: usize| self.proxies[index].traffic_since(first(index), events);
                encode([0, 1].map(traffic))
            }
            "stall_history" => {
                let (endpoint, stalled): (usize, bool) = decode(args)?;
                let proxy = self
                    .proxies
                    .get(endpoint)
                    .ok_or_else(|| WireError::environment("app_relay_endpoint_unknown"))?;
                proxy.stall_history(stalled);
                encode(())
            }
            "information" => {
                let (endpoint, document): (usize, Option<String>) = decode(args)?;
                let proxy = self
                    .proxies
                    .get(endpoint)
                    .ok_or_else(|| WireError::environment("app_relay_endpoint_unknown"))?;
                proxy.set_information(document);
                encode(())
            }
            "close" => encode(()),
            "cursor" => encode(self.control.publication_cursor().await),
            "publications" => encode(self.control.diagnostic_publications().await),
            "publication_ids" => encode(
                self.control
                    .diagnostic_publications()
                    .await
                    .iter()
                    .map(|event| (event.id.to_hex(), event.kind.as_u16()))
                    .collect::<Vec<_>>(),
            ),
            "wait" => {
                let (
                    mode,
                    action,
                    before,
                    include_welcomes,
                    expected_publications,
                    ids,
                    timeout_ms,
                ): (String, String, usize, bool, usize, Vec<String>, u64) = decode(args)?;
                if timeout_ms > 60_000 {
                    return Err(WireError::environment("app_relay_timeout_invalid"));
                }
                let e = RelayActionExpectation {
                    include_welcomes,
                    expected_publications,
                    expected_event_ids: &ids,
                    timeout: Duration::from_millis(timeout_ms),
                };
                let count = match mode.as_str() {
                    "exact" => {
                        self.control
                            .wait_for_exact_action_events(&mut self.events, &action, before, e)
                            .await
                            .map_err(super::relay_control_error)?;
                        0
                    }
                    "count" => {
                        self.control
                            .wait_for_action_events(&mut self.events, &action, before, e)
                            .await
                            .map_err(super::relay_control_error)?;
                        0
                    }
                    "at_least" => self
                        .control
                        .wait_for_at_least_action_events(&mut self.events, &action, before, e)
                        .await
                        .map_err(super::relay_control_error)?,
                    _ => return Err(WireError::environment("app_relay_wait_mode_invalid")),
                };
                encode(count)
            }
            "action_publication_ids" => {
                let (before, include_welcomes): (usize, bool) = decode(args)?;
                encode(
                    self.control
                        .action_publication_ids(before, include_welcomes)
                        .await
                        .map_err(super::relay_control_error)?,
                )
            }
            "record_action_publication_ids" => {
                let (action, before, include_welcomes, ids): (
                    String,
                    usize,
                    bool,
                    BTreeSet<String>,
                ) = decode(args)?;
                encode(
                    self.control
                        .record_action_publication_ids(
                            &mut self.events,
                            &action,
                            before,
                            include_welcomes,
                            &ids,
                        )
                        .await
                        .map_err(super::relay_control_error)?,
                )
            }
            "visibility" => {
                let (selector, visible): (ScenarioMessageSelectorV2, bool) = decode(args)?;
                self.control
                    .set_action_event_visibility(&self.events, &selector, visible)
                    .await
                    .map_err(super::relay_control_error)?;
                encode(())
            }
            "interrupt" => {
                let (millis,): (u64,) = decode(args)?;
                if !(1..=30_000).contains(&millis) {
                    return Err(WireError::environment("app_relay_outage_invalid"));
                }
                encode(
                    self.proxies[0]
                        .interrupt(Duration::from_millis(millis))
                        .await
                        .map_err(|_| WireError::environment("app_relay_interrupt_failed"))?,
                )
            }
            _ => Err(WireError::environment("app_process_unknown_method")),
        }
    }
}
