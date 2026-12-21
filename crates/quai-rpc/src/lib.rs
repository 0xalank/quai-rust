use axum::{
    body::Bytes,
    extract::{DefaultBodyLimit, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use futures_util::{stream, StreamExt};
use serde::Serialize;
use serde_json::{json, Value};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{PoisonError, RwLockReadGuard};
use std::{sync::Arc, time::Duration};
use tokio::sync::Semaphore;

#[cfg(feature = "reference-gateway")]
mod fresh;
#[cfg(feature = "reference-gateway")]
pub mod ingest;
pub mod ipc;
pub mod native;
pub mod view;
mod ws;

/// Which JSON-RPC transport received a call (controls namespace allowlisting).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransportKind {
    Http,
    Ws,
    Ipc,
}

/// Default safe namespaces exposed over HTTP when `--rpc-http-api` is not overridden.
pub const DEFAULT_HTTP_APIS: &[&str] =
    &["quai", "eth", "net", "txpool", "web3", "workshare", "rpc"];
/// Default namespaces exposed over WebSocket when `--rpc-ws-api` is not overridden.
pub const DEFAULT_WS_APIS: &[&str] = &["quai", "eth", "net", "txpool", "web3", "workshare", "rpc"];

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Clone, Debug, Serialize)]
pub struct Config {
    pub listen: String,
    pub mode: String,
    #[serde(skip_serializing)]
    pub upstream: Option<String>,
    #[serde(skip_serializing)]
    pub snapshot: Option<String>,
    pub follow: bool,
    pub native_canonical_reads: bool,
    pub poll_ms: u64,
    pub window_blocks: usize,
    pub workers: usize,
    pub batch_concurrency: usize,
    pub encoding: String,
    pub max_inflight: usize,
    pub max_batch: usize,
    pub max_body_bytes: usize,
    pub max_response_bytes: usize,
    pub timeout_ms: u64,
    /// Native mode: the deadline of a polling filter (go-quai: 5 minutes).
    pub filter_timeout_ms: u64,
    /// Native mode: go-quai's `--rpc.ws-max-subs`.
    pub ws_max_subscriptions: usize,
    /// Native mode: origins allowed to open a WebSocket (go-quai's
    /// `--rpc.ws-origins`; empty: localhost and this host's name; "*": any).
    pub ws_origins: Vec<String>,
    /// Optional namespace allowlist for HTTP (`None` = all namespaces enabled).
    pub http_apis: Option<Vec<String>>,
    /// Optional namespace allowlist for WebSocket (`None` = all namespaces enabled).
    pub ws_apis: Option<Vec<String>>,
    /// HTTP CORS allowed origins (`--rpc-cors-domain`; empty = no CORS header; `"*"` = wildcard).
    pub cors_domains: Vec<String>,
    /// HTTP Virtual Host allowlist (`--rpc-vhosts`; empty = allow all; `"*"` = wildcard).
    pub vhosts: Vec<String>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listen: "127.0.0.1:8547".into(),
            mode: "fixture".into(),
            upstream: None,
            snapshot: None,
            follow: false,
            native_canonical_reads: false,
            poll_ms: 1000,
            window_blocks: 128,
            workers: 2,
            batch_concurrency: 1,
            encoding: "value".into(),
            max_inflight: 128,
            max_batch: 128,
            max_body_bytes: 1024 * 1024,
            max_response_bytes: 10 * 1024 * 1024,
            timeout_ms: 5000,
            filter_timeout_ms: 300_000,
            ws_max_subscriptions: native::filters::DEFAULT_SUBSCRIPTION_LIMIT,
            ws_origins: vec![],
            http_apis: None,
            ws_apis: None,
            cors_domains: vec![],
            vhosts: vec![],
        }
    }
}

impl Config {
    pub fn validate(&self) -> Result<(), String> {
        if !["fixture", "gateway", "hybrid", "snapshot", "native"].contains(&self.mode.as_str()) {
            return Err("mode must be fixture, gateway, hybrid, snapshot or native".into());
        }
        if self.mode == "native"
            && (self.snapshot.is_some()
                || self.upstream.is_some()
                || self.follow
                || self.native_canonical_reads)
        {
            return Err(
                "native mode answers from its chain view only: no snapshot, upstream or follower"
                    .into(),
            );
        }
        #[cfg(not(feature = "reference-gateway"))]
        if ["gateway", "hybrid"].contains(&self.mode.as_str())
            || self.upstream.is_some()
            || self.follow
            || self.native_canonical_reads
        {
            return Err("Go-backed modes are excluded from the standalone Rust build; use the isolated reference profile".into());
        }
        if self.native_canonical_reads && !self.follow {
            return Err("native canonical reads require --follow true".into());
        }
        if self.follow
            && (self.mode != "hybrid"
                || !(100..=30_000).contains(&self.poll_ms)
                || !(1..=1024).contains(&self.window_blocks))
        {
            return Err(
                "follow requires hybrid mode, poll 100..30000 ms and window 1..1024".into(),
            );
        }
        #[cfg(feature = "reference-gateway")]
        if self.follow {
            let url =
                reqwest::Url::parse(self.upstream.as_deref().ok_or("follow requires upstream")?)
                    .map_err(|_| "invalid upstream")?;
            if !matches!(url.host_str(), Some("127.0.0.1" | "[::1]")) || url.query().is_some() {
                return Err("follow requires literal loopback upstream without query".into());
            }
        }
        if !["value", "raw"].contains(&self.encoding.as_str()) {
            return Err("encoding must be value or raw".into());
        }
        if !(1..=64).contains(&self.workers)
            || !(1..=128).contains(&self.batch_concurrency)
            || !(1..=4096).contains(&self.max_inflight)
            || !(1..=1024).contains(&self.max_batch)
            || !(1..=60_000).contains(&self.timeout_ms)
            || !(128..=16 * 1024 * 1024).contains(&self.max_body_bytes)
            || !(128..=32 * 1024 * 1024).contains(&self.max_response_bytes)
            || !(1..=86_400_000).contains(&self.filter_timeout_ms)
        {
            return Err("configuration outside supported bounds".into());
        }
        if ["snapshot", "hybrid"].contains(&self.mode.as_str()) && self.snapshot.is_none() {
            return Err("snapshot and hybrid modes require --snapshot".into());
        }
        if self.snapshot.is_some() && !["snapshot", "hybrid"].contains(&self.mode.as_str()) {
            return Err("--snapshot requires snapshot or hybrid mode".into());
        }
        #[cfg(feature = "reference-gateway")]
        if self.mode == "gateway" || self.mode == "hybrid" {
            let url = reqwest::Url::parse(
                self.upstream
                    .as_deref()
                    .ok_or("gateway requires --upstream")?,
            )
            .map_err(|_| "invalid upstream URL")?;
            if url.scheme() != "http"
                || url.host_str().is_none()
                || !url.username().is_empty()
                || url.password().is_some()
                || url.fragment().is_some()
            {
                return Err(
                    "v0.1 upstream must be an HTTP URL without embedded credentials or fragments"
                        .into(),
                );
            }
        }
        Ok(())
    }
}

pub struct App {
    pub config: Config,
    #[cfg(feature = "reference-gateway")]
    client: reqwest::Client,
    store: Option<quai_store::Store>,
    /// The validated chain data of `--mode native`.
    view: Option<Arc<dyn view::ChainView>>,
    /// Filters and subscriptions of the native view, made on first use:
    /// "quai" and "eth" keep separate filter tables, while sharing the global
    /// `--rpc.ws-max-subs` subscription counter so clients cannot double the
    /// cap across namespaces.
    filters: std::sync::OnceLock<Arc<native::filters::FilterApi>>,
    eth_filters: std::sync::OnceLock<Arc<native::filters::FilterApi>>,
    active_subs: Arc<AtomicUsize>,
    ingestion: std::sync::RwLock<Value>,
    native_hits: AtomicU64,
    native_receipt_hits: AtomicU64,
    native_log_hits: AtomicU64,
    freshness_http_calls: AtomicU64,
    canonical_misses: [AtomicU64; 4],
    canonical_stale: AtomicU64,
    canonical_unavailable: AtomicU64,
    canonical_identity_rejections: AtomicU64,
    reload_failures: AtomicU64,
    upstream_calls: AtomicU64,
    permits: Arc<Semaphore>,
    payload: String,
    hash: String,
    encoded_payload_fields: Vec<u8>,
}

enum Outcome {
    Result(Value),
    Encoded(Vec<u8>),
    Error(Value),
}

fn error(code: i64, message: &str) -> Outcome {
    Outcome::Error(json!({"code":code,"message":message}))
}

// serde_json fails only on a failed writer or a map key that is not a string.
// A `Vec` writer cannot fail and a `Value` map has only string keys.
fn encode(id: &Value, outcome: Outcome) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(256);
    bytes.extend_from_slice(b"{\"jsonrpc\":\"2.0\",\"id\":");
    let _ = serde_json::to_writer(&mut bytes, id);
    match outcome {
        Outcome::Result(value) => {
            bytes.extend_from_slice(b",\"result\":");
            let _ = serde_json::to_writer(&mut bytes, &value);
        }
        Outcome::Encoded(value) => {
            // Reserve the result marker and closing brace with the payload.
            bytes.reserve(value.len() + 11);
            bytes.extend_from_slice(b",\"result\":");
            bytes.extend_from_slice(&value);
        }
        Outcome::Error(value) => {
            bytes.extend_from_slice(b",\"error\":");
            let _ = serde_json::to_writer(&mut bytes, &value);
        }
    }
    bytes.push(b'}');
    bytes
}

impl App {
    pub fn new(config: Config) -> Result<Arc<Self>, String> {
        if config.mode == "native" {
            return Err(
                "native mode needs a chain view: run `quai-node rpc --export DIR` (App::native)"
                    .into(),
            );
        }
        Self::build(config, None)
    }
    /// `--mode native` over a node's chain view.
    pub fn native(config: Config, view: Arc<dyn view::ChainView>) -> Result<Arc<Self>, String> {
        if config.mode != "native" {
            return Err("App::native needs --mode native".into());
        }
        Self::build(config, Some(view))
    }
    fn build(config: Config, view: Option<Arc<dyn view::ChainView>>) -> Result<Arc<Self>, String> {
        config.validate()?;
        #[cfg(feature = "reference-gateway")]
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .timeout(Duration::from_millis(config.timeout_ms))
            .pool_max_idle_per_host(config.max_inflight)
            .build()
            .map_err(|e| e.to_string())?;
        let payload = "0123456789abcdef".repeat(64);
        let hash = format!("0x{}", "ab".repeat(32));
        let encoded_payload_fields = format!(
            ",\"hash\":{},\"data\":{}}}",
            serde_json::to_string(&hash).map_err(|e| e.to_string())?,
            serde_json::to_string(&payload).map_err(|e| e.to_string())?
        )
        .into_bytes();
        let store = config
            .snapshot
            .as_ref()
            .map(|path| quai_store::Store::open(Path::new(path)))
            .transpose()?;
        Ok(Arc::new(Self {
            permits: Arc::new(Semaphore::new(config.max_inflight)),
            config: config.clone(),
            #[cfg(feature = "reference-gateway")]
            client,
            store,
            view,
            filters: std::sync::OnceLock::new(),
            eth_filters: std::sync::OnceLock::new(),
            active_subs: Arc::new(AtomicUsize::new(0)),
            ingestion: std::sync::RwLock::new(json!({"enabled":config.follow,"state":"starting"})),
            native_hits: AtomicU64::new(0),
            native_receipt_hits: AtomicU64::new(0),
            native_log_hits: AtomicU64::new(0),
            freshness_http_calls: AtomicU64::new(0),
            canonical_misses: std::array::from_fn(|_| AtomicU64::new(0)),
            canonical_stale: AtomicU64::new(0),
            canonical_unavailable: AtomicU64::new(0),
            canonical_identity_rejections: AtomicU64::new(0),
            reload_failures: AtomicU64::new(0),
            upstream_calls: AtomicU64::new(0),
            payload,
            hash,
            encoded_payload_fields,
        }))
    }

    /// The "quai" filter API of the native view (started on the current
    /// runtime).
    pub fn filter_api(&self) -> Option<&Arc<native::filters::FilterApi>> {
        self.filter_api_in("quai")
    }
    /// The filter API of a namespace: "eth" has its own, as in go-quai.
    pub fn filter_api_in(&self, namespace: &str) -> Option<&Arc<native::filters::FilterApi>> {
        let view = self.view.as_ref()?;
        let cell = if namespace == "eth" {
            &self.eth_filters
        } else {
            &self.filters
        };
        let api = cell.get_or_init(|| {
            native::filters::FilterApi::with_shared_active(
                view.clone(),
                Duration::from_millis(self.config.filter_timeout_ms),
                self.config.ws_max_subscriptions,
                self.active_subs.clone(),
            )
        });
        api.start();
        Some(api)
    }
    /// The filter APIs made so far (for activation and closing).
    pub fn filter_apis(&self) -> impl Iterator<Item = &Arc<native::filters::FilterApi>> {
        self.filters.get().into_iter().chain(self.eth_filters.get())
    }

    /// The follower status. Writers only replace the whole `Value`, so a lock
    /// that a panicking thread poisoned still holds a complete status.
    pub(crate) fn ingestion_status(&self) -> RwLockReadGuard<'_, Value> {
        self.ingestion
            .read()
            .unwrap_or_else(PoisonError::into_inner)
    }
    #[cfg(feature = "reference-gateway")]
    pub(crate) fn set_ingestion_status(&self, value: Value) {
        *self
            .ingestion
            .write()
            .unwrap_or_else(PoisonError::into_inner) = value;
    }
    #[cfg(feature = "reference-gateway")]
    pub(crate) fn install_snapshot(&self, snapshot: quai_store::Snapshot) -> Result<(), String> {
        self.store
            .as_ref()
            .ok_or("missing store")?
            .replace(snapshot)
    }

    #[cfg(not(feature = "reference-gateway"))]
    async fn gateway(&self, _request: &Value, _id: &Value, _method: &str) -> Outcome {
        error(
            -32601,
            "upstream gateway is not compiled into this Rust build",
        )
    }
    #[cfg(not(feature = "reference-gateway"))]
    async fn canonical_read(&self, _method: &str, _params: &Value) -> Option<Outcome> {
        None
    }

    pub fn reload_snapshot(&self) -> Result<(), String> {
        let path = self
            .config
            .snapshot
            .as_ref()
            .ok_or("no snapshot configured")?;
        self.store
            .as_ref()
            .ok_or("no store configured")?
            .reload(Path::new(path))
            .inspect_err(|_| {
                self.reload_failures.fetch_add(1, Ordering::Relaxed);
            })
    }

    #[cfg(feature = "reference-gateway")]
    pub async fn verify_store_upstream(&self) -> Result<(), String> {
        if self.config.mode != "hybrid" {
            return Ok(());
        }
        let identity = self
            .store
            .as_ref()
            .ok_or("missing store")?
            .snapshot()
            .identity
            .clone();
        for (method, params, expected) in [
            ("quai_chainId", json!([]), json!(identity.chain_id)),
            (
                "quai_nodeLocation",
                json!([]),
                json!(identity
                    .location
                    .iter()
                    .map(|n| format!("0x{n:x}"))
                    .collect::<Vec<_>>()),
            ),
        ] {
            let request = json!({"jsonrpc":"2.0","id":"startup","method":method,"params":params});
            match self.gateway(&request, &json!("startup"), method).await {
                Outcome::Result(value) if value == expected => (),
                _ => return Err("snapshot/upstream network identity mismatch".into()),
            }
        }
        let request = json!({"jsonrpc":"2.0","id":"startup","method":"quai_getBlockByNumber","params":["0x0",false]});
        match self
            .gateway(&request, &json!("startup"), "quai_getBlockByNumber")
            .await
        {
            Outcome::Result(value) if value.get("hash") == Some(&json!(identity.genesis_hash)) => {
                Ok(())
            }
            _ => Err("snapshot/upstream genesis mismatch".into()),
        }
    }

    async fn fixture(&self, method: &str, params: &Value) -> Outcome {
        let args = match params {
            Value::Null => &[][..],
            Value::Array(args) => args.as_slice(),
            _ => return error(-32602, "invalid params"),
        };
        match method {
            "bench_blockNumber" | "quai_blockNumber" if args.is_empty() => {
                Outcome::Result(json!("0xa7d8c0"))
            }
            "quai_chainId" if args.is_empty() => Outcome::Result(json!("0x9")),
            "bench_null" if args.is_empty() => Outcome::Result(Value::Null),
            "bench_failure" if args.is_empty() => error(-32042, "benchmark failure"),
            "bench_echo" | "bench_payload" | "bench_delay" if args.len() == 1 => {
                let Some(sequence) = args[0].as_u64() else {
                    return error(-32602, "invalid params");
                };
                if method == "bench_delay" {
                    if sequence > 1000 {
                        return error(-32602, "delay exceeds fixture limit");
                    }
                    tokio::time::sleep(Duration::from_millis(sequence)).await;
                    return Outcome::Result(json!(sequence));
                }
                if method == "bench_echo" {
                    return Outcome::Result(json!(sequence));
                }
                if self.config.encoding == "raw" {
                    // Reuse pre-escaped immutable fields; IDs and variable values are
                    // still encoded per request. This is serialization reuse, not caching
                    // blockchain state or returning stale responses.
                    let mut out = Vec::with_capacity(self.encoded_payload_fields.len() + 48);
                    out.extend_from_slice(b"{\"sequence\":");
                    out.extend_from_slice(sequence.to_string().as_bytes());
                    out.extend_from_slice(&self.encoded_payload_fields);
                    Outcome::Encoded(out)
                } else {
                    Outcome::Result(
                        json!({"sequence":sequence,"hash":self.hash,"data":self.payload}),
                    )
                }
            }
            "quai_getBalance" if args.len() == 2 && args[0].is_string() && args[1].is_string() => {
                Outcome::Result(json!("0x2a"))
            }
            "bench_blockNumber" | "quai_blockNumber" | "quai_chainId" | "bench_null"
            | "bench_failure" | "bench_echo" | "bench_payload" | "bench_delay"
            | "quai_getBalance" => error(-32602, "invalid params"),
            _ => error(-32601, "method not found"),
        }
    }

    #[cfg(feature = "reference-gateway")]
    async fn gateway(&self, request: &Value, id: &Value, method: &str) -> Outcome {
        if !is_read_method(method) {
            return error(-32601, "method not available in read-only gateway");
        }
        if self.config.follow && self.ingestion_status()["network_verified"] != true {
            return error(-32098, "upstream identity not verified by follower");
        }
        // `Config::validate` requires an upstream in gateway and hybrid mode.
        let Some(upstream) = self.config.upstream.as_deref() else {
            return error(-32098, "upstream not configured");
        };
        let mut forwarded = request.clone();
        // A caller notification still needs an upstream response to verify success;
        // its result is suppressed again before writing the downstream response.
        forwarded["id"] = id.clone();
        self.upstream_calls.fetch_add(1, Ordering::Relaxed);
        let response = match self.client.post(upstream).json(&forwarded).send().await {
            Ok(response) if response.status().is_success() => response,
            _ => return error(-32098, "upstream request failed"),
        };
        if response
            .content_length()
            .is_some_and(|n| n > self.config.max_response_bytes as u64)
        {
            return error(-32005, "upstream response too large");
        }
        let mut response = response;
        let mut bytes = Vec::new();
        loop {
            match response.chunk().await {
                Ok(Some(chunk)) => {
                    if bytes.len() + chunk.len() > self.config.max_response_bytes {
                        return error(-32005, "upstream response too large");
                    }
                    bytes.extend_from_slice(&chunk);
                }
                Ok(None) => break,
                Err(_) => return error(-32098, "upstream body failed"),
            }
        }
        let value: Value = match serde_json::from_slice(&bytes) {
            Ok(value) => value,
            Err(_) => return error(-32098, "invalid upstream JSON"),
        };
        if value.get("jsonrpc") != Some(&json!("2.0"))
            || value.get("id") != Some(id)
            || (value.get("result").is_some() == value.get("error").is_some())
        {
            return error(-32098, "invalid upstream response envelope");
        }
        if let Some(upstream_error) = value.get("error") {
            if upstream_error.get("code").and_then(Value::as_i64).is_none()
                || upstream_error
                    .get("message")
                    .and_then(Value::as_str)
                    .is_none()
            {
                return error(-32098, "invalid upstream error");
            }
            return Outcome::Error(upstream_error.clone());
        }
        Outcome::Result(value["result"].clone())
    }

    /// Check whether `method`'s namespace is enabled on `transport`.
    fn namespace_allowed(&self, transport: TransportKind, method: &str) -> bool {
        // A public chain-read namespace must not grant use of the local
        // MuSig2 key, even if the caller enabled every HTTP/WS namespace.
        if method == "quai_signAuxTemplate" {
            return transport == TransportKind::Ipc;
        }
        let Some((ns, _)) = method.split_once('_') else {
            return true;
        };
        if ns == "rpc" {
            return true;
        }
        let allow = match transport {
            TransportKind::Ipc => return true,
            TransportKind::Http => self.config.http_apis.as_deref(),
            TransportKind::Ws => self.config.ws_apis.as_deref(),
        };
        match allow {
            None => true,
            Some(list) => list.iter().any(|n| n.eq_ignore_ascii_case(ns)),
        }
    }

    fn modules_for_transport(&self, transport: TransportKind) -> Value {
        let mut m = serde_json::Map::new();
        for method in native::METHODS {
            if let Some((ns, _)) = method.split_once('_') {
                if self.namespace_allowed(transport, method) {
                    m.insert(ns.into(), Value::String("1.0".into()));
                }
            }
        }
        m.insert("rpc".into(), Value::String("1.0".into()));
        Value::Object(m)
    }

    /// One request, over HTTP (`ws` None) or on a WebSocket connection. The
    /// answer, and the subscription to activate once it is written.
    async fn call_in(
        &self,
        request: Value,
        ws: Option<&ws::Connection>,
        transport: TransportKind,
    ) -> (Option<Vec<u8>>, Option<String>) {
        let mut created = None;
        let reply = self.call_inner(request, ws, transport, &mut created).await;
        (reply, created)
    }

    async fn call_inner(
        &self,
        request: Value,
        ws: Option<&ws::Connection>,
        transport: TransportKind,
        created: &mut Option<String>,
    ) -> Option<Vec<u8>> {
        let invalid = || Some(encode(&Value::Null, error(-32600, "invalid request")));
        let Some(object) = request.as_object() else {
            return invalid();
        };
        let Some(method) = object.get("method").and_then(Value::as_str) else {
            return invalid();
        };
        if object.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
            return invalid();
        }
        let notification = !object.contains_key("id");
        let id = object.get("id").unwrap_or(&Value::Null);
        if !matches!(id, Value::Null | Value::String(_) | Value::Number(_)) {
            return invalid();
        }
        let params = object.get("params").unwrap_or(&Value::Null);
        let outcome = if !matches!(params, Value::Null | Value::Array(_) | Value::Object(_)) {
            error(-32602, "invalid params")
        } else if self.config.mode == "native" && !self.namespace_allowed(transport, method) {
            Outcome::Error(native::RpcError::method_not_found(method).to_value())
        } else if self.config.mode == "native" && method == "rpc_modules" {
            match native::args::Args::new(params, 0) {
                Ok(_) => Outcome::Result(self.modules_for_transport(transport)),
                Err(e) => Outcome::Error(e.to_value()),
            }
        } else if let Ok(permit) = self.permits.clone().try_acquire_owned() {
            let cancel = Arc::new(AtomicBool::new(false));
            struct CancelOnDrop {
                flag: Arc<AtomicBool>,
                armed: bool,
            }
            impl Drop for CancelOnDrop {
                fn drop(&mut self) {
                    if self.armed {
                        self.flag.store(true, Ordering::Relaxed);
                    }
                }
            }
            let mut cancel_guard = CancelOnDrop {
                flag: cancel.clone(),
                armed: true,
            };
            let fut = async {
                if self.config.mode == "fixture" {
                    let _permit = permit;
                    self.fixture(method, params).await
                } else if let Some(outcome) = self.subscriptions(method, params, ws, created) {
                    let _permit = permit;
                    outcome
                } else {
                    let aliased = native::eth::alias(method);
                    if native::filters::METHODS.contains(&aliased) {
                        if let Some(api) =
                            self.filter_api_in(method.split('_').next().unwrap_or_default())
                        {
                            return match api
                                .call_cancellable(aliased, params, permit, cancel.clone())
                                .await
                            {
                                Ok(value) => {
                                    self.native_hits.fetch_add(1, Ordering::Relaxed);
                                    Outcome::Result(value)
                                }
                                Err(e) => Outcome::Error(e.to_value()),
                            };
                        }
                    }
                    if let Some(view) = &self.view {
                        match native::handle_cancellable(
                            view.clone(),
                            method,
                            params,
                            permit,
                            cancel.clone(),
                        )
                        .await
                        {
                            Ok(value) => {
                                self.native_hits.fetch_add(1, Ordering::Relaxed);
                                Outcome::Result(value)
                            }
                            Err(e) => Outcome::Error(e.to_value()),
                        }
                    } else {
                        let _permit = permit;
                        if !is_read_method(method) {
                            error(-32601, "method not available in read-only gateway")
                        } else if let Some(value) = self.store.as_ref().and_then(|store| {
                            store
                                .snapshot()
                                .lookup(method, params, self.config.mode == "snapshot")
                        }) {
                            self.native_hits.fetch_add(1, Ordering::Relaxed);
                            Outcome::Encoded(value)
                        } else if self.config.mode == "snapshot" {
                            error(-32004, "read unavailable in this frozen snapshot")
                        } else if let Some(result) = self.canonical_read(method, params).await {
                            result
                        } else {
                            self.gateway(&request, id, method).await
                        }
                    }
                }
            };
            match tokio::time::timeout(Duration::from_millis(self.config.timeout_ms), fut).await {
                Ok(outcome) => {
                    cancel_guard.armed = false;
                    outcome
                }
                Err(_) => error(-32002, "request timed out"),
            }
        } else {
            error(-32005, "server busy")
        };
        if notification {
            None
        } else {
            Some(encode(id, outcome))
        }
    }

    pub async fn handle(&self, body: &[u8]) -> Option<Vec<u8>> {
        self.handle_in(body, None, TransportKind::Http).await.0
    }

    pub async fn handle_transport(&self, body: &[u8], transport: TransportKind) -> Option<Vec<u8>> {
        self.handle_in(body, None, transport).await.0
    }

    /// `subscribe` and `unsubscribe` of the native view (rpc/handler.go
    /// `handleCall`): a `*_subscribe` call needs a WebSocket connection
    /// (over HTTP go-quai answers "notifications not supported"), and a
    /// `*_unsubscribe` finds only the subscriptions of its own connection.
    fn subscriptions(
        &self,
        method: &str,
        params: &Value,
        ws: Option<&ws::Connection>,
        created: &mut Option<String>,
    ) -> Option<Outcome> {
        self.view.as_ref()?;
        let result = if method.ends_with("_subscribe") {
            match (
                ws,
                self.filter_api_in(method.split('_').next().unwrap_or_default()),
            ) {
                (Some(conn), Some(api)) => {
                    api.subscribe(conn.id, &conn.out, method, params).map(|id| {
                        *created = Some(id.clone());
                        Value::String(id)
                    })
                }
                _ => Err(native::RpcError::go("notifications not supported")),
            }
        } else if method.ends_with("_unsubscribe") {
            // Any namespace cancels a subscription of the connection.
            match (ws, self.filter_api()) {
                (Some(conn), Some(api)) => match api.unsubscribe(conn.id, params) {
                    Err(e) if e.message == "subscription not found" => {
                        match self.eth_filters.get() {
                            Some(eth) => eth.unsubscribe(conn.id, params),
                            None => Err(e),
                        }
                    }
                    other => other,
                },
                _ => native::args::Args::new(params, 1).and_then(|a| {
                    a.get(0, native::filters::rpc_id)?;
                    Err(native::RpcError::go("subscription not found"))
                }),
            }
        } else {
            return None;
        };
        Some(match result {
            Ok(v) => Outcome::Result(v),
            Err(e) => Outcome::Error(e.to_value()),
        })
    }

    /// A request body (one call or a batch) over HTTP or a WebSocket
    /// connection: the answer, and the subscriptions it created, to
    /// activate once the answer is written.
    async fn handle_in(
        &self,
        body: &[u8],
        ws: Option<&ws::Connection>,
        transport: TransportKind,
    ) -> (Option<Vec<u8>>, Vec<String>) {
        let value: Value = match serde_json::from_slice(body) {
            Ok(value) => value,
            Err(_) => {
                return (
                    Some(encode(&Value::Null, error(-32700, "parse error"))),
                    vec![],
                )
            }
        };
        self.handle_value_transport(value, ws, transport).await
    }

    pub(crate) async fn handle_value(
        &self,
        value: Value,
        ws: Option<&ws::Connection>,
    ) -> (Option<Vec<u8>>, Vec<String>) {
        let transport = if ws.is_some() {
            TransportKind::Ws
        } else {
            TransportKind::Http
        };
        self.handle_value_transport(value, ws, transport).await
    }

    pub(crate) async fn handle_value_transport(
        &self,
        value: Value,
        ws: Option<&ws::Connection>,
        transport: TransportKind,
    ) -> (Option<Vec<u8>>, Vec<String>) {
        let cancel_created = |created: &[String]| {
            for api in self.filter_apis() {
                for sub in created {
                    api.cancel(sub);
                }
            }
        };
        let mut created = vec![];
        let result = if let Value::Array(batch) = value {
            if batch.is_empty() {
                return (
                    Some(encode(&Value::Null, error(-32600, "empty batch"))),
                    vec![],
                );
            }
            if batch.len() > self.config.max_batch {
                return (
                    Some(encode(&Value::Null, error(-32600, "batch too large"))),
                    vec![],
                );
            }
            let mut replies = stream::iter(
                batch
                    .into_iter()
                    .map(|request| self.call_in(request, ws, transport)),
            )
            .buffered(self.config.batch_concurrency);
            let mut out = vec![b'['];
            let mut count = 0;
            let mut too_large = false;
            while let Some((reply, sub)) = replies.next().await {
                created.extend(sub);
                if let Some(reply) = reply {
                    if out.len() + reply.len() + 2 > self.config.max_response_bytes {
                        too_large = true;
                        continue;
                    }
                    if count > 0 {
                        out.push(b',')
                    }
                    out.extend_from_slice(&reply);
                    count += 1;
                }
            }
            if too_large {
                cancel_created(&created);
                return (
                    Some(encode(&Value::Null, error(-32005, "response too large"))),
                    vec![],
                );
            }
            if count == 0 {
                None
            } else {
                out.push(b']');
                Some(out)
            }
        } else {
            let (reply, sub) = self.call_in(value, ws, transport).await;
            created.extend(sub);
            reply
        };
        if result
            .as_ref()
            .is_some_and(|body| body.len() > self.config.max_response_bytes)
        {
            cancel_created(&created);
            (
                Some(encode(&Value::Null, error(-32005, "response too large"))),
                vec![],
            )
        } else {
            (result, created)
        }
    }
}

pub fn is_read_method(method: &str) -> bool {
    matches!(
        method,
        "quai_chainId"
            | "quai_nodeLocation"
            | "quai_listRunningChains"
            | "quai_getProtocolExpansionNumber"
            | "quai_clientVersion"
            | "quai_getTransactionCount"
            | "quai_createAccessList"
            | "quai_estimateFeeForQi"
            | "quai_getLockedBalance"
            | "quai_getOutpointDeltasForAddressesInRange"
            | "quai_calculateConversionAmount"
            | "quai_qiToQuai"
            | "quai_quaiToQi"
            | "quai_blockNumber"
            | "quai_getBalance"
            | "quai_getCode"
            | "quai_getStorageAt"
            | "quai_getBlockByNumber"
            | "quai_getBlockByHash"
            | "quai_getTransactionByHash"
            | "quai_getTransactionReceipt"
            | "quai_getLogs"
            | "quai_getUTXO"
            | "quai_getOutpointsByAddress"
            | "quai_getOutPointsByAddressAndRange"
            | "quai_call"
            | "quai_estimateGas"
            | "quai_gasPrice"
            | "eth_clientVersion"
            | "eth_getTransactionCount"
            | "eth_createAccessList"
            | "eth_chainId"
            | "eth_blockNumber"
            | "eth_getBalance"
            | "eth_getCode"
            | "eth_getStorageAt"
            | "eth_getBlockByNumber"
            | "eth_getBlockByHash"
            | "eth_getTransactionByHash"
            | "eth_getTransactionReceipt"
            | "eth_getLogs"
            | "eth_call"
            | "eth_estimateGas"
            | "eth_gasPrice"
            | "net_version"
            | "web3_clientVersion"
    )
}

fn vhost_allowed(allowed: &[String], host_header: Option<&str>) -> bool {
    if allowed.is_empty() || allowed.iter().any(|v| v == "*") {
        return true;
    }
    let Some(raw) = host_header else {
        return true;
    };
    let host = if let Some(rest) = raw.strip_prefix('[') {
        rest.split(']').next().unwrap_or(raw)
    } else {
        raw.split(':').next().unwrap_or(raw)
    };
    // Always allow literal IP addresses (go-quai / go-ethereum vhost rule).
    if host.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    allowed.iter().any(|v| v.eq_ignore_ascii_case(host))
}

fn cors_origin_header(allowed: &[String], origin: Option<&str>) -> Option<String> {
    if allowed.is_empty() {
        return None;
    }
    if allowed.iter().any(|a| a == "*") {
        return Some("*".into());
    }
    let origin = origin?;
    if allowed.iter().any(|a| a.eq_ignore_ascii_case(origin)) {
        Some(origin.to_string())
    } else {
        None
    }
}

fn apply_cors(mut resp: Response, allowed: &[String], headers: &HeaderMap) -> Response {
    let origin = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok());
    if let Some(val) = cors_origin_header(allowed, origin) {
        if let Ok(hv) = header::HeaderValue::from_str(&val) {
            resp.headers_mut()
                .insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, hv);
            resp.headers_mut().insert(
                header::ACCESS_CONTROL_ALLOW_METHODS,
                header::HeaderValue::from_static("POST, GET, OPTIONS"),
            );
            resp.headers_mut().insert(
                header::ACCESS_CONTROL_ALLOW_HEADERS,
                header::HeaderValue::from_static("Content-Type, Accept"),
            );
        }
    }
    resp
}

async fn options_handler(State(app): State<Arc<App>>, headers: HeaderMap) -> Response {
    let host = headers.get(header::HOST).and_then(|v| v.to_str().ok());
    if !vhost_allowed(&app.config.vhosts, host) {
        return (StatusCode::FORBIDDEN, "invalid host specified\n").into_response();
    }
    apply_cors(
        StatusCode::NO_CONTENT.into_response(),
        &app.config.cors_domains,
        &headers,
    )
}

async fn rpc_handler(State(app): State<Arc<App>>, headers: HeaderMap, body: Bytes) -> Response {
    let host = headers.get(header::HOST).and_then(|v| v.to_str().ok());
    if !vhost_allowed(&app.config.vhosts, host) {
        return (StatusCode::FORBIDDEN, "invalid host specified\n").into_response();
    }
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .unwrap_or("")
        .trim();
    if ![
        "application/json",
        "application/json-rpc",
        "application/jsonrequest",
    ]
    .contains(&content_type)
    {
        return apply_cors(
            (
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "expected application/json",
            )
                .into_response(),
            &app.config.cors_domains,
            &headers,
        );
    }
    let resp = match app.handle_transport(&body, TransportKind::Http).await {
        Some(body) => ([(header::CONTENT_TYPE, "application/json")], body).into_response(),
        None => StatusCode::NO_CONTENT.into_response(),
    };
    apply_cors(resp, &app.config.cors_domains, &headers)
}

async fn health(State(app): State<Arc<App>>) -> Json<Value> {
    Json(
        json!({"service":"quai-rust","version":VERSION,"mode":app.config.mode,
        "chain_verified":false,"native_methods":if app.view.is_some() {native::METHODS.len()} else {0},"runtime_profile":if cfg!(feature="reference-gateway") {"reference"}else{"standalone-rust"},"go_runtime_dependency":cfg!(feature="reference-gateway"),"chain_view":match app.config.mode.as_str() {"snapshot"=>"frozen-unverified-import","native"=>"native-replayed-export",_=>"reference-fixture"},"config":app.config,
        "native_hits":app.native_hits.load(Ordering::Relaxed),"reload_failures":app.reload_failures.load(Ordering::Relaxed),"upstream_calls":app.upstream_calls.load(Ordering::Relaxed),
        "read_view":match app.config.mode.as_str() {"snapshot"=>"frozen","native"=>"native",_=>"upstream"},
        "canonical_reads":{"enabled":app.config.native_canonical_reads,"native_receipts":app.native_receipt_hits.load(Ordering::Relaxed),"native_logs":app.native_log_hits.load(Ordering::Relaxed),"freshness_http_calls":app.freshness_http_calls.load(Ordering::Relaxed),"freshness_rpc_calls":app.freshness_http_calls.load(Ordering::Relaxed)*4,
        "fallbacks":{"unsupported":app.canonical_misses[0].load(Ordering::Relaxed),"coverage":app.canonical_misses[1].load(Ordering::Relaxed),"order":app.canonical_misses[2].load(Ordering::Relaxed),"budget":app.canonical_misses[3].load(Ordering::Relaxed),"head_mismatch":app.canonical_stale.load(Ordering::Relaxed),"unavailable":app.canonical_unavailable.load(Ordering::Relaxed)},"identity_rejections":app.canonical_identity_rejections.load(Ordering::Relaxed)},
        "ingestion":app.ingestion_status().clone(),
        "store":app.store.as_ref().map(quai_store::Store::info)}),
    )
}

/// Serve `app` on its configured address until Ctrl-C, on a runtime with
/// `config.workers` threads. Prints the same ready line as `quai-rpc`.
pub fn serve_blocking(app: Arc<App>) -> Result<(), String> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(app.config.workers)
        .enable_all()
        .build()
        .map_err(|e| format!("runtime: {e}"))?;
    runtime.block_on(async move {
        let listener = tokio::net::TcpListener::bind(&app.config.listen)
            .await
            .map_err(|e| format!("listen {}: {e}", app.config.listen))?;
        let address = listener.local_addr().map_err(|e| e.to_string())?;
        println!(
            "{}",
            json!({"ready":true,"address":address.to_string(),"mode":app.config.mode,"version":VERSION})
        );
        axum::serve(listener, router(app))
            .with_graceful_shutdown(async {
                let _ = tokio::signal::ctrl_c().await;
            })
            .await
            .map_err(|e| e.to_string())
    })
}

/// Serve `app` on an already bound listener until `shutdown` completes, on
/// the caller's runtime (`quai-node run` serves the RPC next to its sync).
pub async fn serve_until(
    app: Arc<App>,
    listener: tokio::net::TcpListener,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> Result<(), String> {
    axum::serve(listener, router(app))
        .with_graceful_shutdown(shutdown)
        .await
        .map_err(|e| e.to_string())
}

pub fn router(app: Arc<App>) -> Router {
    Router::new()
        .route(
            "/",
            post(rpc_handler).get(ws::handler).options(options_handler),
        )
        .route("/health", get(health))
        .layer(DefaultBodyLimit::max(app.config.max_body_bytes))
        .with_state(app)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn signer_requires_private_ipc_even_with_unrestricted_namespaces() {
        let app = App::new(Config::default()).unwrap();
        for transport in [TransportKind::Http, TransportKind::Ws] {
            assert!(!app.namespace_allowed(transport, "quai_signAuxTemplate"));
            assert!(app.namespace_allowed(transport, "quai_blockNumber"));
        }
        assert!(app.namespace_allowed(TransportKind::Ipc, "quai_signAuxTemplate"));
    }

    async fn run(raw: &str, config: Config) -> Option<Value> {
        App::new(config)
            .unwrap()
            .handle(raw.as_bytes())
            .await
            .map(|x| serde_json::from_slice(&x).unwrap())
    }
    #[tokio::test]
    async fn ids_results_and_notifications() {
        for id in [
            "null",
            "123",
            "9007199254740993123456789",
            "\"quoted\\\"id\"",
        ] {
            let raw =
                format!(r#"{{"jsonrpc":"2.0","method":"bench_echo","params":[42],"id":{id}}}"#);
            let result = run(&raw, Config::default()).await.unwrap();
            assert_eq!(result["id"], serde_json::from_str::<Value>(id).unwrap());
            assert_eq!(result["result"], 42);
        }
        assert!(run(
            r#"{"jsonrpc":"2.0","method":"bench_echo","params":[42]}"#,
            Config::default()
        )
        .await
        .is_none());
        assert!(run(
            r#"[{"jsonrpc":"2.0","method":"bench_echo","params":[42]}]"#,
            Config::default()
        )
        .await
        .is_none());
    }
    #[tokio::test]
    async fn protocol_errors() {
        for (raw, code) in [
            ("{", -32700),
            ("[]", -32600),
            ("null", -32600),
            ("3", -32600),
            (r#"{"jsonrpc":"1.0","method":"bench_null","id":1}"#, -32600),
            (
                r#"{"jsonrpc":"2.0","method":"bench_null","id":true}"#,
                -32600,
            ),
            (r#"{"jsonrpc":"2.0","method":"missing","id":1}"#, -32601),
            (
                r#"{"jsonrpc":"2.0","method":"bench_echo","params":[-1],"id":1}"#,
                -32602,
            ),
        ] {
            assert_eq!(
                run(raw, Config::default()).await.unwrap()["error"]["code"],
                code
            );
        }
    }
    #[tokio::test]
    async fn raw_encoding_and_batch_order_match() {
        let batch = json!([
            {"jsonrpc":"2.0","method":"bench_delay","params":[3],"id":1},
            {"jsonrpc":"2.0","method":"bench_payload","params":[123],"id":"two"},
            {"jsonrpc":"2.0","method":"bench_null","id":3},
            {"jsonrpc":"2.0","method":"bench_failure","id":4},
            {"jsonrpc":"2.0","method":"bench_echo","params":[4]}
        ])
        .to_string();
        let baseline = run(&batch, Config::default()).await;
        let config = Config {
            encoding: "raw".into(),
            batch_concurrency: 8,
            ..Config::default()
        };
        assert_eq!(baseline, run(&batch, config).await);
        assert_eq!(baseline.unwrap().as_array().unwrap().len(), 4);
    }
    #[tokio::test]
    async fn limits_and_timeout() {
        let config = Config {
            max_batch: 1,
            ..Config::default()
        };
        assert_eq!(
            run("[{},{}]", config).await.unwrap()["error"]["code"],
            -32600
        );
        let config = Config {
            max_response_bytes: 128,
            ..Config::default()
        };
        assert_eq!(
            run(
                r#"{"jsonrpc":"2.0","method":"bench_payload","params":[0],"id":1}"#,
                config
            )
            .await
            .unwrap()["error"]["code"],
            -32005
        );
        let config = Config {
            timeout_ms: 1,
            ..Config::default()
        };
        assert_eq!(
            run(
                r#"{"jsonrpc":"2.0","method":"bench_delay","params":[100],"id":1}"#,
                config
            )
            .await
            .unwrap()["error"]["code"],
            -32002
        );
    }
    #[test]
    fn gateway_boundary_and_config() {
        assert!(is_read_method("quai_getBalance"));
        for method in [
            "quai_getOutPointsByAddressAndRange",
            "quai_getTransactionCount",
            "quai_createAccessList",
            "quai_estimateFeeForQi",
        ] {
            assert!(is_read_method(method));
        }
        assert!(!is_read_method("quai_getOutpointsByAddressAndRange"));
        for method in [
            "quai_sendRawTransaction",
            "admin_nodeInfo",
            "debug_traceBlock",
            "personal_unlockAccount",
            "bench_payload",
        ] {
            assert!(!is_read_method(method));
        }
        assert!(Config {
            workers: 0,
            ..Config::default()
        }
        .validate()
        .is_err());
        assert!(Config {
            mode: "gateway".into(),
            ..Config::default()
        }
        .validate()
        .is_err());
    }
}
