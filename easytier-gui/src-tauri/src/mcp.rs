//! Opt-in MCP access to the running desktop GUI's local profile manager.
use std::{
    future::Future,
    net::{Ipv4Addr, SocketAddrV4},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use axum::{
    Json, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, FromRequest, Request, State},
    http::{HeaderMap, Method, StatusCode, header},
    response::{IntoResponse, Response},
    routing::any,
};
use dashmap::DashMap;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tauri::{AppHandle, Emitter, Manager, Window};
use tokio::sync::oneshot;
use uuid::Uuid;

use crate::{
    ConfigLoader, ConnectionMode, NetworkConfig, NetworkConfigExt, RemoteClientManager,
    TomlConfigLoader,
    manager::{GuiHost, PersistedConfigSource},
};
use easytier::proto::api::manage::NetworkMeta;
use easytier_core::management::config_source_from_rpc;

const PROTOCOL_VERSIONS: &[&str] = &["2025-11-25", "2025-06-18"];
const MAX_BODY_BYTES: usize = 1024 * 1024;
const DEFAULT_PORT: u16 = 19765;

pub(super) struct Launch {
    pub argument: String,
    port: u16,
    verifier: [u8; 32],
}

impl Launch {
    pub(super) fn from_args() -> anyhow::Result<Option<Self>> {
        let mut args = std::env::args_os().skip(1);
        let Some(arg) = args.next() else {
            return Ok(None);
        };
        anyhow::ensure!(
            args.next().is_none(),
            "Expected only --mcp=<port>:<token SHA-256>"
        );
        Self::parse(&arg.to_string_lossy()).map(Some)
    }

    fn parse(argument: &str) -> anyhow::Result<Self> {
        let (port, hash) = argument
            .strip_prefix("--mcp=")
            .and_then(|arg| arg.split_once(':'))
            .ok_or_else(|| anyhow::anyhow!("Expected --mcp=<port>:<token SHA-256>"))?;
        let port = port
            .parse::<u16>()
            .ok()
            .filter(|port| *port > 0)
            .ok_or_else(|| anyhow::anyhow!("MCP requires a nonzero TCP port"))?;
        anyhow::ensure!(
            is_hex_token(hash),
            "MCP requires a 64-character hexadecimal SHA-256"
        );
        let mut verifier = [0_u8; 32];
        for (i, byte) in verifier.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&hash[i * 2..i * 2 + 2], 16)?;
        }
        Ok(Self {
            argument: format!("--mcp={port}:{hash}"),
            port,
            verifier,
        })
    }
}

fn is_hex_token(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

type SaveWaiters = DashMap<Uuid, oneshot::Sender<bool>>;

#[derive(Default)]
pub(super) struct DesktopState {
    pub(super) profiles_loaded: tokio::sync::Mutex<bool>,
    pub(super) profiles_ready: AtomicBool,
    pub(super) connection_mode: Mutex<Option<ConnectionMode>>,
    pub(super) managed_profiles: AtomicBool,
    server: tokio::sync::Mutex<Option<EmbeddedServer>>,
    saves: Arc<SaveWaiters>,
}

pub(super) struct SaveReceipt {
    saves: Arc<SaveWaiters>,
    latest: Mutex<Option<PendingSave>>,
}

struct PendingSave {
    id: Uuid,
    saves: Arc<SaveWaiters>,
    result: oneshot::Receiver<bool>,
}

impl Drop for PendingSave {
    fn drop(&mut self) {
        self.saves.remove(&self.id);
    }
}

impl SaveReceipt {
    pub(super) fn emit<S: Serialize + Clone>(
        &self,
        app: &AppHandle,
        configs: S,
    ) -> anyhow::Result<()> {
        #[derive(Clone, Serialize)]
        struct SaveEvent<S> {
            receipt: Uuid,
            configs: S,
        }

        let id = Uuid::new_v4();
        let (sender, result) = oneshot::channel();
        self.saves.insert(id, sender);
        let pending = PendingSave {
            id,
            saves: self.saves.clone(),
            result,
        };
        let mut latest = self.latest.lock().unwrap();
        app.emit(
            "save_configs",
            SaveEvent {
                receipt: id,
                configs,
            },
        )?;
        *latest = Some(pending);
        Ok(())
    }

    async fn confirm(&self) -> Result<(), String> {
        let pending = self.latest.lock().unwrap().take();
        let Some(mut pending) = pending else {
            return Err("The profile save was not submitted to the desktop storage".into());
        };
        match tokio::time::timeout(Duration::from_secs(4), &mut pending.result).await {
            Ok(Ok(true)) => Ok(()),
            Ok(Ok(false)) => Err("The desktop could not persist the profile change".into()),
            _ => Err(
                "The profile changed in memory, but desktop storage did not confirm the write"
                    .into(),
            ),
        }
    }
}

#[tauri::command]
pub(super) fn confirm_profile_save(
    window: Window,
    state: tauri::State<'_, DesktopState>,
    receipt: Uuid,
    saved: bool,
) -> Result<(), &'static str> {
    if window.label() != "main" {
        return Err("Profile storage confirmation requires the main window");
    }
    if let Some((_, sender)) = state.saves.remove(&receipt) {
        let _ = sender.send(saved);
    }
    Ok(())
}

#[derive(Clone)]
struct HttpState {
    app: AppHandle,
    authority: String,
    verifier: [u8; 32],
    active: Arc<AtomicBool>,
}

pub(super) fn setup(app: &AppHandle, launch: Option<Launch>) -> anyhow::Result<()> {
    app.manage(DesktopState::default());
    if let Some(launch) = launch {
        let state = app.state::<DesktopState>();
        *state.server.try_lock()? = Some(EmbeddedServer::start(
            app.clone(),
            launch.port,
            launch.verifier,
            None,
        )?);
        state.managed_profiles.store(true, Ordering::Release);
    }
    Ok(())
}

struct EmbeddedServer {
    port: u16,
    token: Option<String>,
    listener: ServerTask,
}

impl EmbeddedServer {
    fn start(
        app: AppHandle,
        port: u16,
        verifier: [u8; 32],
        token: Option<String>,
    ) -> anyhow::Result<Self> {
        let address = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
        let socket = bind_listener(address)?;
        let active = Arc::new(AtomicBool::new(true));
        let router = Router::new()
            .route("/mcp", any(http_request))
            .with_state(HttpState {
                app,
                authority: address.to_string(),
                verifier,
                active: active.clone(),
            });
        let listener = ServerTask::start(socket, router, active);
        Ok(Self {
            port,
            token,
            listener,
        })
    }
}

fn bind_listener(address: SocketAddrV4) -> anyhow::Result<tokio::net::TcpListener> {
    use anyhow::Context as _;

    let runtime = tauri::async_runtime::handle();
    let _entered = runtime.inner().enter();
    let socket = tokio::net::TcpSocket::new_v4()?;
    #[cfg(unix)]
    socket.set_reuseaddr(true)?;
    socket
        .bind(address.into())
        .with_context(|| format!("Could not open the MCP endpoint at {address}"))?;
    Ok(socket.listen(64)?)
}

struct ServerTask {
    active: Arc<AtomicBool>,
    shutdown: oneshot::Sender<()>,
    task: tauri::async_runtime::JoinHandle<()>,
}

impl ServerTask {
    fn start(listener: tokio::net::TcpListener, router: Router, active: Arc<AtomicBool>) -> Self {
        let (shutdown, signal) = oneshot::channel();
        let task = tauri::async_runtime::spawn(async move {
            let result = axum::serve(listener, router)
                .with_graceful_shutdown(async {
                    let _ = signal.await;
                })
                .await;
            if let Err(error) = result {
                eprintln!("EasyTier MCP server stopped: {error}");
            }
        });
        Self {
            active,
            shutdown,
            task,
        }
    }

    async fn stop(mut self) {
        self.active.store(false, Ordering::Release);
        let _ = self.shutdown.send(());
        // Release the listening socket before the user can select the same port again.
        // Any operation already dispatched is allowed to finish on its connection task.
        if tokio::time::timeout(Duration::from_millis(250), &mut self.task)
            .await
            .is_err()
        {
            self.task.abort();
            let _ = self.task.await;
        }
    }
}

#[derive(Serialize)]
pub(super) struct ServerStatus {
    enabled: bool,
    port: u16,
    url: Option<String>,
    token: Option<String>,
}

fn server_status(server: &Option<EmbeddedServer>) -> ServerStatus {
    match server
        .as_ref()
        .filter(|server| !server.listener.task.inner().is_finished())
    {
        Some(server) => ServerStatus {
            enabled: true,
            port: server.port,
            url: Some(format!("http://127.0.0.1:{}/mcp", server.port)),
            token: server.token.clone(),
        },
        None => ServerStatus {
            enabled: false,
            port: DEFAULT_PORT,
            url: None,
            token: None,
        },
    }
}

fn generate_credentials() -> anyhow::Result<(String, [u8; 32])> {
    use rand::RngCore as _;
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut bytes = [0_u8; 32];
    rand::rngs::OsRng.try_fill_bytes(&mut bytes)?;
    let token: String = bytes
        .into_iter()
        .flat_map(|byte| {
            [
                HEX[(byte >> 4) as usize] as char,
                HEX[(byte & 15) as usize] as char,
            ]
        })
        .collect();
    let verifier = Sha256::digest(token.as_bytes()).into();
    Ok((token, verifier))
}

#[tauri::command]
pub(super) async fn get_mcp_server_status(
    window: Window,
    state: tauri::State<'_, DesktopState>,
) -> Result<ServerStatus, &'static str> {
    if window.label() != "main" {
        return Err("MCP settings require the main window");
    }
    Ok(server_status(&*state.server.lock().await))
}

#[tauri::command]
pub(super) async fn set_mcp_server(
    window: Window,
    app: AppHandle,
    state: tauri::State<'_, DesktopState>,
    enabled: bool,
    port: Option<u16>,
) -> Result<ServerStatus, String> {
    if window.label() != "main" {
        return Err("MCP settings require the main window".into());
    }
    let mut server = state.server.lock().await;
    if !enabled {
        if let Some(current) = server.take() {
            current.listener.stop().await;
        }
        return Ok(server_status(&server));
    }

    let status = server_status(&server);
    let port = port.unwrap_or(status.port);
    if port == 0 {
        return Err("MCP requires a nonzero TCP port".into());
    }
    if status.enabled {
        return if status.port == port {
            Ok(status)
        } else {
            Err("Disable MCP before changing its port".into())
        };
    }

    let (token, verifier) =
        generate_credentials().map_err(|_| "Could not generate the MCP bearer token")?;
    let running = EmbeddedServer::start(app, port, verifier, Some(token))
        .map_err(|error| format!("{error:#}"))?;
    state.managed_profiles.store(true, Ordering::Release);
    *server = Some(running);
    Ok(server_status(&server))
}

fn authorize(headers: &HeaderMap, authority: &str, verifier: &[u8; 32]) -> Result<(), StatusCode> {
    if headers.contains_key(header::ORIGIN)
        || headers.get_all(header::HOST).iter().count() != 1
        || headers
            .get(header::HOST)
            .and_then(|host| host.to_str().ok())
            != Some(authority)
    {
        return Err(StatusCode::FORBIDDEN);
    }
    if headers.get_all(header::AUTHORIZATION).iter().count() != 1 {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|auth| auth.to_str().ok())
        .and_then(|auth| auth.split_once(' '))
        .filter(|(scheme, token)| scheme.eq_ignore_ascii_case("bearer") && is_hex_token(token))
        .map(|(_, token)| token)
        .ok_or(StatusCode::UNAUTHORIZED)?;
    let digest: [u8; 32] = Sha256::digest(token.as_bytes()).into();
    // Compare the fixed-size verifier without exiting on the first difference.
    use subtle::ConstantTimeEq as _;
    if !bool::from(digest.ct_eq(verifier)) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    Ok(())
}

async fn http_request(State(state): State<HttpState>, request: Request) -> Response {
    if !state.active.load(Ordering::Acquire) {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    handle_http(request, &state.authority, &state.verifier, |name, args| {
        call_tool(state.app, state.active, name, args)
    })
    .await
}

async fn handle_http<F, R>(
    mut request: Request,
    authority: &str,
    verifier: &[u8; 32],
    execute: F,
) -> Response
where
    F: FnOnce(String, Value) -> R,
    R: Future<Output = Result<Value, String>>,
{
    let headers = request.headers();
    if let Err(status) = authorize(headers, authority, verifier) {
        return if status == StatusCode::UNAUTHORIZED {
            (status, [(header::WWW_AUTHENTICATE, "Bearer")]).into_response()
        } else {
            status.into_response()
        };
    }
    if request.method() != Method::POST {
        return (StatusCode::METHOD_NOT_ALLOWED, [(header::ALLOW, "POST")]).into_response();
    }
    if headers.get("mcp-protocol-version").is_some_and(|version| {
        !version
            .to_str()
            .ok()
            .is_some_and(|version| PROTOCOL_VERSIONS.contains(&version))
    }) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let is_json = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|value| value.trim().eq_ignore_ascii_case("application/json"));
    if !is_json {
        return StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response();
    }
    DefaultBodyLimit::max(MAX_BODY_BYTES).apply(&mut request);
    let bytes = match Bytes::from_request(request, &()).await {
        Ok(bytes) => bytes,
        Err(error) => return error.into_response(),
    };
    let mut response = handle_message(bytes, execute).await;
    // Tool results can include the complete profile and its private keys.
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    response
}

fn rpc_error(id: Value, code: i32, message: &str) -> Json<Value> {
    Json(json!({"jsonrpc":"2.0", "id":id, "error":{"code":code, "message":message}}))
}

async fn handle_message<F, R>(bytes: Bytes, execute: F) -> Response
where
    F: FnOnce(String, Value) -> R,
    R: Future<Output = Result<Value, String>>,
{
    let message: Value = match serde_json::from_slice(&bytes) {
        Ok(message) => message,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                rpc_error(Value::Null, -32700, "Parse error"),
            )
                .into_response();
        }
    };
    let id = message.get("id").cloned();
    let valid_id = id
        .as_ref()
        .is_none_or(|id| id.is_string() || id.is_i64() || id.is_u64());
    let method = message.get("method").and_then(Value::as_str);
    if message.get("jsonrpc").and_then(Value::as_str) != Some("2.0")
        || !valid_id
        || method.is_none()
    {
        return (
            StatusCode::BAD_REQUEST,
            rpc_error(Value::Null, -32600, "Invalid request"),
        )
            .into_response();
    }
    let Some(id) = id else {
        // Notifications never dispatch tools.
        return StatusCode::ACCEPTED.into_response();
    };
    let params = message.get("params");
    if params.is_some_and(|params| !params.is_object()) {
        return rpc_error(id, -32602, "Expected object params").into_response();
    }
    let result = match method {
        Some("initialize") => {
            let Some(requested) = params
                .and_then(|p| p.get("protocolVersion"))
                .and_then(Value::as_str)
            else {
                return rpc_error(id, -32602, "Expected protocolVersion").into_response();
            };
            let version = if PROTOCOL_VERSIONS.contains(&requested) {
                requested
            } else {
                PROTOCOL_VERSIONS[0]
            };
            json!({
                "protocolVersion":version,
                "capabilities":{"tools":{}},
                "serverInfo":{"name":"easytier-gui","version":env!("CARGO_PKG_VERSION")}
            })
        }
        Some("ping") => json!({}),
        Some("tools/list") => json!({"tools":tools()}),
        Some("tools/call") => {
            let Some(name) = params.and_then(|p| p.get("name")).and_then(Value::as_str) else {
                return rpc_error(id, -32602, "Expected tool name").into_response();
            };
            if !tools().iter().any(|tool| tool["name"] == name) {
                return rpc_error(id, -32602, "Unknown tool").into_response();
            }
            let args = params
                .and_then(|p| p.get("arguments"))
                .cloned()
                .unwrap_or_else(|| json!({}));
            if !args.is_object() {
                return rpc_error(id, -32602, "Expected tool arguments object").into_response();
            }
            match execute(name.to_owned(), args).await {
                Ok(value) => {
                    json!({"content":[{"type":"text","text":value.to_string()}],"structuredContent":value})
                }
                Err(message) => json!({"isError":true,"content":[{"type":"text","text":message}]}),
            }
        }
        _ => return rpc_error(id, -32601, "Method not found").into_response(),
    };
    Json(json!({"jsonrpc":"2.0","id":id,"result":result})).into_response()
}

fn tools() -> [Value; 7] {
    let uuid = json!({"type":"string","format":"uuid"});
    let id = json!({"instance_id":uuid});
    let make = |name: &str,
                description: &str,
                properties: Value,
                required: &[&str],
                read_only,
                destructive| {
        json!({
            "name":name,
            "description":description,
            "inputSchema":{"type":"object","properties":properties,"required":required,"additionalProperties":false},
            "annotations":{"readOnlyHint":read_only,"destructiveHint":destructive}
        })
    };
    [
        make(
            "get_status",
            "Check whether the desktop is ready in Normal or Service mode and report running instances.",
            json!({}),
            &[],
            true,
            false,
        ),
        make(
            "list_profiles",
            "List saved desktop profiles and networks running in Service mode, with secrets omitted.",
            json!({}),
            &[],
            true,
            false,
        ),
        make(
            "get_profile",
            "Read a saved profile, or the daemon's profile in Service mode if there is no saved copy. Set include_secrets to export full TOML with credentials.",
            json!({"instance_id":uuid,"include_secrets":{"type":"boolean","default":false}}),
            &["instance_id"],
            true,
            false,
        ),
        make(
            "save_profile",
            "Create or update a desktop profile from EasyTier TOML. Reuse its instance_id to update it. An explicit instance_id overrides the ID in TOML. The change stays saved in the GUI until applied explicitly.",
            json!({"instance_id":uuid,"toml":{"type":"string"}}),
            &["toml"],
            false,
            true,
        ),
        make(
            "start_profile",
            "Start a saved profile or restart its running instance with the saved configuration.",
            id.clone(),
            &["instance_id"],
            false,
            true,
        ),
        make(
            "stop_profile",
            "Disconnect an instance while keeping the saved profile.",
            id.clone(),
            &["instance_id"],
            false,
            true,
        ),
        make(
            "delete_profile",
            "Disconnect an instance and delete its saved profile.",
            id,
            &["instance_id"],
            false,
            true,
        ),
    ]
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Empty {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfileId {
    instance_id: Uuid,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GetProfile {
    instance_id: Uuid,
    #[serde(default)]
    include_secrets: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SaveProfile {
    instance_id: Option<Uuid>,
    toml: String,
}

fn arguments<T: DeserializeOwned>(args: Value) -> Result<T, String> {
    // Serde errors may contain supplied strings, including secrets.
    serde_json::from_value(args).map_err(|_| "Invalid tool arguments".into())
}

fn to_json(value: impl Serialize) -> Result<Value, String> {
    serde_json::to_value(value).map_err(|_| "Failed to encode the tool result".into())
}

fn service_profile_meta(id: Uuid, meta: NetworkMeta) -> Value {
    json!({
        "instance_id": id,
        "network_name": meta.network_name,
        "source": config_source_from_rpc(meta.source).map(PersistedConfigSource::from_runtime_source),
        "saved_in_gui": false,
    })
}

async fn call_tool(
    app: AppHandle,
    active: Arc<AtomicBool>,
    name: String,
    args: Value,
) -> Result<Value, String> {
    let state = app.state::<DesktopState>();
    let _bootstrap = state.profiles_loaded.lock().await;
    // Acquire the same guard held by GUI operations before checking mode readiness.
    let manager = super::CLIENT_MANAGER.read().await;
    if !active.load(Ordering::Acquire) {
        return Err("The MCP server was stopped".into());
    }
    let mode = *state.connection_mode.lock().unwrap();
    let service_mode = mode == Some(ConnectionMode::Service);
    let client = manager.as_ref().filter(|client| {
        matches!(mode, Some(ConnectionMode::Normal | ConnectionMode::Service))
            && state.profiles_ready.load(Ordering::Acquire)
            && client.rpc_manager.is_running()
    });
    if name == "get_status" {
        let _: Empty = arguments(args)?;
        let running_instances = match client {
            Some(client) => {
                tokio::time::timeout(Duration::from_secs(2), client.running_instances())
                    .await
                    .ok()
                    .and_then(Result::ok)
            }
            None => None,
        };
        return Ok(json!({
            "ready":client.is_some(),
            "mode":mode,
            "local_mode":mode == Some(ConnectionMode::Normal),
            "running_instances":running_instances,
            "supports_amneziawg":super::supports_amneziawg(),
            "management":client.map(|client| client.management_status())
        }));
    }
    let client = client.ok_or("EasyTier is not ready in Normal or Service mode")?;
    match name.as_str() {
        "list_profiles" => {
            let _: Empty = arguments(args)?;
            let mut profiles: std::collections::BTreeMap<_, _> = client
                .stored_profiles()
                .into_iter()
                .map(|(id, stored)| {
                    (
                        id,
                        json!({
                            "instance_id":id,
                            "network_name":stored.config.network_name,
                            "source":stored.source,
                            "saved_in_gui":true,
                        }),
                    )
                })
                .collect();
            if service_mode {
                let missing = client
                    .running_instances()
                    .await
                    .map_err(|_| "Could not list running service networks")?
                    .into_iter()
                    .filter(|id| !profiles.contains_key(id))
                    .collect::<Vec<_>>();
                if !missing.is_empty() {
                    let metas = client
                        .handle_get_network_metas(GuiHost::new(app.clone()), missing)
                        .await
                        .map_err(|_| "Could not read network metadata from the service")?;
                    profiles.extend(
                        metas
                            .metas
                            .into_iter()
                            .map(|(id, meta)| (id, service_profile_meta(id, meta))),
                    );
                }
            }
            let profiles: Vec<_> = profiles.into_values().collect();
            Ok(json!({"profiles":profiles}))
        }
        "get_profile" => {
            let args: GetProfile = arguments(args)?;
            let id = args.instance_id;
            let stored = client.stored_profile(id);
            if service_mode && stored.is_none() && !args.include_secrets {
                let mut metas = client
                    .handle_get_network_metas(GuiHost::new(app.clone()), vec![id])
                    .await
                    .map_err(|_| "Could not read the service network metadata")?;
                return metas
                    .metas
                    .remove(&id)
                    .map(|meta| service_profile_meta(id, meta))
                    .ok_or("Saved or running profile not found".into());
            }
            let saved_in_gui = stored.is_some();
            let (config, source) = match stored {
                Some(stored) => (stored.config, stored.source),
                None if service_mode => {
                    let (config, source) = client
                        .handle_get_network_config_with_source(GuiHost::new(app.clone()), id)
                        .await
                        .map_err(|_| "Could not export the service profile as TOML")?;
                    (config, PersistedConfigSource::from_runtime_source(source))
                }
                None => return Err("Saved profile not found".into()),
            };
            let mut result = json!({
                "instance_id":id,
                "network_name":config.network_name,
                "source":source,
                "saved_in_gui":saved_in_gui,
            });
            if args.include_secrets {
                let config = config
                    .gen_config()
                    .map_err(|_| "Cannot export the saved profile as TOML")?;
                result["toml"] = Value::String(config.dump());
            }
            Ok(result)
        }
        "save_profile" => {
            let args: SaveProfile = arguments(args)?;
            let toml = TomlConfigLoader::new_from_str(&args.toml)
                .map_err(|_| "Invalid EasyTier TOML profile")?;
            if let Some(id) = args.instance_id {
                toml.set_id(id);
            }
            let id = toml.get_id();
            let config = NetworkConfig::new_from_config(&toml)
                .map_err(|_| "Cannot import the EasyTier profile")?;
            config
                .gen_config()
                .map_err(|_| "Invalid EasyTier GUI profile")?;
            let (host, receipt) = persistence_host(&app, &state);
            client
                .save_configuration(&host, config)
                .await
                .map_err(|_| "Could not save the desktop profile")?;
            receipt.confirm().await?;
            Ok(json!({"instance_id":id,"saved":true,"applied":false}))
        }
        "start_profile" | "stop_profile" | "delete_profile" => {
            let args: ProfileId = arguments(args)?;
            let (host, receipt) = persistence_host(&app, &state);
            let mut outcome = if name == "start_profile" {
                client.start_saved_profile(&host, args.instance_id).await
            } else {
                client.stop_network(&host, args.instance_id, name == "delete_profile").await
            }.map_err(|_| "The desktop could not confirm the requested network operation. Check get_status before retrying.")?;
            if let Err(error) = receipt.confirm().await {
                outcome.persistence_warning = Some(error);
            }
            to_json(outcome)
        }
        _ => Err("Unknown tool".into()),
    }
}

fn persistence_host(app: &AppHandle, state: &DesktopState) -> (GuiHost, Arc<SaveReceipt>) {
    let receipt = Arc::new(SaveReceipt {
        saves: state.saves.clone(),
        latest: Mutex::new(None),
    });
    let mut host = GuiHost::new(app.clone());
    host.receipt = Some(receipt.clone());
    (host, receipt)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::{Body, to_bytes};

    const ADDRESS: &str = "127.0.0.1:19765";

    fn credentials() -> (String, Launch) {
        let token = "17aa".repeat(16);
        let verifier = format!("{:x}", Sha256::digest(token.as_bytes()));
        (
            token,
            Launch::parse(&format!("--mcp=19765:{verifier}")).unwrap(),
        )
    }

    fn request(token: &str, message: Value) -> Request {
        Request::builder()
            .method(Method::POST)
            .uri("/mcp")
            .header(header::HOST, ADDRESS)
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ACCEPT, "application/json, text/event-stream")
            .body(Body::from(message.to_string()))
            .unwrap()
    }

    async fn body(response: Response) -> Value {
        let bytes = to_bytes(response.into_body(), MAX_BODY_BYTES)
            .await
            .unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    async fn unexpected_call(_: String, _: Value) -> Result<Value, String> {
        panic!("request must not dispatch a tool")
    }

    #[tokio::test]
    async fn negotiates_lists_tools_and_dispatches_only_requests() {
        let (token, launch) = credentials();
        let initialize = request(
            &token,
            json!({
                "jsonrpc":"2.0", "id":"test", "method":"initialize",
                "params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"1"}}
            }),
        );
        let reply = handle_http(initialize, ADDRESS, &launch.verifier, unexpected_call).await;
        assert_eq!(reply.status(), StatusCode::OK);
        assert_eq!(reply.headers()[header::CACHE_CONTROL], "no-store");
        let reply = body(reply).await;
        assert_eq!(reply["id"], "test");
        assert_eq!(reply["result"]["protocolVersion"], "2025-06-18");

        let list = request(
            &token,
            json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
        );
        let reply = handle_http(list, ADDRESS, &launch.verifier, unexpected_call).await;
        let reply = body(reply).await;
        let tools = reply["result"]["tools"].as_array().unwrap();
        assert!(tools.iter().any(|tool| tool["name"] == "save_profile"));

        let call = request(
            &token,
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get_status"}}),
        );
        let reply = handle_http(call, ADDRESS, &launch.verifier, |name, args| async move {
            assert_eq!(name, "get_status");
            assert_eq!(args, json!({}));
            Ok(json!({"ready":true}))
        })
        .await;
        assert_eq!(reply.headers()[header::CACHE_CONTROL], "no-store");
        assert_eq!(
            body(reply).await["result"]["structuredContent"],
            json!({"ready":true})
        );

        for message in [
            json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
            json!({"jsonrpc":"2.0","method":"tools/call","params":{"name":"delete_profile"}}),
        ] {
            let reply = handle_http(
                request(&token, message),
                ADDRESS,
                &launch.verifier,
                unexpected_call,
            )
            .await;
            assert_eq!(reply.status(), StatusCode::ACCEPTED);
        }
    }

    #[tokio::test]
    async fn validates_origin_host_token_and_transport() {
        let (token, launch) = credentials();
        let ping = || request(&token, json!({"jsonrpc":"2.0","id":1,"method":"ping"}));
        let mut origin = ping();
        origin
            .headers_mut()
            .insert(header::ORIGIN, "http://example.test".parse().unwrap());
        let mut host = ping();
        host.headers_mut()
            .insert(header::HOST, "example.test:19765".parse().unwrap());
        let mut no_token = ping();
        no_token.headers_mut().remove(header::AUTHORIZATION);
        let mut wrong_token = ping();
        wrong_token.headers_mut().insert(
            header::AUTHORIZATION,
            format!("Bearer {}", "01".repeat(32)).parse().unwrap(),
        );
        let mut version = ping();
        version
            .headers_mut()
            .insert("mcp-protocol-version", "unsupported".parse().unwrap());
        let mut get = ping();
        *get.method_mut() = Method::GET;
        let mut oversized = ping();
        *oversized.body_mut() = Body::from(vec![0; MAX_BODY_BYTES + 1]);
        for (request, expected) in [
            (origin, StatusCode::FORBIDDEN),
            (host, StatusCode::FORBIDDEN),
            (no_token, StatusCode::UNAUTHORIZED),
            (wrong_token, StatusCode::UNAUTHORIZED),
            (version, StatusCode::BAD_REQUEST),
            (get, StatusCode::METHOD_NOT_ALLOWED),
        ] {
            let reply = handle_http(request, ADDRESS, &launch.verifier, unexpected_call).await;
            assert_eq!(reply.status(), expected);
        }
        let reply = handle_http(oversized, ADDRESS, &launch.verifier, unexpected_call).await;
        assert_eq!(reply.status(), StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[test]
    fn launch_requires_a_nonzero_port_and_verifier() {
        let hash = "12".repeat(32);
        for invalid in [
            format!("--mcp=0:{hash}"),
            format!("--mcp=65536:{hash}"),
            format!("--mcp=19765:{hash}ff"),
            "--mcp=19765:secrets-go-in-the-client".into(),
        ] {
            assert!(Launch::parse(&invalid).is_err());
        }
    }

    #[tokio::test]
    async fn stops_and_reopens_the_loopback_listener_with_a_new_token() {
        let (first_token, first_verifier) = generate_credentials().unwrap();
        let (second_token, second_verifier) = generate_credentials().unwrap();
        assert!(is_hex_token(&first_token));
        assert!(is_hex_token(&second_token));
        assert_ne!(first_token, second_token);

        let listener = bind_listener(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).unwrap();
        let std::net::SocketAddr::V4(address) = listener.local_addr().unwrap() else {
            panic!("expected IPv4 loopback");
        };
        assert_eq!(*address.ip(), Ipv4Addr::LOCALHOST);
        let run_server = |listener, verifier| {
            let active = Arc::new(AtomicBool::new(true));
            let router = Router::new().route(
                "/mcp",
                any(move |request: Request| async move {
                    handle_http(request, &address.to_string(), &verifier, unexpected_call).await
                }),
            );
            ServerTask::start(listener, router, active)
        };

        let initial = run_server(listener, first_verifier);
        assert!(bind_listener(address).is_err());
        assert_eq!(ping(address, &first_token).await, 200);
        initial.stop().await;
        assert!(tokio::net::TcpStream::connect(address).await.is_err());

        let reopened = run_server(bind_listener(address).unwrap(), second_verifier);
        assert_eq!(ping(address, &first_token).await, 401);
        assert_eq!(ping(address, &second_token).await, 200);
        reopened.stop().await;
    }

    async fn ping(address: SocketAddrV4, token: &str) -> u16 {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let mut connection = tokio::net::TcpStream::connect(address).await.unwrap();
        let body = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;
        let request = format!(
            "POST /mcp HTTP/1.1\r\nHost: {address}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        connection.write_all(request.as_bytes()).await.unwrap();
        let mut response = String::new();
        tokio::time::timeout(
            Duration::from_secs(2),
            connection.read_to_string(&mut response),
        )
        .await
        .unwrap()
        .unwrap();
        response.split_whitespace().nth(1).unwrap().parse().unwrap()
    }
}
