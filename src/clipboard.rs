use crate::crypto;
use arboard::{Clipboard, ImageData};
use rustls::{
    ClientConfig, DigitallySignedStruct, DistinguishedName, ServerConfig, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature},
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime},
    server::danger::{ClientCertVerified, ClientCertVerifier},
};
use sha2::{Digest, Sha256};
use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
    io::{self, BufReader, Cursor},
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, RwLock},
    time::Duration,
};
use thiserror::Error;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::Notify,
    task::{JoinHandle, spawn_local},
};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_util::sync::CancellationToken;

const MAGIC: [u8; 4] = *b"LMCP";
const VERSION: u8 = 1;
const KIND_TEXT: u8 = 1;
const KIND_PNG: u8 = 2;
const ACK_OK: u8 = 0x06;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const IO_TIMEOUT: Duration = Duration::from_secs(15);

#[cfg(windows)]
const POLL_INTERVAL: Duration = Duration::from_millis(250);
#[cfg(not(windows))]
const POLL_INTERVAL: Duration = Duration::from_millis(600);

#[derive(Debug, Error)]
pub enum ClipboardError {
    #[error("io error: {0}")]
    Io(#[from] io::Error),
    #[error("tls error: {0}")]
    Tls(#[from] rustls::Error),
    #[error("no certificate found in {0:?}")]
    MissingCertificate(PathBuf),
    #[error("no private key found in {0:?}")]
    MissingPrivateKey(PathBuf),
    #[error("invalid clipboard frame: {0}")]
    InvalidFrame(String),
    #[error("clipboard payload too large ({0} bytes > max {1} bytes)")]
    PayloadTooLarge(usize, usize),
    #[error("png error: {0}")]
    Png(String),
    #[error("arboard error: {0}")]
    Arboard(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClipboardPayload {
    Text(String),
    Png(Vec<u8>),
}

impl ClipboardPayload {
    fn kind(&self) -> u8 {
        match self {
            ClipboardPayload::Text(_) => KIND_TEXT,
            ClipboardPayload::Png(_) => KIND_PNG,
        }
    }

    fn bytes(&self) -> &[u8] {
        match self {
            ClipboardPayload::Text(s) => s.as_bytes(),
            ClipboardPayload::Png(b) => b.as_slice(),
        }
    }

    pub fn hash(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update([self.kind()]);
        hasher.update(self.bytes());
        hasher.finalize().into()
    }

    fn summary(&self) -> String {
        match self {
            ClipboardPayload::Text(s) => format!("text ({} bytes)", s.len()),
            ClipboardPayload::Png(b) => format!("png ({} bytes)", b.len()),
        }
    }
}

#[derive(Debug)]
struct FingerprintClientVerifier {
    authorized_keys: Arc<RwLock<HashMap<String, String>>>,
    provider: Arc<CryptoProvider>,
}

impl ClientCertVerifier for FingerprintClientVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        let fp = crypto::generate_fingerprint(end_entity.as_ref());
        let ok = self
            .authorized_keys
            .read()
            .expect("authorized_keys lock")
            .contains_key(&fp);
        if ok {
            Ok(ClientCertVerified::assertion())
        } else {
            log::warn!("clipboard: rejected unauthorized client certificate {fp}");
            Err(rustls::Error::General(format!(
                "unauthorized clipboard peer: {fp}"
            )))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }

    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }
}

#[derive(Debug)]
struct AnyServerCertVerifier {
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for AnyServerCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        // Matches Lan Mouse's DTLS client policy: self-signed peer certs are accepted on
        // outgoing connections while the receiving peer enforces authorized_fingerprints.
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn load_tls_identity(
    cert_path: &Path,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), ClipboardError> {
    // `webrtc_dtls::Certificate::serialize_pem()` emits a non-standard
    // `-----BEGIN PRIVATE_KEY-----` header (underscore instead of space).
    let pem = std::fs::read_to_string(cert_path)?.replace("PRIVATE_KEY-----", "PRIVATE KEY-----");
    let certs: Vec<CertificateDer<'static>> = {
        let mut reader = BufReader::new(Cursor::new(pem.as_bytes()));
        rustls_pemfile::certs(&mut reader).collect::<Result<Vec<_>, _>>()?
    };
    if certs.is_empty() {
        return Err(ClipboardError::MissingCertificate(cert_path.to_path_buf()));
    }
    let key = {
        let mut reader = BufReader::new(Cursor::new(pem.as_bytes()));
        rustls_pemfile::private_key(&mut reader)?
            .ok_or_else(|| ClipboardError::MissingPrivateKey(cert_path.to_path_buf()))?
    };
    Ok((certs, key))
}

fn build_tls_configs(
    cert_path: &Path,
    authorized_keys: Arc<RwLock<HashMap<String, String>>>,
) -> Result<(TlsAcceptor, TlsConnector), ClipboardError> {
    let (certs, key) = load_tls_identity(cert_path)?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());

    let client_verifier = Arc::new(FingerprintClientVerifier {
        authorized_keys,
        provider: Arc::clone(&provider),
    });
    let server_cfg = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()?
        .with_client_cert_verifier(client_verifier)
        .with_single_cert(certs.clone(), key.clone_key())?;

    let server_verifier = Arc::new(AnyServerCertVerifier {
        provider: Arc::clone(&provider),
    });
    let client_cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(server_verifier)
        .with_client_auth_cert(certs, key)?;

    Ok((
        TlsAcceptor::from(Arc::new(server_cfg)),
        TlsConnector::from(Arc::new(client_cfg)),
    ))
}

async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    payload: &ClipboardPayload,
) -> Result<(), ClipboardError> {
    let data = payload.bytes();
    let len = u32::try_from(data.len())
        .map_err(|_| ClipboardError::InvalidFrame("payload length overflows u32".into()))?;
    let mut header = [0u8; 10];
    header[0..4].copy_from_slice(&MAGIC);
    header[4] = VERSION;
    header[5] = payload.kind();
    header[6..10].copy_from_slice(&len.to_be_bytes());
    writer.write_all(&header).await?;
    writer.write_all(data).await?;
    writer.flush().await?;
    Ok(())
}

async fn read_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_size: usize,
) -> Result<ClipboardPayload, ClipboardError> {
    let mut header = [0u8; 10];
    reader.read_exact(&mut header).await?;
    if header[0..4] != MAGIC {
        return Err(ClipboardError::InvalidFrame("bad magic".into()));
    }
    if header[4] != VERSION {
        return Err(ClipboardError::InvalidFrame(format!(
            "unsupported version {}",
            header[4]
        )));
    }
    let kind = header[5];
    let len = u32::from_be_bytes(header[6..10].try_into().unwrap()) as usize;
    if len > max_size {
        return Err(ClipboardError::PayloadTooLarge(len, max_size));
    }
    let mut data = vec![0u8; len];
    reader.read_exact(&mut data).await?;
    match kind {
        KIND_TEXT => {
            let text = String::from_utf8(data)
                .map_err(|e| ClipboardError::InvalidFrame(format!("invalid utf-8: {e}")))?;
            Ok(ClipboardPayload::Text(text))
        }
        KIND_PNG => Ok(ClipboardPayload::Png(data)),
        other => Err(ClipboardError::InvalidFrame(format!(
            "unknown payload kind {other}"
        ))),
    }
}

fn encode_rgba_to_png(width: usize, height: usize, rgba: &[u8]) -> Result<Vec<u8>, ClipboardError> {
    let mut out = Vec::new();
    {
        let mut encoder = png::Encoder::new(&mut out, width as u32, height as u32);
        encoder.set_color(png::ColorType::Rgba);
        encoder.set_depth(png::BitDepth::Eight);
        encoder.set_compression(png::Compression::Fast);
        let mut writer = encoder
            .write_header()
            .map_err(|e| ClipboardError::Png(e.to_string()))?;
        writer
            .write_image_data(rgba)
            .map_err(|e| ClipboardError::Png(e.to_string()))?;
    }
    Ok(out)
}

fn decode_png_to_rgba(png_bytes: &[u8]) -> Result<(usize, usize, Vec<u8>), ClipboardError> {
    let mut decoder = png::Decoder::new(Cursor::new(png_bytes));
    decoder.set_transformations(png::Transformations::normalize_to_color8());
    let mut reader = decoder
        .read_info()
        .map_err(|e| ClipboardError::Png(e.to_string()))?;
    let mut buf = vec![0; reader.output_buffer_size()];
    let info = reader
        .next_frame(&mut buf)
        .map_err(|e| ClipboardError::Png(e.to_string()))?;
    let bytes = &buf[..info.buffer_size()];
    let width = info.width as usize;
    let height = info.height as usize;

    let rgba = match info.color_type {
        png::ColorType::Rgba => bytes.to_vec(),
        png::ColorType::Rgb => {
            let mut out = Vec::with_capacity(width * height * 4);
            for chunk in bytes.chunks_exact(3) {
                out.extend_from_slice(&[chunk[0], chunk[1], chunk[2], 255]);
            }
            out
        }
        png::ColorType::GrayscaleAlpha => {
            let mut out = Vec::with_capacity(width * height * 4);
            for chunk in bytes.chunks_exact(2) {
                out.extend_from_slice(&[chunk[0], chunk[0], chunk[0], chunk[1]]);
            }
            out
        }
        png::ColorType::Grayscale => {
            let mut out = Vec::with_capacity(width * height * 4);
            for &g in bytes {
                out.extend_from_slice(&[g, g, g, 255]);
            }
            out
        }
        other => {
            return Err(ClipboardError::Png(format!(
                "unsupported png color type {other:?}"
            )));
        }
    };
    Ok((width, height, rgba))
}

#[cfg(windows)]
fn clipboard_seq_number() -> Option<u32> {
    unsafe { Some(windows::Win32::System::DataExchange::GetClipboardSequenceNumber()) }
}

#[cfg(not(windows))]
fn clipboard_seq_number() -> Option<u32> {
    None
}

fn with_clipboard_retry<T>(mut op: impl FnMut(&mut Clipboard) -> Result<T, arboard::Error>) -> Result<T, ClipboardError> {
    let mut last_err = None;
    for attempt in 0..3 {
        match Clipboard::new().and_then(|mut cb| op(&mut cb)) {
            Ok(v) => return Ok(v),
            Err(e) => {
                last_err = Some(e);
                if attempt < 2 {
                    std::thread::sleep(Duration::from_millis(30));
                }
            }
        }
    }
    Err(ClipboardError::Arboard(
        last_err
            .map(|e| e.to_string())
            .unwrap_or_else(|| "clipboard access failed".into()),
    ))
}

fn read_local_clipboard(max_size: usize) -> Result<Option<ClipboardPayload>, ClipboardError> {
    let text = with_clipboard_retry(|cb| match cb.get_text() {
        Ok(s) => Ok(Some(s)),
        Err(arboard::Error::ContentNotAvailable) => Ok(None),
        Err(e) => Err(e),
    })?;

    if let Some(s) = text {
        if s.is_empty() {
            return Ok(None);
        }
        if s.len() > max_size {
            return Err(ClipboardError::PayloadTooLarge(s.len(), max_size));
        }
        return Ok(Some(ClipboardPayload::Text(s)));
    }

    let image = with_clipboard_retry(|cb| match cb.get_image() {
        Ok(img) => Ok(Some((img.width, img.height, img.bytes.into_owned()))),
        Err(arboard::Error::ContentNotAvailable) => Ok(None),
        Err(e) => Err(e),
    })?;

    if let Some((width, height, rgba)) = image {
        if width == 0 || height == 0 || rgba.is_empty() {
            return Ok(None);
        }
        let png = encode_rgba_to_png(width, height, &rgba)?;
        if png.len() > max_size {
            return Err(ClipboardError::PayloadTooLarge(png.len(), max_size));
        }
        return Ok(Some(ClipboardPayload::Png(png)));
    }

    Ok(None)
}

fn write_local_clipboard(payload: &ClipboardPayload) -> Result<(), ClipboardError> {
    match payload {
        ClipboardPayload::Text(s) => {
            let owned = s.clone();
            with_clipboard_retry(|cb| cb.set_text(owned.clone()))
        }
        ClipboardPayload::Png(bytes) => {
            let (width, height, rgba) = decode_png_to_rgba(bytes)?;
            with_clipboard_retry(|cb| {
                cb.set_image(ImageData {
                    width,
                    height,
                    bytes: Cow::Borrowed(&rgba),
                })
            })
        }
    }
}

async fn send_payload(
    connector: &TlsConnector,
    addr: SocketAddr,
    payload: &ClipboardPayload,
) -> Result<(), ClipboardError> {
    let tcp = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(addr))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "clipboard connect timeout"))??;
    let _ = tcp.set_nodelay(true);
    let server_name = ServerName::try_from("lan-mouse").expect("valid dns name");
    let mut tls = tokio::time::timeout(CONNECT_TIMEOUT, connector.connect(server_name, tcp))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "clipboard tls handshake timeout"))??;
    tokio::time::timeout(IO_TIMEOUT, async {
        write_frame(&mut tls, payload).await?;
        let mut ack = [0u8; 1];
        tls.read_exact(&mut ack).await?;
        if ack[0] != ACK_OK {
            return Err(ClipboardError::InvalidFrame(format!(
                "unexpected ack 0x{:02x}",
                ack[0]
            )));
        }
        let _ = tls.shutdown().await;
        Ok(())
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "clipboard send timeout"))?
}

struct SharedState {
    last_hash: Option<[u8; 32]>,
    last_payload: Option<ClipboardPayload>,
    last_seq: Option<u32>,
    targets: HashSet<SocketAddr>,
    last_pushed: HashMap<SocketAddr, [u8; 32]>,
}

pub struct ClipboardService {
    enabled: bool,
    port: u16,
    max_size: usize,
    acceptor: Option<TlsAcceptor>,
    connector: Option<TlsConnector>,
    state: Arc<Mutex<SharedState>>,
    sync_notify: Arc<Notify>,
    cancel: CancellationToken,
    listener_cancel: CancellationToken,
    tasks: Vec<JoinHandle<()>>,
}

impl ClipboardService {
    pub async fn new(
        enabled: bool,
        port: u16,
        max_size: usize,
        cert_path: &Path,
        authorized_keys: Arc<RwLock<HashMap<String, String>>>,
    ) -> Self {
        let state = Arc::new(Mutex::new(SharedState {
            last_hash: None,
            last_payload: None,
            last_seq: clipboard_seq_number(),
            targets: HashSet::new(),
            last_pushed: HashMap::new(),
        }));
        let sync_notify = Arc::new(Notify::new());
        let cancel = CancellationToken::new();
        let listener_cancel = CancellationToken::new();

        if !enabled {
            log::info!("clipboard sync disabled by configuration");
            return Self {
                enabled: false,
                port,
                max_size,
                acceptor: None,
                connector: None,
                state,
                sync_notify,
                cancel,
                listener_cancel,
                tasks: Vec::new(),
            };
        }

        let (acceptor, connector) = match build_tls_configs(cert_path, authorized_keys) {
            Ok(pair) => pair,
            Err(e) => {
                log::warn!("clipboard sync unavailable (tls setup failed): {e}");
                return Self {
                    enabled: false,
                    port,
                    max_size,
                    acceptor: None,
                    connector: None,
                    state,
                    sync_notify,
                    cancel,
                    listener_cancel,
                    tasks: Vec::new(),
                };
            }
        };

        let mut svc = Self {
            enabled: true,
            port,
            max_size,
            acceptor: Some(acceptor),
            connector: Some(connector),
            state,
            sync_notify,
            cancel,
            listener_cancel,
            tasks: Vec::new(),
        };

        // Prime initial clipboard hash without broadcasting stale clipboard on boot.
        let max_size_init = svc.max_size;
        let state_init = Arc::clone(&svc.state);
        if let Ok(Ok(Some(payload))) =
            tokio::task::spawn_blocking(move || read_local_clipboard(max_size_init)).await
        {
            let mut st = state_init.lock().expect("clipboard state lock");
            st.last_hash = Some(payload.hash());
            st.last_payload = Some(payload);
            st.last_seq = clipboard_seq_number();
        }

        svc.spawn_listener(port).await;
        svc.spawn_watcher();
        svc
    }

    async fn spawn_listener(&mut self, port: u16) {
        let Some(acceptor) = self.acceptor.clone() else {
            return;
        };
        self.listener_cancel.cancel();
        self.listener_cancel = self.cancel.child_token();
        let token = self.listener_cancel.clone();
        let state = Arc::clone(&self.state);
        let max_size = self.max_size;
        let bind_addr = SocketAddr::from(([0, 0, 0, 0], port));
        match TcpListener::bind(bind_addr).await {
            Ok(listener) => {
                self.port = port;
                log::info!("clipboard TLS server listening on tcp://{bind_addr}");
                let handle = spawn_local(async move {
                    run_listener(listener, acceptor, state, max_size, token).await;
                });
                self.tasks.push(handle);
            }
            Err(e) => {
                log::warn!("clipboard TLS server failed to bind tcp://{bind_addr}: {e}");
            }
        }
    }

    fn spawn_watcher(&mut self) {
        let Some(connector) = self.connector.clone() else {
            return;
        };
        let state = Arc::clone(&self.state);
        let sync_notify = Arc::clone(&self.sync_notify);
        let max_size = self.max_size;
        let token = self.cancel.child_token();
        let handle = spawn_local(async move {
            run_watcher(connector, state, sync_notify, max_size, token).await;
        });
        self.tasks.push(handle);
    }

    pub async fn change_port(&mut self, port: u16) {
        if !self.enabled || self.port == port {
            return;
        }
        self.spawn_listener(port).await;
    }

    pub fn set_targets(&self, targets: HashSet<SocketAddr>) {
        if !self.enabled {
            return;
        }
        let mut st = self.state.lock().expect("clipboard state lock");
        st.last_pushed.retain(|addr, _| targets.contains(addr));
        st.targets = targets;
    }

    /// Ensure `target` has our latest clipboard content (used on screen enter/leave).
    pub fn sync_to(&self, target: SocketAddr) {
        if !self.enabled {
            return;
        }
        let Some(connector) = self.connector.clone() else {
            return;
        };
        let state = Arc::clone(&self.state);
        let max_size = self.max_size;
        spawn_local(async move {
            // Check if local clipboard changed right before switching screens.
            let _ = refresh_local_state(&state, max_size, true).await;
            let to_send = {
                let st = state.lock().expect("clipboard state lock");
                match (&st.last_hash, &st.last_payload) {
                    (Some(hash), Some(payload)) => {
                        if st.last_pushed.get(&target) == Some(hash) {
                            None
                        } else {
                            Some((*hash, payload.clone()))
                        }
                    }
                    _ => None,
                }
            };
            if let Some((hash, payload)) = to_send {
                match send_payload(&connector, target, &payload).await {
                    Ok(()) => {
                        log::debug!("clipboard pushed {} to {target}", payload.summary());
                        let mut st = state.lock().expect("clipboard state lock");
                        st.last_pushed.insert(target, hash);
                    }
                    Err(e) => {
                        log::debug!("clipboard push to {target} failed: {e}");
                    }
                }
            }
        });
    }

    /// Hint the watcher to check immediately (e.g. when returning to local screen).
    pub fn nudge(&self) {
        if self.enabled {
            self.sync_notify.notify_one();
        }
    }

    pub fn incoming_target(&self, peer_ip: IpAddr) -> SocketAddr {
        SocketAddr::new(peer_ip, self.port)
    }

    pub async fn terminate(&mut self) {
        self.cancel.cancel();
        for task in self.tasks.drain(..) {
            let _ = task.await;
        }
    }
}

async fn run_listener(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    state: Arc<Mutex<SharedState>>,
    max_size: usize,
    cancel: CancellationToken,
) {
    loop {
        let accepted = tokio::select! {
            _ = cancel.cancelled() => break,
            res = listener.accept() => res,
        };
        let (tcp, peer_addr) = match accepted {
            Ok(v) => v,
            Err(e) => {
                log::warn!("clipboard accept error: {e}");
                continue;
            }
        };
        let acceptor = acceptor.clone();
        let state = Arc::clone(&state);
        spawn_local(async move {
            if let Err(e) = handle_incoming(tcp, peer_addr, acceptor, state, max_size).await {
                log::debug!("clipboard incoming from {peer_addr}: {e}");
            }
        });
    }
}

async fn handle_incoming(
    tcp: TcpStream,
    peer_addr: SocketAddr,
    acceptor: TlsAcceptor,
    state: Arc<Mutex<SharedState>>,
    max_size: usize,
) -> Result<(), ClipboardError> {
    let _ = tcp.set_nodelay(true);
    let mut tls = tokio::time::timeout(CONNECT_TIMEOUT, acceptor.accept(tcp))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "clipboard tls accept timeout"))??;

    let payload = tokio::time::timeout(IO_TIMEOUT, read_frame(&mut tls, max_size))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "clipboard read timeout"))??;

    let hash = payload.hash();
    let already_same = {
        let st = state.lock().expect("clipboard state lock");
        st.last_hash == Some(hash)
    };

    if !already_same {
        // Record hash before writing so the watcher never bounces our own write back.
        {
            let mut st = state.lock().expect("clipboard state lock");
            st.last_hash = Some(hash);
            st.last_payload = Some(payload.clone());
            // Mark every target sharing peer_addr.ip() as already having this hash.
            let matching: Vec<SocketAddr> = st
                .targets
                .iter()
                .copied()
                .filter(|t| t.ip() == peer_addr.ip())
                .collect();
            for t in matching {
                st.last_pushed.insert(t, hash);
            }
        }
        let to_write = payload.clone();
        let write_res = tokio::task::spawn_blocking(move || write_local_clipboard(&to_write)).await;
        match write_res {
            Ok(Ok(())) => {
                let mut st = state.lock().expect("clipboard state lock");
                st.last_seq = clipboard_seq_number();
                log::info!(
                    "clipboard synced {} from {}",
                    payload.summary(),
                    peer_addr.ip()
                );
            }
            Ok(Err(e)) => {
                log::warn!("clipboard write failed: {e}");
            }
            Err(e) => {
                log::warn!("clipboard write task join error: {e}");
            }
        }
    }

    let _ = tokio::time::timeout(IO_TIMEOUT, async {
        tls.write_all(&[ACK_OK]).await?;
        tls.flush().await?;
        let _ = tls.shutdown().await;
        Ok::<(), io::Error>(())
    })
    .await;

    Ok(())
}

/// Checks the local clipboard and returns `Some((hash, payload))` if content changed.
async fn refresh_local_state(
    state: &Arc<Mutex<SharedState>>,
    max_size: usize,
    force_read: bool,
) -> Option<([u8; 32], ClipboardPayload)> {
    if !force_read {
        if let Some(seq) = clipboard_seq_number() {
            let st = state.lock().expect("clipboard state lock");
            if st.last_seq == Some(seq) {
                return None;
            }
        }
    }

    let seq_before = clipboard_seq_number();
    let read = tokio::task::spawn_blocking(move || read_local_clipboard(max_size)).await;
    let payload = match read {
        Ok(Ok(Some(p))) => p,
        Ok(Ok(None)) => {
            if let Some(seq) = seq_before {
                let mut st = state.lock().expect("clipboard state lock");
                st.last_seq = Some(seq);
            }
            return None;
        }
        Ok(Err(e)) => {
            log::debug!("clipboard read skipped: {e}");
            if let Some(seq) = seq_before {
                let mut st = state.lock().expect("clipboard state lock");
                st.last_seq = Some(seq);
            }
            return None;
        }
        Err(e) => {
            log::debug!("clipboard read task join error: {e}");
            return None;
        }
    };

    let hash = payload.hash();
    let mut st = state.lock().expect("clipboard state lock");
    if let Some(seq) = seq_before {
        st.last_seq = Some(seq);
    }
    if st.last_hash == Some(hash) {
        return None;
    }
    st.last_hash = Some(hash);
    st.last_payload = Some(payload.clone());
    Some((hash, payload))
}

async fn run_watcher(
    connector: TlsConnector,
    state: Arc<Mutex<SharedState>>,
    sync_notify: Arc<Notify>,
    max_size: usize,
    cancel: CancellationToken,
) {
    let mut interval = tokio::time::interval(POLL_INTERVAL);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            _ = interval.tick() => {}
            _ = sync_notify.notified() => {}
        }

        let has_targets = {
            let st = state.lock().expect("clipboard state lock");
            !st.targets.is_empty()
        };
        if !has_targets {
            // Still track local sequence/hash so connecting later does not unexpectedly
            // suppress a future copy, and keeps last_payload fresh for `sync_to`.
            let _ = refresh_local_state(&state, max_size, false).await;
            continue;
        }

        let Some((hash, payload)) = refresh_local_state(&state, max_size, false).await else {
            continue;
        };

        let targets: Vec<SocketAddr> = {
            let st = state.lock().expect("clipboard state lock");
            st.targets
                .iter()
                .copied()
                .filter(|t| st.last_pushed.get(t) != Some(&hash))
                .collect()
        };

        for target in targets {
            let connector = connector.clone();
            let payload = payload.clone();
            let state = Arc::clone(&state);
            spawn_local(async move {
                match send_payload(&connector, target, &payload).await {
                    Ok(()) => {
                        log::info!("clipboard sent {} to {target}", payload.summary());
                        let mut st = state.lock().expect("clipboard state lock");
                        st.last_pushed.insert(target, hash);
                    }
                    Err(e) => {
                        log::debug!("clipboard send to {target} failed: {e}");
                    }
                }
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use tokio::task::LocalSet;

    fn temp_cert_file(tag: &str) -> (PathBuf, String) {
        let dir = std::env::temp_dir().join(format!(
            "lan-mouse-clip-test-{}-{tag}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("cert.pem");
        let _ = std::fs::remove_file(&path);
        let cert = crypto::load_or_generate_key_and_cert(&path).expect("gen cert");
        let fp = crypto::certificate_fingerprint(&cert);
        (path, fp)
    }

    #[tokio::test]
    async fn frame_roundtrip_text_and_png() {
        let payloads = [
            ClipboardPayload::Text("你好 Lan Mouse 剪贴板!".to_string()),
            ClipboardPayload::Png(vec![0x89, b'P', b'N', b'G', 1, 2, 3, 4]),
        ];
        for p in payloads {
            let mut buf = Vec::new();
            write_frame(&mut buf, &p).await.unwrap();
            let mut cursor = Cursor::new(buf);
            let decoded = read_frame(&mut cursor, 1024 * 1024).await.unwrap();
            assert_eq!(decoded, p);
        }
    }

    #[test]
    fn png_rgba_roundtrip() {
        let rgba = vec![
            255, 0, 0, 255, 0, 255, 0, 255, 0, 0, 255, 255, 12, 34, 56, 200,
        ];
        let png = encode_rgba_to_png(2, 2, &rgba).unwrap();
        let (w, h, out) = decode_png_to_rgba(&png).unwrap();
        assert_eq!((w, h), (2, 2));
        assert_eq!(out, rgba);
    }

    #[tokio::test]
    async fn mtls_clipboard_enforces_authorized_fingerprint() {
        LocalSet::new()
            .run_until(async {
                let (server_pem, _server_fp) = temp_cert_file("server");
                let (good_pem, good_fp) = temp_cert_file("good");
                let (bad_pem, _bad_fp) = temp_cert_file("bad");

                let authorized = Arc::new(RwLock::new(HashMap::from([(
                    good_fp,
                    "good-client".to_string(),
                )])));

                let (acceptor, _) = build_tls_configs(&server_pem, Arc::clone(&authorized)).unwrap();
                let (_, good_conn) =
                    build_tls_configs(&good_pem, Arc::new(RwLock::new(HashMap::new()))).unwrap();
                let (_, bad_conn) =
                    build_tls_configs(&bad_pem, Arc::new(RwLock::new(HashMap::new()))).unwrap();

                let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
                let addr = listener.local_addr().unwrap();

                let received = Arc::new(Mutex::new(None));
                let received_srv = Arc::clone(&received);

                let srv_task = spawn_local(async move {
                    for _ in 0..2 {
                        let (tcp, _) = listener.accept().await.unwrap();
                        let acc = acceptor.clone();
                        let rec = Arc::clone(&received_srv);
                        spawn_local(async move {
                            if let Ok(mut tls) = acc.accept(tcp).await {
                                if let Ok(frame) = read_frame(&mut tls, 1024 * 1024).await {
                                    *rec.lock().unwrap() = Some(frame);
                                    let _ = tls.write_all(&[ACK_OK]).await;
                                    let _ = tls.flush().await;
                                    let _ = tls.shutdown().await;
                                }
                            }
                        });
                    }
                });

                let payload = ClipboardPayload::Text("中文剪贴板同步测试".into());
                // Authorized client must succeed
                send_payload(&good_conn, addr, &payload).await.unwrap();
                assert_eq!(received.lock().unwrap().clone(), Some(payload.clone()));

                // Unauthorized client must fail
                assert!(send_payload(&bad_conn, addr, &payload).await.is_err());

                let _ = tokio::time::timeout(Duration::from_secs(2), srv_task).await;

                for p in [server_pem, good_pem, bad_pem] {
                    if let Some(dir) = p.parent() {
                        let _ = std::fs::remove_dir_all(dir);
                    }
                }
            })
            .await;
    }
}
