//! # detent-ipc
//!
//! The protocol between the unelevated app/CLI and the elevated
//! `detent-helper.exe`, over a named pipe (`\\.\pipe\detent-helper-<session>`).
//!
//! **The request list is short on purpose** (PLAN §3, THREAT_MODEL): install
//! Windows Update items *by id* (the helper queries WUA again itself), install
//! pack drivers *by manifest id* (from a manifest the helper verified),
//! Microsoft Update Catalog drivers *by update id*, NVIDIA drivers *by
//! download id* and depot drivers *by offer id* (the helper repeats the
//! lookup and downloads itself), roll
//! back a device or everything from one journal entry (one confirmation),
//! create a restore point, plus status/subscribe/cancel. No
//! paths, hashes or commands ever come from the caller, and every id is
//! validated on deserialization (see `detent_core::ids`).
//!
//! Wire format: each frame is a little-endian `u32` length followed by that
//! many bytes of UTF-8 JSON; frames over [`MAX_FRAME_LEN`] are rejected
//! before allocating. The client speaks first with [`Hello`]; the helper
//! answers [`HelloAck`] or an error and closes on a protocol mismatch.

pub mod boot;
pub mod client;
pub mod files;
pub mod pipe;

use std::io::{Read, Write};

pub use boot::boot_time;
use detent_core::{
    ids::{
        CandidateId, DepotOfferId, DeviceInstanceId, EntryId, HardwareId, ManifestId, Sha256Digest,
        UpdateId,
    },
    journal::RestorePointStatus,
    pipeline::ItemView,
    runner::BatchEvent,
    source::RollbackOutcome,
};
use futures::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

/// Protocol version. Bump on any incompatible change to the messages below.
pub const PROTOCOL_VERSION: u32 = 7;

/// Largest accepted frame payload (1 MiB). A 300-driver status fits easily.
pub const MAX_FRAME_LEN: usize = 1 << 20;

/// Pipe name for a Windows session. The helper creates it with an ACL that
/// admits only the interactive user of that session (see THREAT_MODEL).
#[must_use]
pub fn pipe_name(session_id: u32) -> String {
    format!(r"\\.\pipe\detent-helper-{session_id}")
}

/// Who is connecting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientKind {
    App,
    Cli,
    /// `detent mcp`: an agent is driving. The helper always shows its own
    /// confirmation window for installs.
    Mcp,
}

/// First message from the client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hello {
    pub protocol: u32,
    pub client: ClientKind,
    pub client_version: String,
}

/// The helper's answer to [`Hello`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HelloAck {
    pub protocol: u32,
    pub helper_version: String,
}

/// One thing to install. Ids only: the helper resolves everything else itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind", deny_unknown_fields)]
pub enum InstallItem {
    /// Install a Windows Update driver by `UpdateID`; the helper searches WUA again.
    InstallWindowsUpdate { update_id: UpdateId },
    /// Install a driver-pack entry from a manifest the helper verified.
    InstallPackDriver { manifest_id: ManifestId },
    /// Install a Microsoft Update Catalog driver by its update id; the helper
    /// searches the catalog again for the devices it sees and takes the
    /// download link only from the catalog's own answer.
    InstallCatalogDriver { update_id: UpdateId },
    /// Install an NVIDIA driver by NVIDIA's download id; the helper repeats
    /// NVIDIA's lookup for the GPUs it sees and requires the same id.
    InstallNvidiaDriver { download_id: u32, studio: bool },
    /// Install a driver from the helper's own depot (`depot.json`, see
    /// [`Request::SetDepot`]) by offer id; the helper asks the depot for the
    /// offer again. The hash and hardware id only narrow what the helper
    /// accepts: the depot's answer must name the same device id and, when
    /// given, the same bundle. Protocol 6.
    InstallDepotDriver {
        offer_id: DepotOfferId,
        bundle_sha256: Option<Sha256Digest>,
        hardware_id: HardwareId,
    },
    /// Install a driver Detent found in an upstream itself (no depot) and
    /// made into a bundle unelevated, left in the helper's intake folder
    /// ([`files::INTAKE_DIR`]) under its SHA-256. The helper copies it into
    /// its admin-only staging, requires that hash, the offer id in its
    /// manifest and the hardware id in its INF for this system, and builds
    /// the offer from the INF alone (version, date, provider, class):
    /// nothing else in the request or the bundle is believed. Without a
    /// hash nothing is installed. Protocol 7.
    InstallUpstreamDriver {
        offer_id: DepotOfferId,
        bundle_sha256: Option<Sha256Digest>,
        hardware_id: HardwareId,
    },
}

/// Correlates a response with its request.
pub type RequestId = u64;

/// Requests. This list is the helper's whole attack surface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "request", deny_unknown_fields)]
pub enum Request {
    /// Install these items. The helper shows its own confirmation window
    /// listing them before anything happens. Sent while a batch runs, the
    /// items are added to it (the knob's "Add n"; also how Retry is sent).
    Install {
        items: Vec<InstallItem>,
        restore_point: bool,
    },
    /// Roll back one device's driver.
    Rollback {
        device_instance_id: DeviceInstanceId,
    },
    /// Undo everything still undoable from one journal entry (a batch or a
    /// rollback), newest change first, after **one** confirmation window
    /// that lists every device.
    RollbackEntry { entry: EntryId },
    /// Create a restore point now.
    CreateRestorePoint,
    /// Current state.
    Status,
    /// Stream [`HelperEvent`]s on this connection.
    Subscribe,
    /// `item: None` cancels the batch; `Some` takes one item out (skip).
    Cancel { item: Option<CandidateId> },
    /// The client is done with the batch: it finishes once nothing is left
    /// to do. Nothing queued is cancelled (items another client added a
    /// moment ago still install); an `Install` sent after it waits for the
    /// next batch (`Busy` until this one has finished). Protocol 5.
    Close,
    /// Replaces the helper's list of driver-pack folders it may install
    /// from ([`files::PACK_FOLDERS_FILE`]). Folders that are not on the list
    /// yet are shown in the helper's window first; taking folders off needs
    /// no confirmation. Only local `X:\...` folders are kept.
    SetPackFolders { folders: Vec<String> },
    /// Copies every third-party driver package a present device uses into a
    /// new backup ([`files::BACKUPS_DIR`]). Keeps the newest
    /// [`files::MAX_BACKUPS`]; at most one backup per minute.
    Backup,
    /// Puts back, from a backup, the driver of every device whose driver
    /// changed since, after **one** confirmation that lists them.
    RestoreBackup { backup: files::BackupId },
    /// Sets (`Some`) or clears (`None`) the depot the helper installs depot
    /// drivers from (`%ProgramData%\Detent\depot.json`, administrators
    /// only). Setting one is shown in the helper's window first; clearing
    /// needs no confirmation. Protocol 6.
    SetDepot { depot: Option<DepotLogin> },
}

/// A depot and this PC's token for it ([`Request::SetDepot`]). Its
/// `Debug` leaves the token out.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DepotLogin {
    /// `http://host:port` or `https://host[:port]`, nothing after the
    /// authority. The helper checks it.
    pub url: String,
    /// Bearer token from pairing.
    pub token: String,
}

impl std::fmt::Debug for DepotLogin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DepotLogin")
            .field("url", &self.url)
            .finish_non_exhaustive()
    }
}

/// Client → helper.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "type", deny_unknown_fields)]
pub enum ClientMessage {
    Hello(Hello),
    Request { id: RequestId, body: Request },
}

/// What the helper is doing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "state")]
pub enum HelperStatus {
    Idle,
    /// Its confirmation window is open.
    AwaitingConfirmation,
    Running {
        items: Vec<ItemView>,
    },
}

/// Successful responses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "response")]
pub enum Response {
    /// The user confirmed in the helper's window; the batch runs (events follow).
    Accepted,
    Status(HelperStatus),
    RestorePoint(RestorePointStatus),
    Rollback(RollbackOutcome),
    /// One result per device of a [`Request::RollbackEntry`], in the order
    /// they were undone. Some may have failed; the rest still ran.
    RollbackEntry {
        results: Vec<DeviceRollback>,
    },
    Subscribed,
    Cancelled,
    /// The helper's pack-folder list now.
    PackFolders {
        folders: Vec<String>,
    },
    /// The new backup.
    Backup(files::BackupInfo),
    /// One result per device of a [`Request::RestoreBackup`].
    RestoreBackup {
        results: Vec<DeviceRollback>,
    },
    /// The depot the helper uses now (its URL; never the token), if any.
    Depot {
        url: Option<String>,
    },
}

/// One device of a [`Request::RollbackEntry`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceRollback {
    pub device_instance_id: DeviceInstanceId,
    pub result: RollbackResult,
}

/// How one device's rollback went.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "result")]
pub enum RollbackResult {
    RolledBack(RollbackOutcome),
    Failed { message: String },
}

/// Error codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    /// Protocol versions differ; the connection closes.
    VersionMismatch,
    /// Hello was not the first message, or came twice.
    BadHandshake,
    /// The user declined in the helper's confirmation window.
    Declined,
    /// Another operation is running.
    Busy,
    /// Unknown update / manifest / device.
    NotFound,
    /// Refused by policy (the helper re-evaluates every item).
    Policy,
    /// A preflight check blocks installing now (pending restart, battery,
    /// BitLocker, low disk space...); the message says which.
    Preflight,
    /// Malformed request.
    Invalid,
    Internal,
}

/// An error response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[error("{code:?}: {message}")]
pub struct IpcError {
    pub code: ErrorCode,
    pub message: String,
}

/// Events pushed to subscribers.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "event", content = "data")]
pub enum HelperEvent {
    Batch(BatchEvent),
}

/// Helper → client.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "type", content = "data")]
pub enum HelperMessage {
    HelloAck(HelloAck),
    Response {
        id: RequestId,
        result: Result<Response, IpcError>,
    },
    Event(HelperEvent),
    /// Sent before closing a connection that failed the handshake.
    Error(IpcError),
}

impl Hello {
    /// A hello for this build.
    #[must_use]
    pub fn new(client: ClientKind) -> Self {
        Self {
            protocol: PROTOCOL_VERSION,
            client,
            client_version: env!("CARGO_PKG_VERSION").to_owned(),
        }
    }
}

/// Helper side of the handshake.
pub fn accept_hello(hello: &Hello, helper_version: &str) -> Result<HelloAck, IpcError> {
    if hello.protocol != PROTOCOL_VERSION {
        return Err(IpcError {
            code: ErrorCode::VersionMismatch,
            message: format!(
                "client speaks protocol {}, helper speaks {PROTOCOL_VERSION}; update Detent",
                hello.protocol
            ),
        });
    }
    Ok(HelloAck {
        protocol: PROTOCOL_VERSION,
        helper_version: helper_version.to_owned(),
    })
}

/// Framing errors.
#[derive(Debug, thiserror::Error)]
pub enum FrameError {
    #[error("frame of {0} bytes exceeds the {MAX_FRAME_LEN}-byte limit")]
    TooLarge(usize),
    #[error("connection closed in the middle of a frame")]
    Truncated,
    #[error("malformed message: {0}")]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

/// Encodes one message as a frame.
pub fn encode<T: Serialize>(msg: &T) -> Result<Vec<u8>, FrameError> {
    let body = serde_json::to_vec(msg)?;
    if body.len() > MAX_FRAME_LEN {
        return Err(FrameError::TooLarge(body.len()));
    }
    let len = u32::try_from(body.len()).map_err(|_| FrameError::TooLarge(body.len()))?;
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

fn frame_len(header: [u8; 4]) -> Result<usize, FrameError> {
    let len = u32::from_le_bytes(header) as usize;
    if len > MAX_FRAME_LEN {
        return Err(FrameError::TooLarge(len));
    }
    Ok(len)
}

/// Incremental decoder for byte streams that arrive in arbitrary chunks.
#[derive(Debug, Default)]
pub struct FrameDecoder {
    buf: Vec<u8>,
}

impl FrameDecoder {
    /// A new, empty decoder.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends received bytes.
    pub fn push(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    /// The next complete message, if one is buffered.
    pub fn next_message<T: DeserializeOwned>(&mut self) -> Result<Option<T>, FrameError> {
        let Some(header) = self.buf.first_chunk::<4>() else {
            return Ok(None);
        };
        let len = frame_len(*header)?;
        if self.buf.len() < 4 + len {
            return Ok(None);
        }
        let msg = serde_json::from_slice(&self.buf[4..4 + len]);
        self.buf.drain(..4 + len);
        Ok(Some(msg?))
    }

    /// Bytes buffered but not yet a full frame. Non-zero at EOF means truncation.
    #[must_use]
    pub fn pending(&self) -> usize {
        self.buf.len()
    }
}

/// Reads one frame. `Ok(None)` on a clean EOF between frames.
pub fn read_frame<T: DeserializeOwned>(r: &mut impl Read) -> Result<Option<T>, FrameError> {
    let mut header = [0u8; 4];
    let mut got = 0;
    while got < 4 {
        match r.read(&mut header[got..])? {
            0 if got == 0 => return Ok(None),
            0 => return Err(FrameError::Truncated),
            n => got += n,
        }
    }
    let mut body = vec![0u8; frame_len(header)?];
    r.read_exact(&mut body).map_err(|e| match e.kind() {
        std::io::ErrorKind::UnexpectedEof => FrameError::Truncated,
        _ => FrameError::Io(e),
    })?;
    Ok(Some(serde_json::from_slice(&body)?))
}

/// Writes one frame.
pub fn write_frame<T: Serialize>(w: &mut impl Write, msg: &T) -> Result<(), FrameError> {
    w.write_all(&encode(msg)?)?;
    w.flush()?;
    Ok(())
}

/// Async [`read_frame`] (any `futures::io::AsyncRead`; use `tokio-util` compat with tokio).
pub async fn read_frame_async<T: DeserializeOwned>(
    r: &mut (impl AsyncRead + Unpin),
) -> Result<Option<T>, FrameError> {
    let mut header = [0u8; 4];
    let mut got = 0;
    while got < 4 {
        match r.read(&mut header[got..]).await? {
            0 if got == 0 => return Ok(None),
            0 => return Err(FrameError::Truncated),
            n => got += n,
        }
    }
    let mut body = vec![0u8; frame_len(header)?];
    r.read_exact(&mut body).await.map_err(|e| match e.kind() {
        std::io::ErrorKind::UnexpectedEof => FrameError::Truncated,
        _ => FrameError::Io(e),
    })?;
    Ok(Some(serde_json::from_slice(&body)?))
}

/// Async [`write_frame`].
pub async fn write_frame_async<T: Serialize>(
    w: &mut (impl AsyncWrite + Unpin),
    msg: &T,
) -> Result<(), FrameError> {
    w.write_all(&encode(msg)?).await?;
    w.flush().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use std::io::Cursor;

    fn install() -> ClientMessage {
        ClientMessage::Request {
            id: 7,
            body: Request::Install {
                items: vec![
                    InstallItem::InstallWindowsUpdate {
                        update_id: UpdateId::new("0b4a5f2e-1c3d-4e5f-8a9b-0c1d2e3f4a5b").unwrap(),
                    },
                    InstallItem::InstallPackDriver {
                        manifest_id: ManifestId::new("dp-biometric-goodix-3f2a").unwrap(),
                    },
                    InstallItem::InstallCatalogDriver {
                        update_id: UpdateId::new("764a9445-cb87-4b73-9d7d-c23b4654d2e9").unwrap(),
                    },
                    InstallItem::InstallNvidiaDriver {
                        download_id: 280_034,
                        studio: false,
                    },
                    InstallItem::InstallDepotDriver {
                        offer_id: DepotOfferId::new("sdio:DP_WLAN/x.inf").unwrap(),
                        bundle_sha256: None,
                        hardware_id: HardwareId::new(r"PCI\VEN_8086&DEV_2723").unwrap(),
                    },
                    InstallItem::InstallUpstreamDriver {
                        offer_id: DepotOfferId::new("intel:wifi").unwrap(),
                        bundle_sha256: Some(Sha256Digest::new("ab".repeat(32)).unwrap()),
                        hardware_id: HardwareId::new(r"PCI\VEN_8086&DEV_2723").unwrap(),
                    },
                ],
                restore_point: true,
            },
        }
    }

    #[test]
    fn wire_format_is_stable() {
        // Golden: changing this string means bumping PROTOCOL_VERSION.
        let json = serde_json::to_string(&install()).unwrap();
        assert_eq!(
            json,
            r#"{"type":"request","id":7,"body":{"request":"install","items":[{"kind":"install_windows_update","update_id":"0b4a5f2e-1c3d-4e5f-8a9b-0c1d2e3f4a5b"},{"kind":"install_pack_driver","manifest_id":"dp-biometric-goodix-3f2a"},{"kind":"install_catalog_driver","update_id":"764a9445-cb87-4b73-9d7d-c23b4654d2e9"},{"kind":"install_nvidia_driver","download_id":280034,"studio":false},{"kind":"install_depot_driver","offer_id":"sdio:DP_WLAN/x.inf","bundle_sha256":null,"hardware_id":"PCI\\VEN_8086&DEV_2723"},{"kind":"install_upstream_driver","offer_id":"intel:wifi","bundle_sha256":"abababababababababababababababababababababababababababababababab","hardware_id":"PCI\\VEN_8086&DEV_2723"}],"restore_point":true}}"#
        );
    }

    #[test]
    fn every_request_round_trips() {
        let dev = DeviceInstanceId::new(r"PCI\VEN_8086&DEV_51F0\3&11583659&0&A3").unwrap();
        let reqs = vec![
            install(),
            ClientMessage::Hello(Hello::new(ClientKind::Mcp)),
            ClientMessage::Request {
                id: 1,
                body: Request::Rollback {
                    device_instance_id: dev,
                },
            },
            ClientMessage::Request {
                id: 2,
                body: Request::CreateRestorePoint,
            },
            ClientMessage::Request {
                id: 8,
                body: Request::RollbackEntry { entry: EntryId(4) },
            },
            ClientMessage::Request {
                id: 3,
                body: Request::Status,
            },
            ClientMessage::Request {
                id: 9,
                body: Request::SetPackFolders {
                    folders: vec![r"C:\SDIO".into()],
                },
            },
            ClientMessage::Request {
                id: 10,
                body: Request::Backup,
            },
            ClientMessage::Request {
                id: 12,
                body: Request::SetDepot {
                    depot: Some(DepotLogin {
                        url: "http://depot:8740".into(),
                        token: "t".into(),
                    }),
                },
            },
            ClientMessage::Request {
                id: 13,
                body: Request::SetDepot { depot: None },
            },
            ClientMessage::Request {
                id: 11,
                body: Request::RestoreBackup {
                    backup: files::BackupId::new("20261221-045012").unwrap(),
                },
            },
            ClientMessage::Request {
                id: 4,
                body: Request::Subscribe,
            },
            ClientMessage::Request {
                id: 5,
                body: Request::Cancel { item: None },
            },
            ClientMessage::Request {
                id: 9,
                body: Request::Close,
            },
            ClientMessage::Request {
                id: 6,
                body: Request::Cancel {
                    item: Some(CandidateId::new("wu:x:1").unwrap()),
                },
            },
        ];
        for r in reqs {
            let frame = encode(&r).unwrap();
            let back: ClientMessage = read_frame(&mut Cursor::new(frame)).unwrap().unwrap();
            assert_eq!(back, r);
        }
    }

    #[test]
    fn rollback_entry_replies_round_trip() {
        let dev = DeviceInstanceId::new(r"USB\VID_1038&PID_12AA\1").unwrap();
        let msg = HelperMessage::Response {
            id: 3,
            result: Ok(Response::RollbackEntry {
                results: vec![
                    DeviceRollback {
                        device_instance_id: dev.clone(),
                        result: RollbackResult::RolledBack(RollbackOutcome {
                            method: detent_core::journal::RollbackMethod::RemoveAndRescan,
                            bound_after: None,
                            reboot_required: false,
                        }),
                    },
                    DeviceRollback {
                        device_instance_id: dev,
                        result: RollbackResult::Failed {
                            message: "no previous driver".into(),
                        },
                    },
                ],
            }),
        };
        let frame = encode(&msg).unwrap();
        let back: HelperMessage = read_frame(&mut Cursor::new(frame)).unwrap().unwrap();
        assert_eq!(back, msg);
    }

    #[test]
    fn callers_cannot_smuggle_paths_or_extra_fields() {
        let bad_manifest = r#"{"type":"request","id":1,"body":{"request":"install","items":[{"kind":"install_pack_driver","manifest_id":"..\\..\\evil.inf"}],"restore_point":true}}"#;
        assert!(serde_json::from_str::<ClientMessage>(bad_manifest).is_err());
        let bad_update = r#"{"type":"request","id":1,"body":{"request":"install","items":[{"kind":"install_windows_update","update_id":"C:\\x.cab"}],"restore_point":true}}"#;
        assert!(serde_json::from_str::<ClientMessage>(bad_update).is_err());
        let extra = r#"{"type":"request","id":1,"body":{"request":"install","items":[{"kind":"install_windows_update","update_id":"0b4a5f2e-1c3d-4e5f-8a9b-0c1d2e3f4a5b","path":"C:\\x.inf"}],"restore_point":true}}"#;
        assert!(serde_json::from_str::<ClientMessage>(extra).is_err());
        let sha = r#"{"type":"request","id":1,"body":{"request":"install","items":[],"restore_point":true,"sha256":"00"}}"#;
        assert!(serde_json::from_str::<ClientMessage>(sha).is_err());
        let bad_sha = r#"{"type":"request","id":1,"body":{"request":"install","items":[{"kind":"install_depot_driver","offer_id":"x","bundle_sha256":"C:\\x","hardware_id":"PCI\\X"}],"restore_point":true}}"#;
        assert!(serde_json::from_str::<ClientMessage>(bad_sha).is_err());
        let depot_path = r#"{"type":"request","id":1,"body":{"request":"set_depot","depot":{"url":"http://x","token":"t","path":"C:\\x"}}}"#;
        assert!(serde_json::from_str::<ClientMessage>(depot_path).is_err());
        let cmd = r#"{"type":"request","id":1,"body":{"request":"run","command":"cmd.exe"}}"#;
        assert!(serde_json::from_str::<ClientMessage>(cmd).is_err());
    }

    #[test]
    fn oversized_frames_are_rejected_without_allocating() {
        let mut frame = u32::try_from(MAX_FRAME_LEN + 1)
            .unwrap()
            .to_le_bytes()
            .to_vec();
        frame.extend_from_slice(b"{}");
        let r: Result<Option<ClientMessage>, _> = read_frame(&mut Cursor::new(&frame));
        assert!(matches!(r, Err(FrameError::TooLarge(_))));
        let mut d = FrameDecoder::new();
        d.push(&u32::MAX.to_le_bytes());
        assert!(matches!(
            d.next_message::<ClientMessage>(),
            Err(FrameError::TooLarge(_))
        ));
        let huge = "x".repeat(MAX_FRAME_LEN + 10);
        assert!(matches!(encode(&huge), Err(FrameError::TooLarge(_))));
    }

    #[test]
    fn truncation_and_clean_eof() {
        let frame = encode(&install()).unwrap();
        let r: Result<Option<ClientMessage>, _> =
            read_frame(&mut Cursor::new(&frame[..frame.len() - 3]));
        assert!(matches!(r, Err(FrameError::Truncated)));
        let r: Result<Option<ClientMessage>, _> = read_frame(&mut Cursor::new(&frame[..2]));
        assert!(matches!(r, Err(FrameError::Truncated)));
        let r: Option<ClientMessage> = read_frame(&mut Cursor::new(Vec::new())).unwrap();
        assert!(r.is_none());
    }

    #[test]
    fn decoder_handles_arbitrary_chunking() {
        let mut bytes = encode(&install()).unwrap();
        bytes.extend(
            encode(&ClientMessage::Request {
                id: 9,
                body: Request::Status,
            })
            .unwrap(),
        );
        let mut d = FrameDecoder::new();
        let mut got = Vec::new();
        for chunk in bytes.chunks(3) {
            d.push(chunk);
            while let Some(m) = d.next_message::<ClientMessage>().unwrap() {
                got.push(m);
            }
        }
        assert_eq!(got.len(), 2);
        assert_eq!(got[0], install());
        assert_eq!(d.pending(), 0);
    }

    #[test]
    fn malformed_json_is_an_error_and_skipped() {
        let mut d = FrameDecoder::new();
        d.push(&3u32.to_le_bytes());
        d.push(b"{{{");
        d.push(
            &encode(&ClientMessage::Request {
                id: 1,
                body: Request::Status,
            })
            .unwrap(),
        );
        assert!(matches!(
            d.next_message::<ClientMessage>(),
            Err(FrameError::Json(_))
        ));
        assert!(d.next_message::<ClientMessage>().unwrap().is_some());
    }

    #[test]
    fn handshake() {
        let ack = accept_hello(&Hello::new(ClientKind::App), "0.1.0").unwrap();
        assert_eq!(ack.protocol, PROTOCOL_VERSION);
        let old = Hello {
            protocol: 0,
            ..Hello::new(ClientKind::Cli)
        };
        assert_eq!(
            accept_hello(&old, "0.1.0").unwrap_err().code,
            ErrorCode::VersionMismatch
        );
    }

    #[test]
    fn helper_messages_round_trip_async() {
        let msgs = vec![
            HelperMessage::HelloAck(HelloAck {
                protocol: 1,
                helper_version: "0.1.0".into(),
            }),
            HelperMessage::Response {
                id: 7,
                result: Ok(Response::Accepted),
            },
            HelperMessage::Response {
                id: 8,
                result: Err(IpcError {
                    code: ErrorCode::Declined,
                    message: "user said no".into(),
                }),
            },
            HelperMessage::Response {
                id: 9,
                result: Ok(Response::Status(HelperStatus::Idle)),
            },
            HelperMessage::Event(HelperEvent::Batch(BatchEvent::RestorePoint(
                RestorePointStatus::Created { sequence: 3 },
            ))),
        ];
        futures::executor::block_on(async {
            let mut buf = futures::io::Cursor::new(Vec::new());
            for m in &msgs {
                write_frame_async(&mut buf, m).await.unwrap();
            }
            buf.set_position(0);
            let mut back = Vec::new();
            while let Some(m) = read_frame_async::<HelperMessage>(&mut buf).await.unwrap() {
                back.push(m);
            }
            assert_eq!(back, msgs);
        });
    }

    #[test]
    fn depot_login_debug_leaves_the_token_out() {
        let l = DepotLogin {
            url: "http://depot:8740".into(),
            token: "secret-token".into(),
        };
        let d = format!("{:?}", Request::SetDepot { depot: Some(l) });
        assert!(d.contains("http://depot:8740"), "{d}");
        assert!(!d.contains("secret-token"), "{d}");
    }

    #[test]
    fn pipe_name_is_per_session() {
        assert_eq!(pipe_name(2), r"\\.\pipe\detent-helper-2");
    }
}
