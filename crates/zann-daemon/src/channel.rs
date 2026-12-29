use crate::{DaemonError, Result};
use std::os::unix::net::UnixStream;
use zann_client::browser_ipc::{EncryptedFrame, NoiseHandshakePacket};
use zann_crypto::ipc_transport::{IpcHandshake, IpcTransport};
use zeroize::Zeroizing;

pub(crate) struct Channel<'a> {
    stream: &'a mut UnixStream,
    noise: IpcTransport,
    binding: [u8; 32],
    pub icon_page: Option<(
        zann_client::browser_ipc::BrowserScope,
        std::collections::BTreeSet<String>,
    )>,
    pub link: Option<crate::engine::WebsiteReview>,
    pub observer: Option<std::sync::Arc<zann_client::app::local::LoginInvalidation>>,
    confirmation_pending: bool,
    account_pending: bool,
}
impl<'a> Channel<'a> {
    pub fn accept(stream: &'a mut UnixStream, mut handshake: IpcHandshake) -> Result<Self> {
        let bytes = crate::transport::read(stream)?.ok_or(DaemonError::Protocol)?;
        let packet: NoiseHandshakePacket = serde_json::from_slice(&bytes)?;
        handshake.read(&packet.decode()?)?;
        let reply = NoiseHandshakePacket::new(&handshake.write()?);
        crate::transport::write(stream, &serde_json::to_vec(&reply)?)?;
        let binding = handshake.binding()?;
        Ok(Self {
            binding,
            icon_page: None,
            link: None,
            observer: None,
            confirmation_pending: false,
            account_pending: false,
            stream,
            noise: handshake.finish()?,
        })
    }
    pub fn invalidator(
        &self,
    ) -> Result<std::sync::Arc<zann_client::app::local::LoginInvalidation>> {
        let socket = self.stream.try_clone()?;
        Ok(std::sync::Arc::new(move || {
            // Shutdown is idempotent and wakes the blocked notification socket.
            let _ = socket.shutdown(std::net::Shutdown::Both);
        }))
    }
    pub fn binding(&self) -> &[u8; 32] {
        &self.binding
    }
    pub fn await_confirmation(&mut self) {
        self.confirmation_pending = true;
    }
    pub fn await_account_ceremony(&mut self) {
        self.account_pending = true;
    }
    pub fn read(&mut self) -> Result<Option<Zeroizing<Vec<u8>>>> {
        if self.observer.is_some() {
            // A subscribed socket is terminal. No data, requests or pings:
            // close on cancellation, invalidation, or any further input.
            use std::io::Read;
            self.stream.set_read_timeout(None)?;
            let _ = self.stream.read(&mut [0u8; 1])?;
            return Ok(None);
        }
        let duration = if std::mem::take(&mut self.account_pending) {
            std::time::Duration::from_secs(120)
        } else if std::mem::take(&mut self.confirmation_pending) {
            std::time::Duration::from_secs(35)
        } else {
            std::time::Duration::from_millis(
                zann_client::browser_ipc::CHANNEL_IDLE_TIMEOUT_MS.into(),
            )
        };
        let Some(bytes) = crate::transport::read_deadline(self.stream, duration)? else {
            return Ok(None);
        };
        let packet: EncryptedFrame = serde_json::from_slice(&bytes)?;
        Ok(Some(packet.open(&mut self.noise)?))
    }
    pub fn write(&mut self, plaintext: &[u8]) -> Result<()> {
        let packet = EncryptedFrame::seal(&mut self.noise, plaintext)?;
        crate::transport::write(self.stream, &serde_json::to_vec(&packet)?)?;
        Ok(())
    }
}
