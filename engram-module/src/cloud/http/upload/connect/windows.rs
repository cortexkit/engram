use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio_util::sync::{CancellationToken, WaitForCancellationFutureOwned};

use super::Priority;

// One bandwidth-delay product at 200 Mbit/s and 40 ms. Limit individual
// writes as well so Winsock is never asked to queue an entire upload object.
pub(super) const SEND_BUFFER: u32 = 1024 * 1024;
const MAX_WRITE: usize = 32 * 1024;

pub(super) struct Stream {
    tcp: Option<TcpStream>,
    cut: CancellationToken,
    cancelled: Pin<Box<WaitForCancellationFutureOwned>>,
    priority: Arc<Priority>,
}

impl Stream {
    pub(super) fn new(tcp: TcpStream, cut: CancellationToken, priority: Arc<Priority>) -> Self {
        Self {
            tcp: Some(tcp),
            cancelled: Box::pin(cut.clone().cancelled_owned()),
            cut,
            priority,
        }
    }

    fn abort(&mut self) {
        if let Some(tcp) = self.tcp.take() {
            if let Err(error) = tcp.set_zero_linger() {
                self.priority.refused(&error);
            }
            // Close without shutdown(SD_SEND): it would queue a FIN after
            // the unsent data instead of resetting the connection.
            drop(tcp);
        }
    }

    fn live(&mut self, cx: &mut Context<'_>) -> io::Result<&mut TcpStream> {
        if self.cancelled.as_mut().poll(cx).is_ready() {
            self.abort();
        }
        self.tcp
            .as_mut()
            .ok_or_else(|| io::ErrorKind::ConnectionAborted.into())
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        // The runtime can shut down before polling a cancelled socket again.
        if self.cut.is_cancelled() {
            self.abort();
        }
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(self.live(cx)?).poll_read(cx, buf)
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(self.live(cx)?).poll_write(cx, &bytes[..bytes.len().min(MAX_WRITE)])
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.live(cx)?).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // A timeout or early reply is not a cut-off. Close normally in that
        // case; up to the configured send buffer can still be transmitted.
        Pin::new(self.live(cx)?).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn pair() -> (CancellationToken, Stream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let sender = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (receiver, _) = listener.accept().await.unwrap();
        let cut = CancellationToken::new();
        (
            cut.clone(),
            Stream::new(sender, cut, Priority::start()),
            receiver,
        )
    }

    #[tokio::test]
    async fn dropping_a_cut_socket_without_polling_it_resets_the_receiver() {
        let (cut, mut sender, mut receiver) = pair().await;
        sender.write_all(&[1]).await.unwrap();
        assert_eq!(receiver.read_u8().await.unwrap(), 1);
        cut.cancel();
        drop(sender);
        let error = tokio::time::timeout(Duration::from_secs(2), receiver.read_u8())
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
    }

    #[tokio::test]
    async fn an_uncut_socket_closes_with_a_clean_end() {
        let (_, mut sender, mut receiver) = pair().await;
        sender.write_all(&[1]).await.unwrap();
        sender.shutdown().await.unwrap();
        drop(sender);
        let mut bytes = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), receiver.read_to_end(&mut bytes))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(bytes, [1]);
    }
}
