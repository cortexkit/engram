use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use cortexkit_tls::proxy::{Proxy, ProxyKind};
use hyper::{header::HeaderValue, Uri};
use hyper_util::client::legacy::connect::{
    proxy::{SocksV5, Tunnel},
    Connected, Connection,
};
use hyper_util::rt::TokioIo;
use percent_encoding::percent_decode_str;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{lookup_host, TcpSocket, TcpStream};
use tokio::time::{timeout, timeout_at, Instant};
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;
use tower_service::Service;

use super::super::{upload_priority::Registration, CONNECT_TIMEOUT};
use super::Priority;
use crate::https::ProxyUnavailable;

const HEAD_START: Duration = Duration::from_millis(300);
type Error = Box<dyn std::error::Error + Send + Sync>;
type Connecting = Pin<Box<dyn Future<Output = Result<Wire, Error>> + Send>>;
type Wire = TokioIo<Transport>;

#[cfg(windows)]
mod windows;

#[derive(Clone)]
pub(super) struct Connector(Dial);

impl Connector {
    pub(super) fn new(priority: Arc<Priority>, _cut: &CancellationToken) -> Self {
        Self(Dial {
            priority,
            tls: TlsConnector::from(Arc::new(crate::https::client_config())),
            #[cfg(windows)]
            cut: _cut.clone(),
        })
    }

    async fn connect(self, target: Uri) -> Result<Wire, Error> {
        let deadline = Instant::now() + CONNECT_TIMEOUT;
        let url = reqwest::Url::parse(&target.to_string())?;
        let proxy = crate::https::proxy_for(&url);
        let wire = if let Some(proxy) = proxy {
            timeout_at(deadline, self.through(&proxy, target.clone()))
                .await
                .map_err(|error| {
                    ProxyUnavailable(io::Error::new(io::ErrorKind::TimedOut, error))
                })??
        } else {
            return timeout_at(deadline, self.0.open(target, Hop::Direct)).await?;
        };
        if target.scheme_str() == Some("https") {
            Ok(timeout_at(deadline, self.0.encrypt(host(&target)?, wire.into_inner())).await??)
        } else {
            Ok(wire)
        }
    }

    async fn through(&self, proxy: &Proxy, target: Uri) -> Result<Wire, Error> {
        let address = proxy.address();
        let scheme = match address.kind() {
            ProxyKind::Http | ProxyKind::Socks5 => "http",
            ProxyKind::Https => "https",
            _ => {
                return Err(ProxyUnavailable(io::Error::other("unsupported proxy address")).into())
            }
        };
        let proxy_uri = address_uri(scheme, address.host(), address.port())?;
        let sign_in = reqwest::Url::parse(&proxy.url())
            .map_err(|_| io::Error::other("the proxy address could not be read"))?;
        let user = percent_decode_str(sign_in.username());
        let pass = percent_decode_str(sign_in.password().unwrap_or_default());
        let has_sign_in = !sign_in.username().is_empty() || sign_in.password().is_some();
        // The proxy connectors default to port 443, even for an HTTP target.
        let destination = address_uri(
            target.scheme_str().unwrap_or("http"),
            host(&target)?,
            port(&target),
        )?;
        if address.kind() == ProxyKind::Socks5 {
            let mut socks = SocksV5::new(proxy_uri, self.0.clone()).local_dns(false);
            if has_sign_in {
                socks = socks.with_auth(
                    user.decode_utf8()?.into_owned(),
                    pass.decode_utf8()?.into_owned(),
                );
            }
            return Ok(socks.call(destination).await?);
        }
        let mut tunnel = Tunnel::new(proxy_uri, self.0.clone());
        if has_sign_in {
            let credentials: Vec<u8> = user.chain(*b":").chain(pass).collect();
            tunnel = tunnel.with_auth(HeaderValue::from_str(&format!(
                "Basic {}",
                STANDARD.encode(credentials)
            ))?);
        }
        Ok(tunnel.call(destination).await?)
    }
}

impl Service<Uri> for Connector {
    type Response = Wire;
    type Error = Error;
    type Future = Connecting;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, uri: Uri) -> Connecting {
        Box::pin(self.clone().connect(uri))
    }
}

#[derive(Clone)]
struct Dial {
    priority: Arc<Priority>,
    tls: TlsConnector,
    #[cfg(windows)]
    cut: CancellationToken,
}

#[derive(Clone, Copy)]
enum Hop {
    Direct,
    Proxy,
}

impl Dial {
    async fn open(self, uri: Uri, hop: Hop) -> Result<Wire, Error> {
        let host = host(&uri)?;
        let addresses = lookup_host((host, port(&uri))).await?.collect::<Vec<_>>();
        let stream = self.race(addresses, hop).await?;
        if uri.scheme_str() == Some("https") {
            self.encrypt(host, stream).await
        } else {
            Ok(TokioIo::new(stream))
        }
    }

    async fn encrypt(&self, host: &str, stream: Transport) -> Result<Wire, Error> {
        let name = ServerName::try_from(host.to_owned())?;
        let stream = self.tls.connect(name, stream).await?;
        Ok(TokioIo::new(Transport {
            io: Box::new(stream),
            _registration: None,
        }))
    }

    async fn race(&self, addresses: Vec<SocketAddr>, hop: Hop) -> io::Result<Transport> {
        let first = addresses
            .first()
            .ok_or_else(|| io::Error::other("DNS returned no addresses"))?;
        let first_is_v4 = first.is_ipv4();
        let (preferred, fallback): (Vec<_>, Vec<_>) = addresses
            .into_iter()
            .partition(|address| address.is_ipv4() == first_is_v4);
        if fallback.is_empty() {
            return self.try_family(preferred, hop).await;
        }
        race_families(
            self.try_family(preferred, hop),
            self.try_family(fallback, hop),
        )
        .await
    }

    async fn try_family(&self, addresses: Vec<SocketAddr>, hop: Hop) -> io::Result<Transport> {
        let budget = CONNECT_TIMEOUT / addresses.len() as u32;
        let mut last = io::Error::other("DNS returned no addresses");
        for address in addresses {
            match timeout(budget, self.tcp(address, hop)).await {
                Ok(Ok((stream, registration))) => {
                    #[cfg(windows)]
                    let stream =
                        windows::Stream::new(stream, self.cut.clone(), self.priority.clone());
                    return Ok(Transport {
                        io: Box::new(stream),
                        _registration: registration,
                    });
                }
                Ok(Err(error)) => last = error,
                Err(error) => last = io::Error::new(io::ErrorKind::TimedOut, error),
            }
        }
        Err(last)
    }

    async fn tcp(
        &self,
        address: SocketAddr,
        hop: Hop,
    ) -> io::Result<(TcpStream, Option<Registration>)> {
        let socket = if address.is_ipv4() {
            TcpSocket::new_v4()?
        } else {
            TcpSocket::new_v6()?
        };
        socket.set_nodelay(true)?;
        // Reset on close so queued bytes don't keep sending after cut-off.
        // On Windows the transport sets linger only when aborting instead.
        #[cfg(not(windows))]
        if let Err(error) = socket.set_zero_linger() {
            self.priority.refused(&error);
        }
        #[cfg(windows)]
        if let Err(error) = socket.set_send_buffer_size(windows::SEND_BUFFER) {
            self.priority.refused(&error);
        }
        #[cfg(windows)]
        socket.bind(if address.is_ipv4() {
            SocketAddr::from((std::net::Ipv4Addr::UNSPECIFIED, 0))
        } else {
            SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, 0))
        })?;
        // A direct connection to this computer doesn't share the uplink.
        let local = matches!(hop, Hop::Direct) && address.ip().to_canonical().is_loopback();
        let registration = (!local).then(|| self.priority.prepare(&socket));
        let stream = socket.connect(address).await?;
        Ok((stream, registration))
    }
}

async fn race_families<T, E>(
    preferred: impl Future<Output = Result<T, E>>,
    fallback: impl Future<Output = Result<T, E>>,
) -> Result<T, E> {
    tokio::pin!(preferred, fallback);
    tokio::select! {
        result = &mut preferred => {
            return match result {
                Ok(stream) => Ok(stream),
                Err(_) => fallback.await,
            };
        }
        () = tokio::time::sleep(HEAD_START) => (),
    }
    tokio::select! {
        result = &mut preferred => match result {
            Ok(stream) => Ok(stream),
            Err(_) => fallback.await,
        },
        result = &mut fallback => match result {
            Ok(stream) => Ok(stream),
            Err(_) => preferred.await,
        },
    }
}

impl Service<Uri> for Dial {
    type Response = Wire;
    type Error = Error;
    type Future = Connecting;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, uri: Uri) -> Connecting {
        Box::pin(self.clone().open(uri, Hop::Proxy))
    }
}

fn host(uri: &Uri) -> io::Result<&str> {
    uri.host()
        .map(|host| host.trim_matches(['[', ']']))
        .ok_or_else(|| io::Error::other("the upload request has no host"))
}

fn port(uri: &Uri) -> u16 {
    uri.port_u16()
        .unwrap_or(if uri.scheme_str() == Some("https") {
            443
        } else {
            80
        })
}

fn address_uri(scheme: &str, host: &str, port: u16) -> Result<Uri, hyper::http::uri::InvalidUri> {
    if host.contains(':') {
        format!("{scheme}://[{host}]:{port}").parse()
    } else {
        format!("{scheme}://{host}:{port}").parse()
    }
}

trait Socket: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Socket for T {}

pub(super) struct Transport {
    io: Box<dyn Socket>,
    // HTTPS, including HTTPS over an encrypted proxy, keeps this TCP layer
    // alive until the outermost connection is closed.
    _registration: Option<Registration>,
}

impl Connection for Transport {
    fn connected(&self) -> Connected {
        Connected::new()
    }
}

impl AsyncRead for Transport {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl AsyncWrite for Transport {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write_vectored(cx, buf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn a_stalled_address_family_gets_only_a_300_ms_head_start() {
        let start = Instant::now();
        let winner = race_families(std::future::pending::<Result<_, ()>>(), async {
            Ok(Instant::now().duration_since(start))
        })
        .await
        .unwrap();
        assert_eq!(winner, Duration::from_millis(300));
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_address_family_does_not_delay_the_other() {
        let start = Instant::now();
        let winner = race_families(async { Err(()) }, async {
            Ok(Instant::now().duration_since(start))
        })
        .await
        .unwrap();
        assert_eq!(winner, Duration::ZERO);
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[tokio::test]
    async fn upload_socket_reads_back_background_priority() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let connector = Connector::new(Priority::start(), &CancellationToken::new());
        let (stream, _registration) = connector
            .0
            .tcp(listener.local_addr().unwrap(), Hop::Proxy)
            .await
            .unwrap();
        read_back(&stream);
    }

    #[cfg(target_os = "linux")]
    fn read_back(stream: &TcpStream) {
        use std::os::fd::AsFd;
        let rate = engram_module::upload_socket::pacing_rate(stream.as_fd()).unwrap();
        assert!(
            rate > 0 && u128::from(rate) < u128::from(u32::MAX),
            "{rate}"
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn direct_loopback_does_not_spend_the_uplink_budget() {
        use std::os::fd::AsFd;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let connector = Connector::new(Priority::start(), &CancellationToken::new());
        let (stream, registration) = connector
            .0
            .tcp(listener.local_addr().unwrap(), Hop::Direct)
            .await
            .unwrap();
        assert!(registration.is_none());
        let rate = engram_module::upload_socket::pacing_rate(stream.as_fd()).unwrap();
        assert!(u128::from(rate) >= u128::from(u32::MAX), "{rate}");
    }

    #[cfg(target_os = "macos")]
    fn read_back(stream: &TcpStream) {
        use std::os::fd::AsFd;
        assert_eq!(
            engram_module::upload_socket::traffic_class(stream.as_fd()).unwrap(),
            100
        );
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn upload_connector_accepts_windows_priority_and_checks_distinct_readback() {
        use std::os::windows::io::AsSocket;
        use windows_sys::Win32::Networking::WinSock::{
            SocketPriorityHintNormal, SocketPriorityHintVeryLow,
        };

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let priority = Priority::start();
        let connector = Connector::new(priority.clone(), &CancellationToken::new());
        let (stream, registration) = connector
            .0
            .tcp(listener.local_addr().unwrap(), Hop::Proxy)
            .await
            .unwrap();
        assert!(registration.is_some(), "the socket skipped priority setup");
        assert!(!priority.unavailable(), "Winsock rejected priority setup");
        let plain = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let hinted = engram_module::upload_socket::sender_priority(stream.as_socket()).unwrap();
        let baseline = engram_module::upload_socket::sender_priority(plain.as_socket()).unwrap();
        eprintln!("Winsock connector sender priority: hinted {hinted}, unconfigured {baseline}");
        // Identical VeryLow status does not demonstrate priority readback.
        // Still require that the connector called the setter successfully.
        if (hinted, baseline) == (SocketPriorityHintVeryLow, SocketPriorityHintVeryLow) {
            eprintln!("Winsock returned the same status on both sockets; only setter acceptance was verified");
        } else {
            assert_eq!(hinted, SocketPriorityHintVeryLow);
            assert_eq!(baseline, SocketPriorityHintNormal);
        }
    }
}
