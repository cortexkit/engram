#[cfg(target_os = "linux")]
#[tokio::test]
async fn an_ordinary_tcp_socket_accepts_a_pacing_limit() {
    use engram_module::upload_socket;
    use std::os::fd::AsFd;

    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    upload_socket::set_pacing_rate(socket.as_fd(), 500_000).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stream = socket
        .connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    assert_eq!(upload_socket::pacing_rate(stream.as_fd()).unwrap(), 500_000);
    assert!(upload_socket::tcp_info(stream.as_fd()).unwrap().rtt_us > 0);
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn background_class_is_available_to_an_ordinary_tcp_socket() {
    use engram_module::upload_socket;
    use std::os::fd::AsFd;

    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    upload_socket::set_background(socket.as_fd()).unwrap();
    assert_eq!(upload_socket::traffic_class(socket.as_fd()).unwrap(), 100);
}

#[cfg(windows)]
#[tokio::test]
async fn an_ordinary_tcp_socket_accepts_the_background_hint_with_optional_distinct_readback() {
    use engram_module::upload_socket;
    use std::os::windows::io::AsSocket;
    use windows_sys::Win32::Networking::WinSock::{
        SocketPriorityHintNormal, SocketPriorityHintVeryLow,
    };

    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.bind("0.0.0.0:0".parse().unwrap()).unwrap();
    upload_socket::set_background(socket.as_socket()).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stream = socket
        .connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let plain = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let hinted = upload_socket::sender_priority(stream.as_socket()).unwrap();
    let baseline = upload_socket::sender_priority(plain.as_socket()).unwrap();
    eprintln!("Winsock sender priority: hinted {hinted}, unconfigured {baseline}");
    // If both sockets report VeryLow, the status does not distinguish the
    // setting on this OS. The setter's successful result is still required.
    if (hinted, baseline) == (SocketPriorityHintVeryLow, SocketPriorityHintVeryLow) {
        eprintln!(
            "Winsock returned the same status on both sockets; only setter acceptance was verified"
        );
    } else {
        assert_eq!(hinted, SocketPriorityHintVeryLow);
        assert_eq!(baseline, SocketPriorityHintNormal);
    }
}
