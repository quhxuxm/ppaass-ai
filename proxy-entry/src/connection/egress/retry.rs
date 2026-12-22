use std::io;
use std::net::SocketAddr;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;

const PROXY_EGRESS_TCP_ADDR_RETRY_DEADLINE: Duration = Duration::from_secs(18);
const PROXY_EGRESS_TCP_ADDR_RETRY_INITIAL_DELAY: Duration = Duration::from_millis(10);
const PROXY_EGRESS_TCP_ADDR_RETRY_MAX_DELAY: Duration = Duration::from_millis(250);

pub(super) async fn connect_tcp_default_with_retry(target_addr: &str) -> io::Result<TcpStream> {
    let started = Instant::now();
    let mut delay = PROXY_EGRESS_TCP_ADDR_RETRY_INITIAL_DELAY;

    loop {
        match TcpStream::connect(target_addr).await {
            Ok(stream) => return Ok(stream),
            Err(err)
                if is_transient_addr_not_available(&err)
                    && started.elapsed() + delay < PROXY_EGRESS_TCP_ADDR_RETRY_DEADLINE =>
            {
                tokio::time::sleep(delay).await;
                delay = (delay * 2).min(PROXY_EGRESS_TCP_ADDR_RETRY_MAX_DELAY);
            }
            Err(err) => return Err(err),
        }
    }
}

pub(super) async fn connect_tcp_default_resolved_with_retry(
    destinations: &[SocketAddr],
) -> io::Result<TcpStream> {
    let mut last_error = None;
    for &dst in destinations {
        let started = Instant::now();
        let mut delay = PROXY_EGRESS_TCP_ADDR_RETRY_INITIAL_DELAY;
        loop {
            match TcpStream::connect(dst).await {
                Ok(stream) => return Ok(stream),
                Err(err)
                    if is_transient_addr_not_available(&err)
                        && started.elapsed() + delay < PROXY_EGRESS_TCP_ADDR_RETRY_DEADLINE =>
                {
                    tokio::time::sleep(delay).await;
                    delay = (delay * 2).min(PROXY_EGRESS_TCP_ADDR_RETRY_MAX_DELAY);
                }
                Err(err) => {
                    last_error = Some(err);
                    break;
                }
            }
        }
    }

    Err(last_error.unwrap_or_else(|| io::Error::other("所有目标地址连接失败")))
}

fn is_transient_addr_not_available(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::AddrNotAvailable || err.raw_os_error() == Some(49)
}
