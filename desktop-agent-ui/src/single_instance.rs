use std::io::Write;
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::time::Duration;

use crate::services::{AppServices, UiEvent};

const SINGLE_INSTANCE_PORT: u16 = 47_653;

pub fn claim_primary(services: &AppServices) -> bool {
    match TcpListener::bind((Ipv4Addr::LOCALHOST, SINGLE_INSTANCE_PORT)) {
        Ok(listener) => {
            if listener.set_nonblocking(true).is_err() {
                return true;
            }
            let runner = services.clone();
            services.spawn(async move {
                let Ok(listener) = tokio::net::TcpListener::from_std(listener) else {
                    return;
                };
                while listener.accept().await.is_ok() {
                    runner.emit(UiEvent::ShowWindow);
                }
            });
            true
        }
        Err(_) => {
            if let Ok(mut stream) = TcpStream::connect_timeout(
                &(Ipv4Addr::LOCALHOST, SINGLE_INSTANCE_PORT).into(),
                Duration::from_millis(500),
            ) {
                let _ = stream.write_all(b"show");
            }
            false
        }
    }
}
