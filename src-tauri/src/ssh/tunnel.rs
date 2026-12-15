use crate::ssh::session::SshSession;
use sha2::{Digest, Sha256};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{copy_bidirectional, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

pub fn preferred_tunnel_port(seed: &str) -> u16 {
    let hash = Sha256::digest(seed.as_bytes());
    let num = u32::from_be_bytes([hash[0], hash[1], hash[2], hash[3]]);
    (20000 + (num % 20000)) as u16
}

pub fn validate_x224_header(header: &[u8; 11]) -> Result<usize, String> {
    let size = u16::from_be_bytes([header[2], header[3]]) as usize;
    if header[0] != 3 || header[1] != 0 || !(11..=256).contains(&size) || header[4] < 6 || header[5] != 0xd0 {
        return Err("服务器未返回有效的 RDP 握手响应。".into());
    }
    Ok(size)
}

pub fn validate_x224_negotiation(neg: &[u8]) -> Result<(), String> {
    if !neg.is_empty() && neg[0] == 3 {
        return Err("服务器拒绝了 RDP 安全协议协商。".into());
    }
    Ok(())
}

pub async fn probe_rdp_handshake(port: u16) -> Result<(), String> {
    let fut = async {
        let mut stream = TcpStream::connect(("127.0.0.1", port))
            .await
            .map_err(|e| format!("无法连接本地 RDP 隧道：{e}"))?;
        let req: [u8; 19] = [3, 0, 0, 19, 14, 0xe0, 0, 0, 0, 0, 0, 1, 0, 8, 0, 1, 0, 0, 0];
        stream
            .write_all(&req)
            .await
            .map_err(|e| format!("发送 RDP 握手失败：{e}"))?;
        let mut header = [0u8; 11];
        stream
            .read_exact(&mut header)
            .await
            .map_err(|e| format!("读取 RDP 握手头失败：{e}"))?;
        let total = validate_x224_header(&header)?;
        if total > 11 {
            let mut neg = vec![0u8; total - 11];
            stream
                .read_exact(&mut neg)
                .await
                .map_err(|e| format!("读取 RDP 协议协商失败：{e}"))?;
            validate_x224_negotiation(&neg)?;
        }
        Ok(())
    };
    tokio::time::timeout(Duration::from_secs(5), fut)
        .await
        .map_err(|_| "SSH 隧道已建立，但远程桌面握手超时，请确认服务器 xrdp 正在运行。".to_string())?
}

pub struct RdpTunnel {
    port: u16,
    shutdown_tx: watch::Sender<bool>,
}

impl RdpTunnel {
    pub async fn start(session: Arc<SshSession>, identity_seed: &str) -> Result<Self, String> {
        let preferred = preferred_tunnel_port(identity_seed);
        let listener = match TcpListener::bind(("127.0.0.1", preferred)).await {
            Ok(l) => l,
            Err(_) => TcpListener::bind(("127.0.0.1", 0))
                .await
                .map_err(|e| format!("无法在本机监听 RDP 转发端口：{e}"))?,
        };
        let bound_port = listener
            .local_addr()
            .map_err(|e| format!("读取转发端口失败：{e}"))?
            .port();

        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let session_clone = session.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        let Ok((mut tcp, peer)) = accepted else {
                            break;
                        };
                        let sess = session_clone.clone();
                        let mut conn_shutdown = shutdown_rx.clone();
                        tokio::spawn(async move {
                            let peer_port = match peer {
                                SocketAddr::V4(v4) => v4.port(),
                                SocketAddr::V6(v6) => v6.port(),
                            };
                            let Ok(channel) = sess.open_direct_tcpip("127.0.0.1", 3389, "127.0.0.1", peer_port).await else {
                                return;
                            };
                            let mut ssh_stream = channel.into_stream();
                            tokio::select! {
                                _ = copy_bidirectional(&mut tcp, &mut ssh_stream) => {}
                                _ = conn_shutdown.changed() => {}
                            }
                        });
                    }
                }
            }
        });

        let tunnel = Self {
            port: bound_port,
            shutdown_tx,
        };
        if let Err(err) = probe_rdp_handshake(bound_port).await {
            tunnel.stop();
            return Err(err);
        }
        Ok(tunnel)
    }

    pub fn local_port(&self) -> u16 {
        self.port
    }

    pub fn stop(&self) {
        let _ = self.shutdown_tx.send(true);
    }
}

impl Drop for RdpTunnel {
    fn drop(&mut self) {
        self.stop();
    }
}

pub const DEFAULT_MAGPIE_LOCAL_PORT: u16 = 13425;

pub async fn probe_http_gateway(port: u16) -> Result<(), String> {
    let fut = async {
        let mut stream = TcpStream::connect(("127.0.0.1", port))
            .await
            .map_err(|e| format!("无法连接本地 Magpie 隧道：{e}"))?;
        let req = b"GET /v1/models HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
        stream
            .write_all(req)
            .await
            .map_err(|e| format!("发送 Magpie 网关探活请求失败：{e}"))?;
        let mut buf = [0u8; 16];
        let n = stream
            .read(&mut buf)
            .await
            .map_err(|e| format!("读取 Magpie 网关响应失败：{e}"))?;
        if n < 5 || !buf[..n].starts_with(b"HTTP/") {
            return Err("隧道已建立，但 VPS 上 127.0.0.1:3425 未返回有效 HTTP 响应，请确认 Magpie 容器正在运行。".into());
        }
        Ok(())
    };
    tokio::time::timeout(Duration::from_secs(5), fut)
        .await
        .map_err(|_| "SSH 隧道已建立，但 Magpie 网关响应超时，请确认服务器 Magpie 容器正在运行。".to_string())?
}

pub struct MagpieTunnel {
    port: u16,
    shutdown_tx: watch::Sender<bool>,
}

impl MagpieTunnel {
    pub async fn start(session: Arc<SshSession>, remote_port: u16) -> Result<Self, String> {
        let mut listener = None;
        for port in DEFAULT_MAGPIE_LOCAL_PORT..=(DEFAULT_MAGPIE_LOCAL_PORT + 50) {
            if let Ok(bound) = TcpListener::bind(("127.0.0.1", port)).await {
                listener = Some(bound);
                break;
            }
        }
        let listener = match listener {
            Some(l) => l,
            None => TcpListener::bind(("127.0.0.1", 0))
                .await
                .map_err(|e| format!("无法在本机监听 Magpie 转发端口：{e}"))?,
        };
        let bound_port = listener
            .local_addr()
            .map_err(|e| format!("读取 Magpie 转发端口失败：{e}"))?
            .port();

        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let session_clone = session.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        let Ok((mut tcp, peer)) = accepted else {
                            break;
                        };
                        let sess = session_clone.clone();
                        let mut conn_shutdown = shutdown_rx.clone();
                        tokio::spawn(async move {
                            let peer_port = match peer {
                                SocketAddr::V4(v4) => v4.port(),
                                SocketAddr::V6(v6) => v6.port(),
                            };
                            let Ok(channel) = sess.open_direct_tcpip("127.0.0.1", remote_port, "127.0.0.1", peer_port).await else {
                                return;
                            };
                            let mut ssh_stream = channel.into_stream();
                            tokio::select! {
                                _ = copy_bidirectional(&mut tcp, &mut ssh_stream) => {}
                                _ = conn_shutdown.changed() => {}
                            }
                        });
                    }
                }
            }
        });

        let tunnel = Self {
            port: bound_port,
            shutdown_tx,
        };
        if let Err(err) = probe_http_gateway(bound_port).await {
            tunnel.stop();
            return Err(err);
        }
        Ok(tunnel)
    }

    pub fn local_port(&self) -> u16 {
        self.port
    }

    pub fn stop(&self) {
        let _ = self.shutdown_tx.send(true);
    }
}

impl Drop for MagpieTunnel {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preferred_port_is_deterministic_in_20000_39999_range() {
        let p1 = preferred_tunnel_port("203.0.113.10:22|SHA256:abc|work");
        let p2 = preferred_tunnel_port("203.0.113.10:22|SHA256:abc|work");
        assert_eq!(p1, p2);
        assert!((20000..40000).contains(&p1));
    }

    #[test]
    fn validate_x224_response_accepts_valid_cc_and_rejects_garbage() {
        let valid_header = [3u8, 0, 0, 19, 14, 0xd0, 0, 0, 0, 0, 0];
        let valid_neg = [2u8, 0, 8, 0, 1, 0, 0, 0];
        assert!(validate_x224_header(&valid_header).is_ok());
        assert!(validate_x224_negotiation(&valid_neg).is_ok());

        let bad_header = [0u8, 0, 0, 19, 14, 0xd0, 0, 0, 0, 0, 0];
        assert!(validate_x224_header(&bad_header).is_err());

        let fail_neg = [3u8, 0, 8, 0, 1, 0, 0, 0];
        assert!(validate_x224_negotiation(&fail_neg).is_err());
    }
}
