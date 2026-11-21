use crate::error::{AgentError, Result};
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const NET_ADMIN: u32 = 1 << 12;

#[repr(C)]
struct CapabilityHeader {
    version: u32,
    pid: i32,
}

#[derive(Clone, Copy, Default)]
#[repr(C)]
struct CapabilityData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

fn enable_child_net_admin() -> io::Result<()> {
    let mut header = CapabilityHeader {
        version: 0x2008_0522, // Linux capability ABI v3.
        pid: 0,
    };
    let mut data = [CapabilityData::default(); 2];
    // Only async-signal-safe syscalls run between fork and exec. The parent's
    // capabilities are unchanged; the trusted nft child receives NET_ADMIN.
    unsafe {
        if libc::syscall(libc::SYS_capget, &mut header, data.as_mut_ptr()) < 0 {
            return Err(io::Error::last_os_error());
        }
        data[0].inheritable = NET_ADMIN;
        data[1].inheritable = 0;
        if libc::syscall(libc::SYS_capset, &header, data.as_ptr()) < 0
            || libc::prctl(
                libc::PR_CAP_AMBIENT,
                libc::PR_CAP_AMBIENT_CLEAR_ALL,
                0,
                0,
                0,
            ) < 0
            || libc::prctl(libc::PR_CAP_AMBIENT, libc::PR_CAP_AMBIENT_RAISE, 12, 0, 0) < 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

fn trusted_nft_binary() -> Result<PathBuf> {
    for candidate in ["/usr/sbin/nft", "/sbin/nft"] {
        let Ok(path) = fs::canonicalize(candidate) else {
            continue;
        };
        let trusted = path.ancestors().all(|ancestor| {
            fs::metadata(ancestor)
                .is_ok_and(|metadata| metadata.uid() == 0 && metadata.mode() & 0o6022 == 0)
        });
        if trusted && path.is_file() {
            return Ok(path);
        }
    }
    Err(AgentError::Connection(
        "systemd-resolved DNS 捕获需要系统安装的 nftables（/usr/sbin/nft）；请先安装 nftables"
            .into(),
    ))
}

pub(super) fn run_nft(script: &str) -> Result<()> {
    let mut command = Command::new(trusted_nft_binary()?);
    command
        .args(["-f", "-"])
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C")
        .current_dir(Path::new("/"))
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    // File capabilities are lost across exec unless explicitly inherited. Do
    // this only for the root-owned system nft executable, with a clean env.
    unsafe {
        command.pre_exec(enable_child_net_admin);
    }
    let mut child = command.spawn().map_err(|error| {
        AgentError::Connection(format!("启动 Linux DNS 路由规则工具失败：{error}"))
    })?;
    let write_result = child.stdin.take().unwrap().write_all(script.as_bytes());
    if let Err(error) = write_result {
        let _ = child.kill();
        let _ = child.wait();
        return Err(AgentError::Connection(format!(
            "写入 DNS 路由规则失败：{error}"
        )));
    }
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(20));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(AgentError::Connection("执行 DNS 路由规则超时或失败".into()));
            }
        }
    }
    let output = child.wait_with_output().map_err(|error| {
        AgentError::Connection(format!("读取 DNS 路由规则执行结果失败：{error}"))
    })?;
    if !output.status.success() {
        return Err(AgentError::Connection(format!(
            "配置 Linux DNS 路由规则失败：{}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(())
}
