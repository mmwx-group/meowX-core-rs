use std::{io, net::SocketAddr, path::PathBuf};
use tokio::net::TcpStream;

/// TUN 组件由服务从独立目录启动，主程序可能位于任意便携目录。按控制连接的对端
/// 反查实际进程，不从组件所在目录猜测，也不允许请求方指定 DNS 放行路径。
pub(super) fn main_executable(
    control: &TcpStream,
    executable: impl FnOnce(SocketAddr, Option<SocketAddr>) -> io::Result<PathBuf>,
) -> io::Result<PathBuf> {
    let path = executable(control.peer_addr()?, Some(control.local_addr()?))
        .map_err(|e| io::Error::new(e.kind(), format!("无法定位 MeowX 主程序：{e}")))?;
    let name = path.file_name().unwrap_or_default();
    if !path.is_absolute()
        || !(name.eq_ignore_ascii_case("MeowXRust.exe") || name.eq_ignore_ascii_case("MeowX.exe"))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "TUN 控制连接的对端不是 MeowX 主程序",
        ));
    }
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn strict_dns_uses_the_app_side_of_the_control_connection() -> io::Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let broker = TcpStream::connect(listener.local_addr()?).await?;
        let (app, _) = listener.accept().await?;
        let portable = std::env::temp_dir().join("妙妙屋 便携版");
        for name in ["MeowXRust.exe", "MEOWXRUST.EXE", "MeowX.exe"] {
            let path = main_executable(&broker, |local, remote| {
                assert_eq!(local, app.local_addr()?);
                assert_eq!(remote, Some(app.peer_addr()?));
                Ok(portable.join(name))
            })?;
            assert_eq!(path, portable.join(name));
        }
        Ok(())
    }

    #[tokio::test]
    async fn strict_dns_does_not_guess_when_the_peer_is_unknown() -> io::Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let broker = TcpStream::connect(listener.local_addr()?).await?;
        let (_app, _) = listener.accept().await?;
        let missing = main_executable(&broker, |_, _| Err(io::ErrorKind::NotFound.into()));
        assert_eq!(missing.unwrap_err().kind(), io::ErrorKind::NotFound);
        for path in [
            PathBuf::from("MeowXRust.exe"),
            std::env::current_exe()?.with_file_name("meowx-tun.exe"),
        ] {
            let result = main_executable(&broker, |_, _| Ok(path));
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
        }
        Ok(())
    }
}
