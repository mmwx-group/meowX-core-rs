// The elevated process owns only the network device and its routes. Subscription
// parsing, outbound protocols and private keys stay in the regular app process.
#[cfg(any(target_os = "linux", windows))]
#[path = "../desktop_plan.rs"]
mod desktop_plan;
#[cfg(windows)]
#[path = "../desktop_windows_dns.rs"]
mod strict_dns;
#[cfg(any(target_os = "linux", windows))]
mod broker {
    use super::desktop_plan::{Plan, LOCAL, LOCAL6, NAME};
    #[cfg(windows)]
    use std::os::windows::process::CommandExt;
    use std::{io, net::Ipv4Addr, process::Command, time::Duration};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpStream,
    };
    use tun_rs::{AsyncDevice, DeviceBuilder};
    fn command(args: &[String]) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        let mut cmd = Command::new(if std::path::Path::new("/usr/sbin/ip").exists() {
            "/usr/sbin/ip"
        } else {
            "/sbin/ip"
        });
        #[cfg(windows)]
        let mut cmd = {
            let mut c = Command::new(
                std::path::PathBuf::from(
                    std::env::var_os("SystemRoot").ok_or(io::ErrorKind::NotFound)?,
                )
                .join("System32/netsh.exe"),
            );
            c.creation_flags(0x08000000);
            c
        };
        let r = cmd.args(args).output()?;
        if r.status.success() {
            Ok(())
        } else {
            Err(io::Error::other(format!(
                "TUN route {}: {} {}",
                r.status,
                String::from_utf8_lossy(&r.stderr),
                String::from_utf8_lossy(&r.stdout)
            )))
        }
    }
    #[derive(Default)]
    struct Routes(Vec<Vec<String>>, #[cfg(windows)] Option<super::strict_dns::DnsFilters>);
    impl Drop for Routes {
        fn drop(&mut self) {
            for undo in self.0.iter().rev() {
                let _ = command(undo);
            }
        }
    }
    impl Routes {
        fn install(&mut self, plan: &Plan) -> io::Result<()> {
            let mut jobs: Vec<(Vec<String>, Vec<String>)> = Vec::new();
            for net in &plan.routes {
                // Two /1 routes preserve the physical default, which protected
                // sockets select using its interface index.
                for prefix in net
                    .subnets(net.prefix_len().max(1))
                    .map_err(io::Error::other)?
                {
                    #[cfg(target_os = "linux")]
                    let (mut args, i) = (
                        vec![
                            if prefix.addr().is_ipv4() { "-4" } else { "-6" }.to_string(),
                            "route".into(),
                            "add".into(),
                            prefix.to_string(),
                            "dev".into(),
                            NAME.into(),
                            "metric".into(),
                            "3".into(),
                        ],
                        2,
                    );
                    #[cfg(windows)]
                    let (mut args, i) = (
                        vec![
                            "interface".into(),
                            if prefix.addr().is_ipv4() {
                                "ipv4"
                            } else {
                                "ipv6"
                            }
                            .into(),
                            "add".into(),
                            "route".into(),
                            format!("prefix={prefix}"),
                            format!("interface={NAME}"),
                            "store=active".into(),
                            "metric=3".into(),
                        ],
                        2,
                    );
                    let add = args.clone();
                    #[cfg(target_os = "linux")]
                    {
                        args[i] = "del".into();
                    }
                    #[cfg(windows)]
                    {
                        args[i] = "delete".into();
                        args.pop();
                    }
                    jobs.push((add, args));
                }
            }
            // 一条路由起一个 netsh / ip 进程，逐条等要几百毫秒一条；8 条并发。成功的都记下撤销，有失败就返回第一个错误
            // （已加上的由 Drop 撤掉）
            let mut first = None;
            for chunk in jobs.chunks(8) {
                let results: Vec<io::Result<()>> = std::thread::scope(|scope| {
                    let running: Vec<_> = chunk.iter().map(|(add, _)| scope.spawn(move || command(add))).collect();
                    running.into_iter().map(|t| t.join().unwrap_or_else(|_| Err(io::Error::other("route worker panicked")))).collect()
                });
                for ((_, undo), result) in chunk.iter().zip(results) {
                    match result {
                        Ok(()) => self.0.push(undo.clone()),
                        Err(e) => {
                            first.get_or_insert(e);
                        }
                    }
                }
                if first.is_some() {
                    break;
                }
            }
            first.map_or(Ok(()), Err)
        }
    }
    fn create(p: &Plan) -> io::Result<(AsyncDevice, Routes)> {
        if p.mtu < 1280 || p.routes.len() > 4096 {
            return Err(io::Error::other("invalid TUN parameters"));
        }
        let mut b = DeviceBuilder::new()
            .name(NAME)
            .mtu(p.mtu)
            .ipv4(LOCAL, 30, None::<Ipv4Addr>);
        if p.ipv6 {
            b = b.ipv6(LOCAL6, 126);
        }
        #[cfg(windows)]
        {
            let path = std::env::current_exe()?.with_file_name("wintun.dll");
            b = b.wintun_file(path.to_string_lossy().into_owned());
        }
        let dev = b.build_async()?;
        let mut routes = Routes::default();
        routes.install(p)?;
        #[cfg(windows)]
        if p.strict_route {
            let set=["interface","ipv4","set","dnsservers","name=MeowX-Tun","source=static","address=192.0.0.53","register=none","validate=no"];
            command(&set.map(str::to_owned))?;
            routes.0.push(["interface","ipv4","delete","dnsservers","name=MeowX-Tun","address=192.0.0.53","validate=no"].map(str::to_owned).to_vec());
            routes.1=Some(super::strict_dns::DnsFilters::install(dev.if_index()?)?);
        }
        Ok((dev, routes))
    }
    pub async fn run() -> io::Result<()> {
        let mut args = std::env::args().skip(1);
        let port = args
            .next()
            .and_then(|p| p.parse::<u16>().ok())
            .ok_or(io::ErrorKind::InvalidInput)?;
        let token = args.next().ok_or(io::ErrorKind::InvalidInput)?;
        if token.len() != 64
            || !token.bytes().all(|b| b.is_ascii_hexdigit())
            || args.next().is_some()
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut conn = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await?;
        conn.set_nodelay(true)?;
        conn.write_all(token.as_bytes()).await?;
        let plan = tokio::time::timeout(Duration::from_secs(10), async {
            let n = conn.read_u32().await? as usize;
            if n > 65536 {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let mut buf = vec![0; n];
            conn.read_exact(&mut buf).await?;
            serde_json::from_slice::<Plan>(&buf).map_err(io::Error::other)
        })
        .await??;
        let (device, _routes) = match create(&plan) {
            Ok(v) => v,
            Err(e) => {
                let err = e.to_string();
                let bytes = err.as_bytes();
                let n = bytes.len().min(2048);
                conn.write_u16(n as u16).await?;
                conn.write_all(&bytes[..n]).await?;
                return Err(e);
            }
        };
        conn.write_u16(0).await?;
        let (mut app, mut writer) = conn.into_split();
        let read = async {
            let mut packet = vec![0; 65575];
            loop {
                let n = device.recv(&mut packet).await?;
                if n == 0 {
                    return Ok(());
                }
                writer.write_u32(n as u32).await?;
                writer.write_all(&packet[..n]).await?;
            }
        };
        let write = async {
            let mut packet = vec![0; 65575];
            loop {
                let n = app.read_u32().await? as usize;
                if !(20..=packet.len()).contains(&n) {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                app.read_exact(&mut packet[..n]).await?;
                device.send(&packet[..n]).await?;
            }
        };
        tokio::select! {r=read=>r,r=write=>r}
    }
}
#[cfg(any(target_os = "linux", windows))]
#[tokio::main(flavor = "current_thread")]
async fn main() -> std::io::Result<()> {
    broker::run().await
}
#[cfg(not(any(target_os = "linux", windows)))]
fn main() {}
