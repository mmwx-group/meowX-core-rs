//! Windows 辅助服务（同 Bettbox / FlClash 的 HelperService），约定见 desktop_helper.rs。
//!   meowx-helper install    以管理员运行：复制到 Program Files、生成密钥、注册并启动服务（开机自启，SYSTEM）
//!   meowx-helper uninstall  以管理员运行：停止并删除服务、删掉 Program Files 下的目录
//!   meowx-helper service    服务入口，由服务管理器启动
//! 服务只做一件事：收到带签名的请求后，拉起自己目录里的 meowx-tun.exe（参数只收端口 + 64 位十六进制令牌），
//! 回「ok 进程号」，组件退出后再回「exit 退出码」。TUN 组件与内核之间的握手、数据转发照旧。
#[cfg(windows)]
#[path = "../desktop_helper.rs"]
mod shared;

#[cfg(windows)]
mod helper {
    use super::shared::{self, DISPLAY_NAME, FILES, HELPER_EXE, KEY_FILE, PIPE, SERVICE_NAME, TUN_EXE};
    use std::{
        ffi::{OsStr, OsString},
        io,
        os::windows::process::CommandExt,
        path::Path,
        process::{Command, Stdio},
        sync::mpsc,
        time::Duration,
    };
    use windows_service::{
        define_windows_service,
        service::{
            ServiceAccess, ServiceControl, ServiceControlAccept, ServiceErrorControl, ServiceExitCode,
            ServiceInfo, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
        },
        service_control_handler::{self, ServiceControlHandlerResult},
        service_dispatcher,
        service_manager::{ServiceManager, ServiceManagerAccess},
    };

    fn other(e: impl std::fmt::Display) -> io::Error {
        io::Error::other(e.to_string())
    }

    /// 停掉并删除已有的服务（没有就算了），等它真的停下来，免得文件被占着复制不进去
    fn remove_service(manager: &ServiceManager) {
        let access = ServiceAccess::STOP | ServiceAccess::DELETE | ServiceAccess::QUERY_STATUS;
        let Ok(service) = manager.open_service(SERVICE_NAME, access) else { return };
        let _ = service.stop();
        for _ in 0..50 {
            match service.query_status() {
                Ok(s) if s.current_state != ServiceState::Stopped => std::thread::sleep(Duration::from_millis(200)),
                _ => break,
            }
        }
        let _ = service.delete();
    }

    /// 被占用（服务进程还没完全退出）时多试几次
    fn retry<T>(mut f: impl FnMut() -> io::Result<T>) -> io::Result<T> {
        let mut last = None;
        for _ in 0..25 {
            match f() {
                Ok(v) => return Ok(v),
                Err(e) => last = Some(e),
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        Err(last.unwrap())
    }

    pub fn install() -> io::Result<()> {
        let source = std::env::current_exe()?
            .parent()
            .ok_or_else(|| other("找不到程序目录"))?
            .to_owned();
        let dir = shared::install_dir();
        let manager = ServiceManager::local_computer(
            None::<&str>,
            ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
        )
        .map_err(other)?;
        remove_service(&manager);
        std::fs::create_dir_all(&dir)?;
        for f in FILES {
            retry(|| std::fs::copy(source.join(f), dir.join(f)).map(|_| ()))?;
        }
        let key = dir.join(KEY_FILE);
        if shared::read_key(&dir).is_err() {
            let mut bytes = [0u8; 32];
            ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut bytes)
                .map_err(|_| other("无法生成随机密钥"))?;
            std::fs::write(&key, shared::hex(&bytes))?;
        }
        let info = ServiceInfo {
            name: SERVICE_NAME.into(),
            display_name: DISPLAY_NAME.into(),
            service_type: ServiceType::OWN_PROCESS,
            start_type: ServiceStartType::AutoStart,
            error_control: ServiceErrorControl::Normal,
            executable_path: dir.join(HELPER_EXE),
            launch_arguments: vec![OsString::from("service")],
            dependencies: vec![],
            account_name: None, // LocalSystem
            account_password: None,
        };
        // 刚删掉的服务可能还处在「标记为删除」，稍等再建
        let service = retry(|| {
            manager
                .create_service(&info, ServiceAccess::START | ServiceAccess::QUERY_STATUS | ServiceAccess::CHANGE_CONFIG)
                .map_err(other)
        })?;
        let _ = service.set_description("MeowX Rust 的 TUN 辅助服务：开启虚拟网卡时不用每次都请求管理员权限");
        service.start(&[] as &[&OsStr]).map_err(other)?;
        for _ in 0..50 {
            if service.query_status().is_ok_and(|s| s.current_state == ServiceState::Running) {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        Err(other("辅助服务没有启动起来"))
    }

    pub fn uninstall() -> io::Result<()> {
        let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT).map_err(other)?;
        remove_service(&manager);
        let dir = shared::install_dir();
        if dir.exists() {
            retry(|| std::fs::remove_dir_all(&dir))?;
        }
        Ok(())
    }

    define_windows_service!(ffi_service_main, service_main);

    pub fn service() -> io::Result<()> {
        service_dispatcher::start(SERVICE_NAME, ffi_service_main).map_err(other)
    }

    fn service_main(_arguments: Vec<OsString>) {
        let (stop_tx, stop_rx) = mpsc::channel();
        let handler = move |event| match event {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                let _ = stop_tx.send(());
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        };
        let Ok(status) = service_control_handler::register(SERVICE_NAME, handler) else { return };
        let set = |state, accept| {
            let _ = status.set_service_status(ServiceStatus {
                service_type: ServiceType::OWN_PROCESS,
                current_state: state,
                controls_accepted: accept,
                exit_code: ServiceExitCode::Win32(0),
                checkpoint: 0,
                wait_hint: Duration::from_secs(3),
                process_id: None,
            });
        };
        set(ServiceState::Running, ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN);
        if let Ok(rt) = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build() {
            rt.spawn(serve());
            let _ = stop_rx.recv();
            rt.shutdown_timeout(Duration::from_secs(2));
        }
        set(ServiceState::Stopped, ServiceControlAccept::empty());
    }

    /// 管道只放行 SYSTEM、管理员、交互登录的用户（同 Bettbox，去掉了「已认证用户」，服务账户、网络登录都进不来）
    const SDDL: &str = "D:P(A;;GRGW;;;SY)(A;;GRGW;;;BA)(A;;GRGW;;;IU)";

    struct Security(windows_sys::Win32::Security::SECURITY_ATTRIBUTES);
    // 只在本线程创建管道时读，描述符本身不变
    unsafe impl Send for Security {}
    impl Security {
        fn new() -> io::Result<Self> {
            use windows_sys::Win32::Security::{
                Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW, SECURITY_ATTRIBUTES,
            };
            let sddl: Vec<u16> = SDDL.encode_utf16().chain(Some(0)).collect();
            let mut descriptor = std::ptr::null_mut();
            if unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), 1, &mut descriptor, std::ptr::null_mut())
            } == 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(Self(SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: descriptor,
                bInheritHandle: 0,
            }))
        }
    }

    async fn serve() {
        use tokio::net::windows::named_pipe::ServerOptions;
        let Ok(mut security) = Security::new() else { return };
        let mut first = true;
        loop {
            let mut options = ServerOptions::new();
            options.first_pipe_instance(first).reject_remote_clients(true);
            let pipe = unsafe {
                options.create_with_security_attributes_raw(PIPE, &mut security.0 as *mut _ as *mut std::ffi::c_void)
            };
            let pipe = match pipe {
                Ok(p) => p,
                // 第一份必须是我们建的（防止别人先占了这个管道名）；之后的失败多半是暂时的
                Err(_) if first => return,
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    continue;
                }
            };
            first = false;
            if pipe.connect().await.is_err() {
                continue;
            }
            tokio::spawn(handle(pipe));
        }
    }

    /// 一个连接一个请求：「tun 时间戳 端口 令牌 签名」
    async fn handle(pipe: tokio::net::windows::named_pipe::NamedPipeServer) {
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
        let (read, mut write) = tokio::io::split(pipe);
        let mut line = String::new();
        let mut reader = BufReader::new(read).take(512);
        if tokio::time::timeout(Duration::from_secs(5), reader.read_line(&mut line)).await.is_err() {
            return;
        }
        let reply = match launch(line.trim()) {
            Ok(mut child) => {
                let _ = write.write_all(format!("ok {}\n", child.id()).as_bytes()).await;
                let _ = write.flush().await;
                let code = tokio::task::spawn_blocking(move || child.wait().ok().and_then(|s| s.code()))
                    .await
                    .ok()
                    .flatten()
                    .unwrap_or(-1);
                format!("exit {code}\n")
            }
            Err(e) => format!("error {e}\n"),
        };
        let _ = write.write_all(reply.as_bytes()).await;
        let _ = write.flush().await;
    }

    fn launch(request: &str) -> io::Result<std::process::Child> {
        let parts: Vec<&str> = request.split(' ').collect();
        let [op, ts, port, token, sig] = parts[..] else { return Err(other("bad request")) };
        let (Ok(ts), Ok(port)) = (ts.parse::<u64>(), port.parse::<u16>()) else { return Err(other("bad request")) };
        if op != "tun" || !shared::valid_token(token) {
            return Err(other("bad request"));
        }
        let dir = shared::install_dir();
        let key = shared::read_key(&dir)?;
        if !shared::verify(&key, ts, port, token, sig) {
            return Err(other("unauthorized"));
        }
        let tun = dir.join(TUN_EXE);
        if !Path::new(&tun).is_file() {
            return Err(other("missing TUN component"));
        }
        Command::new(tun)
            .args([port.to_string(), token.to_owned()])
            .creation_flags(0x0800_0000) // CREATE_NO_WINDOW
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
    }
}

#[cfg(windows)]
fn main() {
    let result = match std::env::args().nth(1).as_deref() {
        Some("install") => helper::install(),
        Some("uninstall") => helper::uninstall(),
        Some("service") => helper::service(),
        _ => Err(std::io::Error::other("usage: meowx-helper install | uninstall | service")),
    };
    if let Err(e) = result {
        eprintln!("{e}");
        std::process::exit(1);
    }
}
#[cfg(not(windows))]
fn main() {}
