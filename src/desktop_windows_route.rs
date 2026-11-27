//! Windows 的网卡序号与路由：直接调 IP Helper（同 sing-tun 的 winipcfg），不起 netsh / PowerShell 进程。
//! 以前一条路由起一个 netsh、查一次网卡起一个 PowerShell，测试机上开 TUN 光这些就要 3.8 秒（48 条路由 1.7 秒、
//! 两次 PowerShell 2.1 秒）。内核（查物理网卡、查 TUN 序号）和 TUN 组件（加 / 删路由）共用这个文件。
#![allow(dead_code)]
use ipnet::IpNet;
use std::{io, net::IpAddr};
use windows_sys::Win32::{
    Foundation::{ERROR_OBJECT_ALREADY_EXISTS, NO_ERROR},
    NetworkManagement::{
        IpHelper::{
            ConvertInterfaceAliasToLuid, ConvertInterfaceIndexToLuid, ConvertInterfaceLuidToIndex,
            CreateIpForwardEntry2, DeleteIpForwardEntry2, FreeMibTable, GetIpForwardTable2,
            GetIpInterfaceEntry, InitializeIpForwardEntry, InitializeIpInterfaceEntry,
            MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2, MIB_IPINTERFACE_ROW,
        },
        Ndis::NET_LUID_LH,
    },
    Networking::WinSock::{ADDRESS_FAMILY, AF_INET, AF_INET6, MIB_IPPROTO_NETMGMT, SOCKADDR_INET},
};

fn check(code: u32) -> io::Result<()> {
    if code == NO_ERROR {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code as i32))
    }
}

#[derive(Clone, Copy)]
pub struct Luid(NET_LUID_LH);
// NET_LUID_LH 只是一个 64 位的值，可以在线程之间传
unsafe impl Send for Luid {}

/// 按网卡名（如 MeowX-Tun）取 LUID
pub fn luid_of(alias: &str) -> io::Result<Luid> {
    let name: Vec<u16> = alias.encode_utf16().chain(Some(0)).collect();
    let mut luid = NET_LUID_LH::default();
    check(unsafe { ConvertInterfaceAliasToLuid(name.as_ptr(), &mut luid) })?;
    Ok(Luid(luid))
}
pub fn luid_of_index(index: u32) -> io::Result<Luid> {
    let mut luid = NET_LUID_LH::default();
    check(unsafe { ConvertInterfaceIndexToLuid(index, &mut luid) })?;
    Ok(Luid(luid))
}
/// 按网卡名取序号（ifIndex）
pub fn index_of(alias: &str) -> io::Result<u32> {
    let luid = luid_of(alias)?;
    let mut index = 0;
    check(unsafe { ConvertInterfaceLuidToIndex(&luid.0, &mut index) })?;
    Ok(index)
}

fn sockaddr(ip: IpAddr) -> SOCKADDR_INET {
    let mut s = SOCKADDR_INET::default();
    match ip {
        IpAddr::V4(v4) => {
            s.Ipv4.sin_family = AF_INET;
            s.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(v4.octets());
        }
        IpAddr::V6(v6) => {
            s.Ipv6.sin6_family = AF_INET6;
            s.Ipv6.sin6_addr.u.Byte = v6.octets();
        }
    }
    s
}
fn on_link(net: IpNet) -> IpAddr {
    match net {
        IpNet::V4(_) => IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
        IpNet::V6(_) => IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
    }
}
fn row(luid: Luid, net: IpNet, metric: u32) -> MIB_IPFORWARD_ROW2 {
    let mut r = MIB_IPFORWARD_ROW2::default();
    unsafe { InitializeIpForwardEntry(&mut r) };
    r.InterfaceLuid = luid.0;
    r.DestinationPrefix.Prefix = sockaddr(net.network());
    r.DestinationPrefix.PrefixLength = net.prefix_len();
    // 下一跳为空 = 直连在这块网卡上（同 netsh 不带 nexthop）
    r.NextHop = sockaddr(on_link(net));
    r.Metric = metric;
    r.Protocol = MIB_IPPROTO_NETMGMT;
    r
}
/// 在网卡上加一条直连路由（只在当前会话有效，网卡删掉时随之消失）。已经有同样的路由时返回 Ok(false)：
/// 那条不是我们加的，撤销时也不该删（Windows 建网卡时会自己加组播等路由）
pub fn add_route(luid: Luid, net: IpNet, metric: u32) -> io::Result<bool> {
    match unsafe { CreateIpForwardEntry2(&row(luid, net, metric)) } {
        NO_ERROR => Ok(true),
        ERROR_OBJECT_ALREADY_EXISTS => Ok(false),
        code => Err(io::Error::from_raw_os_error(code as i32)),
    }
}
pub fn delete_route(luid: Luid, net: IpNet) -> io::Result<()> {
    check(unsafe { DeleteIpForwardEntry2(&row(luid, net, 0)) })
}

fn interface_metric(family: ADDRESS_FAMILY, luid: NET_LUID_LH) -> Option<u32> {
    let mut r = MIB_IPINTERFACE_ROW::default();
    unsafe { InitializeIpInterfaceEntry(&mut r) };
    r.Family = family;
    r.InterfaceLuid = luid;
    (unsafe { GetIpInterfaceEntry(&mut r) } == NO_ERROR).then_some(r.Metric)
}
/// 默认路由所在的物理网卡序号：取 0.0.0.0/0（或 ::/0）里路由跃点 + 网卡跃点最小的，跳过 [exclude] 这块网卡
/// （同以前的 PowerShell：Get-NetRoute | Sort-Object { RouteMetric + InterfaceMetric }）。没有就是 0
pub fn default_interface(family: ADDRESS_FAMILY, exclude: Option<Luid>) -> u32 {
    let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
    if unsafe { GetIpForwardTable2(family, &mut table) } != NO_ERROR || table.is_null() {
        return 0;
    }
    let rows = unsafe {
        std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize)
    };
    let skip = exclude.map(|l| unsafe { l.0.Value });
    let best = rows
        .iter()
        .filter(|r| r.DestinationPrefix.PrefixLength == 0)
        .filter(|r| Some(unsafe { r.InterfaceLuid.Value }) != skip)
        .filter_map(|r| {
            let metric = interface_metric(family, r.InterfaceLuid)?;
            Some((r.Metric.saturating_add(metric), r.InterfaceIndex))
        })
        .min()
        .map(|(_, index)| index)
        .unwrap_or(0);
    unsafe { FreeMibTable(table as *const _) };
    best
}
pub fn default_interfaces(exclude_alias: &str) -> (u32, u32) {
    let exclude = luid_of(exclude_alias).ok();
    (default_interface(AF_INET, exclude), default_interface(AF_INET6, exclude))
}
