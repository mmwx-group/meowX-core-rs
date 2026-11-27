use std::{io, os::windows::ffi::OsStrExt, ptr};
use windows_sys::{
    core::GUID,
    Win32::{
        Foundation::HANDLE,
        NetworkManagement::{
            IpHelper::ConvertInterfaceIndexToLuid, Ndis::NET_LUID_LH, WindowsFilteringPlatform::*,
        },
        System::Rpc::RPC_C_AUTHN_WINNT,
    },
};

pub struct DnsFilters(HANDLE);
impl Drop for DnsFilters {
    fn drop(&mut self) {
        unsafe {
            FwpmEngineClose0(self.0);
        }
    }
}
fn check(status: u32) -> io::Result<()> {
    if status == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(status as i32))
    }
}
struct AppId(*mut FWP_BYTE_BLOB);
impl Drop for AppId {
    fn drop(&mut self) {
        unsafe {
            FwpmFreeMemory0((&mut self.0 as *mut *mut FWP_BYTE_BLOB).cast());
        }
    }
}
fn cond(field: GUID, kind: FWP_DATA_TYPE, value: FWP_CONDITION_VALUE0_0) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: field,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: kind,
            Anonymous: value,
        },
    }
}
/// 主程序（内核在它的进程里发 DNS）：和本组件在同一目录。Rust 内核版的主程序叫 MeowXRust.exe（和 Go 内核版的
/// MeowX.exe 共存时区分开）；以前这里写死 MeowX.exe，改名后放行规则建不出来（系统找不到指定的文件），开了严格路由的 TUN 起不来
fn main_executable() -> io::Result<std::path::PathBuf> {
    let me = std::env::current_exe()?;
    ["MeowXRust.exe", "MeowX.exe"]
        .iter()
        .map(|name| me.with_file_name(name))
        .find(|path| path.is_file())
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "找不到 MeowX 主程序"))
}
impl DnsFilters {
    pub fn install(index: u32) -> io::Result<Self> {
        Self::stage(index, &main_executable()?, true)
    }
    fn stage(index: u32, application: &std::path::Path, activate: bool) -> io::Result<Self> {
        let mut luid = NET_LUID_LH::default();
        check(unsafe { ConvertInterfaceIndexToLuid(index, &mut luid) })?;
        let name: Vec<u16> = application
            .as_os_str()
            .encode_wide()
            .chain(Some(0))
            .collect();
        let mut app = ptr::null_mut();
        check(unsafe { FwpmGetAppIdFromFileName0(name.as_ptr(), &mut app) })?;
        let app = AppId(app);
        let session = FWPM_SESSION0 {
            flags: FWPM_SESSION_FLAG_DYNAMIC,
            ..Default::default()
        };
        let mut handle = ptr::null_mut();
        check(unsafe {
            FwpmEngineOpen0(
                ptr::null(),
                RPC_C_AUTHN_WINNT,
                ptr::null(),
                &session,
                &mut handle,
            )
        })?;
        let owner = Self(handle);
        // Closing a dynamic session also rolls back an unfinished transaction.
        check(unsafe { FwpmTransactionBegin0(handle, 0) })?;
        let mut title: Vec<u16> = "MeowX strict DNS".encode_utf16().chain(Some(0)).collect();
        let display = FWPM_DISPLAY_DATA0 {
            name: title.as_mut_ptr(),
            description: ptr::null_mut(),
        };
        let sub = FWPM_SUBLAYER0 {
            subLayerKey: GUID::from_u128(0xa4096cda_9368_458b_b643_e9869f7e5d27),
            displayData: display,
            weight: 128,
            ..Default::default()
        };
        check(unsafe { FwpmSubLayerAdd0(handle, &sub, ptr::null_mut()) })?;
        let port = cond(
            FWPM_CONDITION_IP_REMOTE_PORT,
            FWP_UINT16,
            FWP_CONDITION_VALUE0_0 { uint16: 53 },
        );
        let iface = cond(
            FWPM_CONDITION_IP_LOCAL_INTERFACE,
            FWP_UINT64,
            FWP_CONDITION_VALUE0_0 {
                uint64: unsafe { &mut luid.Value },
            },
        );
        let own = cond(
            FWPM_CONDITION_ALE_APP_ID,
            FWP_BYTE_BLOB_TYPE,
            FWP_CONDITION_VALUE0_0 { byteBlob: app.0 },
        );
        let mut local = cond(
            FWPM_CONDITION_FLAGS,
            FWP_UINT32,
            FWP_CONDITION_VALUE0_0 {
                uint32: FWP_CONDITION_FLAG_IS_LOOPBACK,
            },
        );
        local.matchType = FWP_MATCH_FLAGS_ALL_SET;
        for layer in [
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        ] {
            for (permit, mut conditions) in [
                (true, vec![port, iface]),
                (true, vec![port, own]),
                (true, vec![port, local]),
                (false, vec![port]),
            ] {
                let mut filter = FWPM_FILTER0 {
                    displayData: display,
                    layerKey: layer,
                    subLayerKey: sub.subLayerKey,
                    numFilterConditions: conditions.len() as u32,
                    filterCondition: conditions.as_mut_ptr(),
                    ..Default::default()
                };
                filter.weight = FWP_VALUE0 {
                    r#type: FWP_UINT8,
                    Anonymous: FWP_VALUE0_0 {
                        uint8: if permit { 12 } else { 1 },
                    },
                };
                filter.action.r#type = if permit {
                    FWP_ACTION_PERMIT
                } else {
                    FWP_ACTION_BLOCK
                };
                check(unsafe {
                    FwpmFilterAdd0(handle, &filter, ptr::null_mut(), ptr::null_mut())
                })?;
            }
        }
        check(unsafe {
            if activate {
                FwpmTransactionCommit0(handle)
            } else {
                FwpmTransactionAbort0(handle)
            }
        })?;
        Ok(owner)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    #[ignore = "requires the Windows Base Filtering Engine and an elevated account"]
    fn validate_filters_in_rolled_back_transaction() {
        super::DnsFilters::stage(1, &std::env::current_exe().unwrap(), false).unwrap();
    }
}
