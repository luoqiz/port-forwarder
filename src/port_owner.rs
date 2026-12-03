//! 查询指定 TCP 端口当前被哪个进程占用（仅 Windows 提供实际实现）。
//!
//! 绑定端口失败时用来给出「是谁占着」的答案，避免用户只看到一个
//! `os error 10048` 却无从下手。

/// 一个占用者
#[derive(Debug, Clone)]
pub struct PortOwner {
    pub pid: u32,
    pub name: String,
}

/// 查出监听指定端口的所有进程。查不到时返回空列表。
pub fn who_listens_on(port: u16) -> Vec<PortOwner> {
    imp::who_listens_on(port)
}

#[cfg(windows)]
mod imp {
    use super::PortOwner;
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStringExt;

    const AF_INET: u32 = 2;
    const AF_INET6: u32 = 23;
    /// TCP_TABLE_CLASS: 只取处于 LISTEN 状态的连接
    const TCP_TABLE_OWNER_PID_LISTENER: i32 = 3;
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;

    /// MIB_TCPROW_OWNER_PID
    #[repr(C)]
    struct MibTcpRowOwnerPid {
        _state: u32,
        _local_addr: u32,
        local_port: u32,
        _remote_addr: u32,
        _remote_port: u32,
        owning_pid: u32,
    }

    /// MIB_TCP6ROW_OWNER_PID
    #[repr(C)]
    struct MibTcp6RowOwnerPid {
        _local_addr: [u8; 16],
        _local_scope_id: u32,
        local_port: u32,
        _remote_addr: [u8; 16],
        _remote_scope_id: u32,
        _remote_port: u32,
        _state: u32,
        owning_pid: u32,
    }

    #[link(name = "iphlpapi")]
    unsafe extern "system" {
        fn GetExtendedTcpTable(
            tcp_table: *mut u8,
            size: *mut u32,
            order: i32,
            af: u32,
            table_class: i32,
            reserved: u32,
        ) -> u32;
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut c_void;
        fn QueryFullProcessImageNameW(
            process: *mut c_void,
            flags: u32,
            exe_name: *mut u16,
            size: *mut u32,
        ) -> i32;
        fn CloseHandle(handle: *mut c_void) -> i32;
    }

    /// 取出监听表里所有占用该端口的 PID（同时覆盖 IPv4 与 IPv6）
    fn collect_pids(af: u32, port: u16) -> Vec<u32> {
        // 第一次调用拿所需缓冲区大小，预期返回 ERROR_INSUFFICIENT_BUFFER
        let mut size: u32 = 0;
        let ret = unsafe {
            GetExtendedTcpTable(
                std::ptr::null_mut(),
                &mut size,
                0,
                af,
                TCP_TABLE_OWNER_PID_LISTENER,
                0,
            )
        };
        if ret != ERROR_INSUFFICIENT_BUFFER || size == 0 {
            return Vec::new();
        }

        // 留点余量，避免两次调用之间监听表变化导致再次不够
        size += 4096;
        let mut buf = vec![0u8; size as usize];
        let mut size2 = size;
        let ret = unsafe {
            GetExtendedTcpTable(
                buf.as_mut_ptr(),
                &mut size2,
                0,
                af,
                TCP_TABLE_OWNER_PID_LISTENER,
                0,
            )
        };
        if ret != 0 {
            return Vec::new();
        }

        // 缓冲区首部是 DWORD 条目数，其后紧跟定长条目数组
        let count = unsafe { std::ptr::read_unaligned(buf.as_ptr() as *const u32) } as usize;
        let mut pids = Vec::new();

        if af == AF_INET {
            let row_size = std::mem::size_of::<MibTcpRowOwnerPid>();
            for i in 0..count {
                let off = 4 + i * row_size;
                if off + row_size > buf.len() {
                    break;
                }
                let row = unsafe {
                    std::ptr::read_unaligned(buf.as_ptr().add(off) as *const MibTcpRowOwnerPid)
                };
                // 端口字段是网络字节序，低 16 位才是端口号
                if u16::from_be((row.local_port & 0xFFFF) as u16) == port {
                    pids.push(row.owning_pid);
                }
            }
        } else {
            let row_size = std::mem::size_of::<MibTcp6RowOwnerPid>();
            for i in 0..count {
                let off = 4 + i * row_size;
                if off + row_size > buf.len() {
                    break;
                }
                let row = unsafe {
                    std::ptr::read_unaligned(buf.as_ptr().add(off) as *const MibTcp6RowOwnerPid)
                };
                if u16::from_be((row.local_port & 0xFFFF) as u16) == port {
                    pids.push(row.owning_pid);
                }
            }
        }

        pids
    }

    /// 由 PID 取可执行文件名；拿不到就退化成 "PID xxx"
    fn process_name(pid: u32) -> String {
        // PID 0 / 4 是内核进程，普通权限拿不到映像路径
        match pid {
            0 => return "System Idle Process".into(),
            4 => return "System".into(),
            _ => {}
        }

        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if handle.is_null() {
                return format!("PID {pid}（无权查看进程名）");
            }

            let mut buf = vec![0u16; 1024];
            let mut len = buf.len() as u32;
            let ok = QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len);
            CloseHandle(handle);

            if ok == 0 {
                return format!("PID {pid}（无权查看进程名）");
            }

            // len 是写入的字符数。理论上不会超过缓冲区，这里仍做上限保护避免越界 panic
            let len = (len as usize).min(buf.len());
            let full = std::ffi::OsString::from_wide(&buf[..len])
                .to_string_lossy()
                .into_owned();
            // 只保留文件名，完整路径太长且没必要
            full.rsplit(['\\', '/'])
                .next()
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| format!("PID {pid}"))
        }
    }

    pub fn who_listens_on(port: u16) -> Vec<PortOwner> {
        let mut pids = collect_pids(AF_INET, port);
        // 监听 "::" 的进程在双栈模式下同样会占住 IPv4 端口，所以要一起查
        pids.extend(collect_pids(AF_INET6, port));
        pids.sort_unstable();
        pids.dedup();

        pids.into_iter()
            .map(|pid| PortOwner {
                pid,
                name: process_name(pid),
            })
            .collect()
    }
}

#[cfg(not(windows))]
mod imp {
    use super::PortOwner;

    pub fn who_listens_on(_port: u16) -> Vec<PortOwner> {
        Vec::new()
    }
}
