//! Windows network inventory via system APIs. No packet capture driver.
use std::{collections::HashMap, net::Ipv4Addr, ptr};
use windows_sys::Win32::{
    Foundation::INVALID_HANDLE_VALUE, NetworkManagement::IpHelper::*, Networking::WinSock::*,
};

pub fn ping(ip: Ipv4Addr) -> bool {
    let mut reply = [0u64; 32];
    let address = u32::from_ne_bytes(ip.octets());
    // SAFETY: synchronous call, aligned reply storage exceeds ICMP_ECHO_REPLY
    // plus payload and error data. The handle is closed exactly once.
    unsafe {
        let handle = IcmpCreateFile();
        if handle == INVALID_HANDLE_VALUE {
            return false;
        }
        let count = IcmpSendEcho(
            handle,
            address,
            b"LAN".as_ptr().cast(),
            3,
            ptr::null(),
            reply.as_mut_ptr().cast(),
            size_of_val(&reply) as u32,
            400,
        );
        IcmpCloseHandle(handle);
        let first = &*reply.as_ptr().cast::<ICMP_ECHO_REPLY>();
        count != 0 && first.Status == 0 && first.Address == address
    }
}

pub fn neighbors() -> HashMap<Ipv4Addr, [u8; 6]> {
    let mut entries = HashMap::new();
    let mut table = ptr::null_mut();
    // SAFETY: GetIpNetTable2 allocates NumEntries consecutive rows of the
    // requested address family. Only copied values leave this block.
    unsafe {
        if GetIpNetTable2(AF_INET, &mut table) != 0 || table.is_null() {
            return entries;
        }
        let rows = std::slice::from_raw_parts(
            ptr::addr_of!((*table).Table).cast::<MIB_IPNET_ROW2>(),
            (*table).NumEntries as usize,
        );
        for row in rows {
            if row.PhysicalAddressLength != 6 || row.State != NlnsReachable {
                continue;
            }
            let ip = Ipv4Addr::from(row.Address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes());
            let mut mac = [0; 6];
            mac.copy_from_slice(&row.PhysicalAddress[..6]);
            if mac != [0; 6] && mac[0] & 1 == 0 {
                entries.insert(ip, mac);
            }
        }
        FreeMibTable(table.cast());
    }
    entries
}

pub fn hostname(ip: Ipv4Addr) -> String {
    if ip.is_loopback() {
        return "localhost".to_owned();
    }
    let mut address = SOCKADDR_IN {
        sin_family: AF_INET,
        ..Default::default()
    };
    address.sin_addr.S_un.S_addr = u32::from_ne_bytes(ip.octets());
    let mut name = [0u16; 256];
    // SAFETY: address and UTF-16 output buffer live until the call returns.
    let result = unsafe {
        GetNameInfoW(
            ptr::from_ref(&address).cast(),
            size_of_val(&address) as i32,
            name.as_mut_ptr(),
            name.len() as u32,
            ptr::null_mut(),
            0,
            NI_NAMEREQD as i32,
        )
    };
    if result != 0 {
        return String::new();
    }
    String::from_utf16_lossy(&name[..name.iter().position(|&n| n == 0).unwrap_or(name.len())])
}
