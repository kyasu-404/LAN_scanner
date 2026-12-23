//! Windows network inventory via system APIs. No packet capture driver.
use std::{
    collections::{HashMap, HashSet},
    net::Ipv4Addr,
    ptr,
};
use windows_sys::Win32::{
    Foundation::{ERROR_BUFFER_OVERFLOW, INVALID_HANDLE_VALUE, NO_ERROR},
    NetworkManagement::{IpHelper::*, Ndis::IfOperStatusUp},
    Networking::WinSock::*,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdapterSubnet {
    pub name: String,
    pub cidr: String,
}

pub fn normalize_adapter_subnet(ip: Ipv4Addr, prefix: u8) -> Option<String> {
    if ip.is_loopback() || ip.is_unspecified() || ip.is_link_local() {
        return None;
    }
    if prefix == 0 || prefix > 32 {
        return None;
    }
    let net = ipnet::Ipv4Net::new(ip, prefix).ok()?.trunc();
    Some(net.to_string())
}

unsafe fn wide_to_string(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    // SAFETY: caller passes a valid null-terminated UTF-16 pointer from Windows API.
    while unsafe { *ptr.add(len) } != 0 {
        len += 1;
        if len >= 1024 {
            break;
        }
    }
    // SAFETY: slice covers `len` initialized UTF-16 code units before the terminator.
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    String::from_utf16_lossy(slice).trim().to_owned()
}

pub fn local_subnets() -> Vec<AdapterSubnet> {
    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    let mut size: u32 = 16 * 1024;
    let mut buffer: Vec<u64>;
    let mut status;

    for _ in 0..3 {
        let words = (size as usize).div_ceil(size_of::<u64>()).max(1);
        buffer = vec![0u64; words];
        // SAFETY: buffer is 8-byte aligned and holds at least `size` bytes.
        status = unsafe {
            GetAdaptersAddresses(
                AF_INET as u32,
                flags,
                ptr::null_mut(),
                buffer.as_mut_ptr().cast(),
                &mut size,
            )
        };
        if status == ERROR_BUFFER_OVERFLOW {
            continue;
        }
        if status != NO_ERROR {
            return Vec::new();
        }

        let mut result = Vec::new();
        let mut seen = HashSet::new();
        let mut adapter = buffer.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        // SAFETY: `GetAdaptersAddresses` succeeded and populated a valid linked list inside `buffer`.
        while !adapter.is_null() {
            let entry = unsafe { &*adapter };
            if entry.OperStatus == IfOperStatusUp && entry.IfType != IF_TYPE_SOFTWARE_LOOPBACK {
                let mut name = unsafe { wide_to_string(entry.FriendlyName) };
                if name.is_empty() {
                    name = unsafe { wide_to_string(entry.Description) };
                }
                if name.is_empty() {
                    name = "Сетевой адаптер".to_owned();
                }

                let mut unicast = entry.FirstUnicastAddress;
                while !unicast.is_null() {
                    let ua = unsafe { &*unicast };
                    let sockaddr = ua.Address.lpSockaddr;
                    if !sockaddr.is_null() && unsafe { (*sockaddr).sa_family } == AF_INET {
                        let sin = unsafe { &*sockaddr.cast::<SOCKADDR_IN>() };
                        let ip = Ipv4Addr::from(unsafe { sin.sin_addr.S_un.S_addr }.to_ne_bytes());
                        if let Some(cidr) = normalize_adapter_subnet(ip, ua.OnLinkPrefixLength)
                            && seen.insert((name.clone(), cidr.clone()))
                        {
                            result.push(AdapterSubnet {
                                name: name.clone(),
                                cidr,
                            });
                        }
                    }
                    unicast = ua.Next;
                }
            }
            adapter = entry.Next;
        }
        result.sort_by(|a, b| {
            a.name
                .to_lowercase()
                .cmp(&b.name.to_lowercase())
                .then_with(|| a.cidr.cmp(&b.cidr))
        });
        return result;
    }

    Vec::new()
}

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
