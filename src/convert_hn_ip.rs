use std::net::{IpAddr, ToSocketAddrs};

pub fn resolve_hostname(hostname: &str) -> Result<Vec<IpAddr>, String> {
    match (hostname, 0).to_socket_addrs() {
        Ok(addrs) => {
            let mut ips: Vec<IpAddr> = Vec::new();
            for addr in addrs {
                let ip = addr.ip();
                if !ips.contains(&ip) {
                    ips.push(ip);
                }
            }
            if ips.is_empty() {
                Err(format!("No IP addresses found for hostname: {}", hostname))
            } else {
                Ok(ips)
            }
        }
        Err(e) => Err(format!("Could not resolve hostname '{}': {}", hostname, e)),
    }
}

