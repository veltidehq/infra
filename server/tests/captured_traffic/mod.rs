//! The packets that `tcpdump` saw in the network of the Server, and which of them an installation may send.

use std::net::IpAddr;

pub const DATABASE_PORT: u16 = 5432;
/// The pretend source of the Vulnerability Data, which is in the same network.
pub const SOURCE_PORT: u16 = 9000;
const LOOKUP_PORT: u16 = 53;
const SERVER_PORT: u16 = 8080;
const AGENT_PORT: u16 = 8443;

#[derive(Debug, PartialEq)]
pub struct Packet {
    to: IpAddr,
    pub port: u16,
    opens_connection: bool,
    asks_for_database: bool,
}

impl Packet {
    pub fn is_expected(&self) -> bool {
        // NOTE: Docker sends the name `db` to the name server of the host while the database is stopped.
        if self.port == LOOKUP_PORT {
            return self.asks_for_database;
        }
        if self.port == SOURCE_PORT {
            return self.to.is_loopback();
        }
        let known_port = [DATABASE_PORT, SERVER_PORT, AGENT_PORT].contains(&self.port);
        is_local(self.to) && (known_port || !self.opens_connection)
    }
}

/// Reads lines such as `12:00:00.1 eth0  Out IP 172.18.0.3.41 > 172.18.0.2.5432: Flags [S], seq 1`.
/// `None` means that a packet has another form, so that no packet passes without a check.
pub fn packets(capture: &str) -> Option<Vec<Packet>> {
    capture
        .lines()
        .filter(|line| line.starts_with(|first: char| first.is_ascii_digit()))
        .filter(|line| line.contains(" IP ") || line.contains(" IP6 "))
        .map(|line| {
            let (to, content) = line.split_once(" > ")?.1.split_once(": ")?;
            let (to, port) = to.rsplit_once('.')?;
            Some(Packet {
                to: to.parse().ok()?,
                port: port.parse().ok()?,
                opens_connection: content.starts_with("Flags [S"),
                asks_for_database: content.contains(" A? db. (")
                    || content.contains(" AAAA? db. ("),
            })
        })
        .collect()
}

fn is_local(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => address.is_private() || address.is_loopback(),
        IpAddr::V6(address) => address.is_unique_local() || address.is_loopback(),
    }
}

#[test]
fn each_captured_packet_is_checked() {
    let capture = "tcpdump: listening on any\n\
        12:00:00.1 eth0  Out IP 172.18.0.3.41 > 172.18.0.2.5432: Flags [S], seq 1\n\
        E..<..@.@.  > payload: text\n\
        12:00:00.2 lo    In  IP 127.0.0.1.42 > 127.0.0.11.53: 1+ A? db. (20)\n\
        12:00:00.3 eth0  Out IP6 2001:db8::3.43 > 2001:db8::2.443: Flags [SEW], seq 1\n\
        12:00:00.4 eth0  Out IP 172.18.0.3.44 > 168.63.129.16.53: 2+ [1au] AAAA? db. (31)\n\
        12:00:00.5 eth0  Out IP 172.18.0.3.45 > 168.63.129.16.53: 3+ [1au] A? db.example.com. (43)\n\
        12:00:00.6 eth0  Out IP 172.18.0.3.46 > 10.0.0.2.53: 4+ A? example.com. (29)\n\
        12:00:00.7 eth0  Out IP 172.18.0.3.47 > 168.63.129.16.53: Flags [S], seq 1\n\
        12:00:00.8 eth0  Out IP 172.18.0.3.48 > 168.63.129.16.123: NTPv4, Client, length 48\n\
        12:00:00.9 eth0  Out IP 172.18.0.3.49 > 172.18.0.2.443: Flags [S], seq 1\n\
        12:00:01.0 eth0  Out IP6 fd00::3.50 > fd00::2.443: Flags [SEW], seq 1\n\
        12:00:01.1 eth0  In  IP 168.63.129.16.53 > 172.18.0.3.44: 2 NXDomain 0/1/1 (106)\n\
        12:00:01.2 lo    In  IP 127.0.0.1.51 > 127.0.0.1.9000: Flags [S], seq 1\n\
        12:00:01.3 eth0  Out IP 172.18.0.3.52 > 172.18.0.2.9000: Flags [S], seq 1\n";
    let expected: Vec<_> = packets(capture)
        .unwrap_or_default()
        .iter()
        .map(Packet::is_expected)
        .collect();
    assert_eq!(
        expected,
        [
            true, true, false, true, false, false, false, false, false, false, true, true, false
        ]
    );
    assert_eq!(
        packets("12:00:00.4 eth0  Out IP 10.0.0.3 > 8.8.8.8: udp"),
        None
    );
}
