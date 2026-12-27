use std::{io, net::SocketAddr, time::Duration};

use tokio::{net::UdpSocket, time::timeout};

const ANSWER_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_ANSWER: usize = 4096;

/// The number of a type of record.
pub(crate) fn record_type(name: &str) -> Option<u16> {
    Some(match name {
        "A" => 1,
        "NS" => 2,
        "CNAME" => 5,
        "SOA" => 6,
        "NULL" => 10,
        "PTR" => 12,
        "MX" => 15,
        "TXT" => 16,
        "AAAA" => 28,
        "SRV" => 33,
        "HTTPS" => 65,
        _ => return None,
    })
}

/// A question for a resolver. `None` if the name is not valid.
fn question(id: u16, name: &str, record: u16) -> Option<Vec<u8>> {
    let mut packet = Vec::with_capacity(name.len() + 18);
    packet.extend(id.to_be_bytes());
    // One question, and the resolver should find the answer itself.
    packet.extend([1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.split('.') {
        let length = u8::try_from(label.len())
            .ok()
            .filter(|length| (1..=63).contains(length))?;
        packet.push(length);
        packet.extend(label.as_bytes());
    }
    packet.push(0);
    packet.extend(record.to_be_bytes());
    packet.extend(1_u16.to_be_bytes());
    (name.len() <= 253).then_some(packet)
}

/// Sends lookups to one resolver.
#[derive(Debug)]
pub(crate) struct Resolver {
    socket: UdpSocket,
    next_id: u16,
}

impl Resolver {
    pub(crate) async fn new(server: SocketAddr) -> io::Result<Self> {
        let any = if server.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let socket = UdpSocket::bind(any).await?;
        socket.connect(server).await?;
        Ok(Self { socket, next_id: 1 })
    }

    /// The address that this computer uses to reach the resolver.
    pub(crate) fn own_address(&self) -> io::Result<std::net::IpAddr> {
        Ok(self.socket.local_addr()?.ip())
    }

    /// Sends a lookup without waiting for the answer.
    pub(crate) async fn send(&mut self, name: &str, record: u16) -> io::Result<u16> {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        let packet = question(id, name, record)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "not a domain name"))?;
        // Old answers would fill the buffer.
        let mut answer = [0; MAX_ANSWER];
        while self.socket.try_recv(&mut answer).is_ok() {}
        self.socket.send(&packet).await?;
        Ok(id)
    }

    /// Sends a lookup and waits for any answer, also that there is no such
    /// name. The answer itself is not used.
    pub(crate) async fn ask(&mut self, name: &str, record: u16) -> io::Result<()> {
        let id = self.send(name, record).await?.to_be_bytes();
        let mut answer = [0; MAX_ANSWER];
        timeout(ANSWER_TIMEOUT, async {
            loop {
                let length = self.socket.recv(&mut answer).await?;
                if answer.get(..length).is_some_and(|got| got.starts_with(&id)) {
                    return Ok(());
                }
            }
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "no answer in time"))?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_a_question() {
        let packet = question(0x0102, "a=.test", 16).unwrap();
        let mut expected = vec![1, 2, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        expected.extend(b"\x02a=\x04test\x00\x00\x10\x00\x01");
        assert_eq!(packet, expected);
        for name in ["", "a..test", &"a".repeat(64), &"a.".repeat(127)] {
            assert_eq!(question(1, name, 1), None, "{name}");
        }
    }
}
