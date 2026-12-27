<!--
The rule about large packets is based on this Sigma rule, which is licensed under
the Detection Rule License 1.1: https://github.com/SigmaHQ/Detection-Rule-License
Source: https://github.com/SigmaHQ/sigma/tree/7e5653f48a85fd2e12f79f2ead7451776e49dce0

- High DNS Bytes Out - Firewall, 3b6e327d-8649-4102-993f-d25786481589, Daniil Yugoslavskiy, oscd.community
-->
- Many phones, televisions and browsers use a well-known public resolver, such as 1.1.1.1, 8.8.8.8 or 9.9.9.9, by default. That is benign with low severity.
- DNS sent to an address that is not a well-known public resolver is suspicious, above all if there are many such addresses or if the packets are large (LEN over 150), which can mean a DNS tunnel.
