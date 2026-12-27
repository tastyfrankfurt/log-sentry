Most alerts on a home network are false alarms, so an alert on its own is not a sign of an attack. Use these rules:

- The signature name shows what kind of rule matched. INFO, GAMES, POLICY and plain protocol events describe ordinary activity, so they are benign unless another log line shows something harmful. MALWARE, TROJAN, EXPLOIT, CnC, COINMINER and outbound SCAN describe attacks.
- Connections from the internet that were blocked are everyday background noise.
- Many phones, televisions and browsers use a well-known public resolver, such as 1.1.1.1, 8.8.8.8 or 9.9.9.9, by default. That is benign with low severity.
- DNS sent to an address that is not a well-known public resolver is suspicious, above all if there are many such addresses or if the packets are large (LEN over 150), which can mean a DNS tunnel.
- Do not call a case suspicious only because it was reported or because more checks are possible.
