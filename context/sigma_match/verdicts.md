<!--
Based on the levels and the false alarms in these Sigma rules, reworded for this
model. They are licensed under the Detection Rule License 1.1:
https://github.com/SigmaHQ/Detection-Rule-License
Source: https://github.com/SigmaHQ/sigma/tree/7e5653f48a85fd2e12f79f2ead7451776e49dce0

- Cobalt Strike DNS Beaconing, 2975af79-28c4-4d2f-a951-9095f229df29, Florian Roth (Nextron Systems)
- Monero Crypto Coin Mining Pool Lookup, b593fd50-7335-4682-a36c-4edcb68e4641, Florian Roth (Nextron Systems)
- DNS Query to External Service Interaction Domains, aff715fa-4dd5-497a-8db3-910bea555566, Florian Roth (Nextron Systems), Matt Kelly (list of domains)
- Telegram Bot API Request, c64c5175-5189-431b-a55e-6d9882158251, Florian Roth (Nextron Systems)
- DNS Query to Wildcard DNS Services - Network, 139ddcb3-ba90-4407-b0b1-1838131ce8e7, MahirAli Khan
- DNS Query To Common Malware Hosting and Shortener Services, f8c1e80b-c73a-476a-ae24-6c72528b1521, Ahmed Nosir (@egycondor)
-->
- Check that the matched target really is what the rule describes. A rule only compares text, so it can match by accident.
- A name on a list of known malware or attacker domains is malicious unless the name only looks similar. One lookup is enough.
- A mining pool, Cobalt Strike name or callback service is malicious or suspicious, unless the notes about the device explain it.
- Services with normal uses, such as Telegram, file sharing, link shorteners, developer tunnels and nip.io, are benign on their own. They are suspicious together with an IPS alert or with other unusual names from the same device.
- A rule that counts, such as "15 dst_port in 1440 min", is about how many. Many blocked ports or addresses inside the home network are suspicious. The same few targets again and again usually mean an app that keeps trying, which is benign.
- For slow activity, compare the last 24 hours with the days before. About the same on most days is a habit, which is usually benign. Much more than before, without a service that explains it, is suspicious. Few earlier days say little.
- An attack from the internet has an unknown device, and its target is the attacker. A scan or repeated tries that were all blocked are benign, because every home gets them. They are suspicious if the firewall also allowed a connection from the same address, and malicious if there is an IPS alert about it as well.
- Contact at a fixed interval (beaconing) is benign for the services of large companies and for home devices that report to their maker. It is suspicious if no other device contacts the address, no name was looked up for it, or the port is unusual.
- An allowed connection from a home device to a network on the Spamhaus DROP list is suspicious, and malicious together with other signs. A few blocked tries are suspicious at most.
- The DShield and CINS Army lists have scanners and shared networks too. A match with only those is benign if the port and the other names fit a normal service, and suspicious if several lists agree or other signs do.
- A lookup of a domain on the HaGeZi threat intelligence list is suspicious. It is malicious if the name imitates a brand or looks random, or if the device also has an IPS alert.
- A match with the HaGeZi encrypted DNS lists only means that a device can skip the Pi-hole. It is benign with low severity for phones, computers and browsers. It is suspicious for a device that has no browser, such as a camera or a plug, or together with other signs.
- A device called "unclear" has a name that looks like a log field, which is suspicious.
- Use "insufficient_evidence" only if more log lines from the same device could settle it.
