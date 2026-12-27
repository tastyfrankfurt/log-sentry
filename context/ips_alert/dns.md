<!--
Based on these Sigma rules, reworded for this model. They are licensed under the
Detection Rule License 1.1: https://github.com/SigmaHQ/Detection-Rule-License
Source: https://github.com/SigmaHQ/sigma/tree/7e5653f48a85fd2e12f79f2ead7451776e49dce0

- Cobalt Strike DNS Beaconing, 2975af79-28c4-4d2f-a951-9095f229df29, Florian Roth (Nextron Systems)
- Monero Crypto Coin Mining Pool Lookup, b593fd50-7335-4682-a36c-4edcb68e4641, Florian Roth (Nextron Systems)
- DNS Events Related To Mining Pools, bf74135c-18e8-4a72-a926-0e4f47888c19, Saw Winn Naung, Azure-Sentinel, @neu5ron
- DNS TOR Proxies, a8322756-015c-42e7-afb1-436e85ed3ff5, Saw Winn Naung, Azure-Sentinel
- DNS Query to External Service Interaction Domains, aff715fa-4dd5-497a-8db3-910bea555566, Florian Roth (Nextron Systems), Matt Kelly (list of domains)
- Suspicious DNS Query with B64 Encoded String, 4153a907-2451-4e4f-a578-c52bb6881432, Florian Roth (Nextron Systems)
- Large domain name request, 14aa0d9e-c70a-4a49-bdc1-e5cbc4fc6af7, Daniil Yugoslavskiy, oscd.community
- High DNS subdomain requests rate per domain, 8198e9a8-e38f-4ba5-8f16-882b1c0f880e, Daniil Yugoslavskiy, oscd.community
- High TXT Records Requests Rate, f0a8cedc-1d22-4453-9c44-8d9f4ebd5d35, Daniil Yugoslavskiy, oscd.community
- High NULL Records Requests Rate, 44ae5117-9c44-40cf-9c7c-7edad385ca70, Daniil Yugoslavskiy, oscd.community
- DNS Query to Wildcard DNS Services - Network, 139ddcb3-ba90-4407-b0b1-1838131ce8e7, MahirAli Khan
- Low Reputation Effective Top-Level Domain (eTLD), cf5ee356-65c4-4556-8d11-6977fcdfed4b, Norbert Jaśniewicz (AlphaSOC)
- Telegram Bot API Request, c64c5175-5189-431b-a55e-6d9882158251, Florian Roth (Nextron Systems)
- Suspicious DNS Query for IP Lookup Service APIs, ec82e2a5-81ea-4211-a1f8-37a0286df2c2, Brandon George (blog post), Thomas Patzke
- DNS Query To Remote Access Software Domain From Non-Browser App, 4d07b1f4-cb00-4470-b9f8-b0191d48ff52, frack113, Connor Martin
-->
Strong signs of an attack in the domain names that a device looked up:

- A name that starts with "aaa.stage." or "post.1", or contains ".stage.123456.": Cobalt Strike, critical.
- A mining pool, such as minexmr.com, supportxmr.com, nanopool.org or hashvault.pro: high, unless the owner mines coins.
- A Tor name, which ends in .onion or has .onion before the last part, such as .onion.to: high.
- A callback service, such as burpcollaborator.net, interact.sh, oast.fun or dnslog.cn: high. Someone may be testing or attacking a service on the device.
- A DNS tunnel: names over 70 characters or with "==.", many TXT or NULL queries, or many different random names under one unfamiliar domain. Large services, such as akamaiedge.net, amazonaws.com, cloudfront.net and icloud.com, also use long names, which is normal.

Weak signs, which are common on a home network and not enough on their own:

- Public address lookups, such as api.ipify.org, icanhazip.com or ifconfig.me.
- Remote access tools, such as teamviewer.com or anydesk.com, and api.telegram.org.
- Names that end in .top, .icu, .sbs, .click, duckdns.org or no-ip.org.
- nip.io and sslip.io, which developers use for testing.
