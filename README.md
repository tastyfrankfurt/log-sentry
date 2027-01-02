# log-sentry

[![CI](https://github.com/tastyfrankfurt/log-sentry/actions/workflows/ci.yml/badge.svg)](https://github.com/tastyfrankfurt/log-sentry/actions/workflows/ci.yml)
[![CodeQL](https://github.com/tastyfrankfurt/log-sentry/actions/workflows/codeql.yml/badge.svg)](https://github.com/tastyfrankfurt/log-sentry/actions/workflows/codeql.yml)
[![Fuzz](https://github.com/tastyfrankfurt/log-sentry/actions/workflows/fuzz.yml/badge.svg)](https://github.com/tastyfrankfurt/log-sentry/actions/workflows/fuzz.yml)
[![Release](https://img.shields.io/github/v/release/tastyfrankfurt/log-sentry?sort=semver)](https://github.com/tastyfrankfurt/log-sentry/releases)
[![License: MIT](https://img.shields.io/github/license/tastyfrankfurt/log-sentry)](LICENSE)

Keeps a local security model loaded in memory and uses it to triage suspicious events from home network logs. No log data leaves your network.

**What it does:** log-sentry keeps the model loaded, runs public detection rules and block lists on your logs in OpenObserve, and has the model triage what they find. It can also send alerts, and block known bad addresses on a UniFi firewall if you turn that on. The [wiki](wiki/README.md) shows with diagrams how the data moves.

## Model server

log-sentry talks to any server that offers these parts of [Ollama's HTTP API](https://github.com/ollama/ollama/blob/main/docs/api.md): `/api/version`, `/api/tags`, `/api/ps`, `/api/generate`, and optionally `/api/pull`. If the server has no `/api/pull`, install the model on it yourself.

## Run it with Docker

With the bundled Ollama:

```sh
docker volume create log-sentry_ollama
docker compose --profile ollama up -d --build
docker compose exec log-sentry /sentry-cli health
```

The model is kept in the `log-sentry_ollama` volume. Compose does not own that volume, so `docker compose down -v` leaves it alone.

The first start downloads about 8.5 GB. Expect the loaded model to need 9 to 10 GB of memory. The bundled Ollama service has no GPU access configured, so it runs on the CPU.

With a server you run yourself, leave out the profile and set the address. For a server on the same computer:

```sh
LOG_SENTRY_SERVER_URL=http://host.docker.internal:11434 docker compose up -d --build
```

Ollama is published on `127.0.0.1` only. If port 11434 is taken or reserved, set `OLLAMA_PORT` to another one.

### Look inside a container

There are two images with the same program. Use the normal one to run log-sentry, and the debug one only to find a problem.

| Image | Base | Contains |
|---|---|---|
| `v<version>` | [Chainguard static](https://images.chainguard.dev/directory/image/static/overview) | log-sentry and the certificates for HTTPS. No shell or package manager, so an attacker finds no tools in it |
| `v<version>-debug` | [Chainguard wolfi-base](https://images.chainguard.dev/directory/image/wolfi-base/overview) | Also a shell, `dig`, `curl`, `jq`, `openssl` and BusyBox, which has `ping`, `netstat`, `ps` and `vi` |

The debug image can start next to a service that is running, with the network and the files of that service. This opens a shell next to `detect`:

```sh
docker run --rm -it --entrypoint sh \
  --network container:log-sentry-detect-1 --volumes-from log-sentry-detect-1 \
  ghcr.io/tastyfrankfurt/log-sentry:v<version>-debug
```

`docker compose ps` shows the names of the containers. The shell does not get the settings of the service, but it can read its passwords in `/run/secrets` and change its state in `/state`. It does not run as root. To build this image yourself, run `docker build --target debug --tag log-sentry:debug .`. Releases up to v0.6.0 have no debug image.

## Detection

`sentry-cli run` searches the `unifi`, `pihole` and `unbound` streams every 5 minutes. The `unbound` one is optional. The model triages each case, and the result is stored in the `llm_triage` stream.

| Check | What it finds |
|---|---|
| `ips_alert` | UniFi IPS alerts, with the names the device looked up in Pi-hole from 10 minutes before to 10 minutes after. It runs 10 minutes behind, so the later queries exist. |
| `failed_lookups` | Devices with more than 200 lookups of names that don't exist in 15 minutes, which is the limit in Microsoft Sentinel's rule for the same. Malware does this if it makes up names until it finds its owner's server. Only lookups through Pi-hole count. |
| `sigma_match` | Matches of the [rules](#sigma-rules) from Sigma and Microsoft, and of the [lists](#lists-of-known-bad-addresses-and-domains) of known bad addresses and domains. It reads them once an hour and adds what the device looked up and connected to, what the firewall blocked, its IPS alerts, and which devices contacted the same target in the last 7 days. [Slow activity](#review-of-the-matches) is compared with the last 10 days. |
| `pihole_bypass` | Devices that don't use Pi-hole: they send DNS to the internet on port 53 or 853, or [ask Unbound directly](#devices-that-ask-unbound-directly). For the internet, it only sees traffic that a UniFi firewall rule logs. |

For an attack from the internet, the review adds what the firewall blocked and allowed from the attacker's address, and the IPS alerts that name it.

The queries are in `crates/log-sentry-openobserve/sql`. The same activity is reported at most once every 24 hours.

To run it with Docker, put the OpenObserve password in `secrets/openobserve_password`, put these settings in `.env`, and start it with `docker compose --profile detect up -d --build detect`:

```sh
OPENOBSERVE_URL=http://openobserve.example:5080
OPENOBSERVE_USER=reader@example.com
LOG_SENTRY_ALLOWED_RESOLVERS=192.168.1.2,192.168.1.3
```

`LOG_SENTRY_ALLOWED_RESOLVERS` lists the devices that may send DNS to the internet or ask Unbound, such as Pi-hole and Unbound. If your version of OpenObserve has roles, use an account that can only read `unifi`, `pihole` and `unbound` and write `llm_triage`. Git ignores `.env` and `secrets`.

### Devices that ask Unbound directly

If Pi-hole forwards to Unbound, a device can skip Pi-hole's block lists by asking Unbound itself. `pihole_bypass` reports each device that does, with the names it looked up. It marks those that Pi-hole blocked for any device in the last day.

This needs Unbound's own log of lookups in a stream called `unbound`, which its setting `log-queries: yes` turns on. log-sentry reads these fields:

| Field | Contents |
|---|---|
| `log_type` | `query` for a lookup |
| `client` | The address that asked |
| `domain`, `qtype` | The name and the type of record |
| `rcode` | Optional, in rows with the `log_type` `reply`: how Unbound answered, such as `SERVFAIL`. Its setting `log-replies: yes` turns these lines on. Only [Microsoft's rules for DNS](#microsoft-sentinels-rules) use it. |

- **List Pi-hole's address:** Unbound sees every lookup that goes through Pi-hole as one from Pi-hole. If its address, as Unbound logs it, is not in `LOG_SENTRY_ALLOWED_RESOLVERS`, all of them are reported. With Docker, that address can be the one of a Docker network.
- **Rules and lists too:** the DNS rules and the lists of known bad domains also check these lookups if the `rules` service has `LOG_SENTRY_ALLOWED_RESOLVERS`. It looks for the stream when it starts, so restart it after you add Unbound, and run `rules update`.
- **Not seen:** a device that finds an address without your resolvers, such as with DNS over HTTPS, or that already knows it. The [lists of encrypted DNS servers](#lists-of-known-bad-addresses-and-domains) show some of the first kind.
- **Other checks only read Pi-hole:** the lookups that `ips_alert` and `sigma_match` add to a case leave out those sent straight to Unbound.

## Sigma rules

`sentry-cli rules` keeps [Sigma](https://github.com/SigmaHQ/sigma) rules running in OpenObserve. Once a week it downloads the current rules, turns those that fit the logs into SQL, tries them on the last 7 days of logs and installs the ones that pass. OpenObserve then runs most rules every 15 minutes and writes the matches to the `sigma_alerts` stream.

The rules are scheduled pipelines, because an OpenObserve alert cannot write to a stream on a private address by default. They have names that start with `log_sentry_sigma_`, and log-sentry leaves all other pipelines alone. The serious rules for DNS can also [run in real time](#rules-in-real-time).

Put the password in `secrets/openobserve_rules_password`, add the settings to `.env`, and look at what would be installed before you start it:

```sh
OPENOBSERVE_URL=http://openobserve.example:5080
OPENOBSERVE_RULES_USER=rules@example.com
```

```sh
docker compose --profile rules run --rm --build rules rules update --dry-run
docker compose --profile rules up -d rules
```

Use an OpenObserve user made for this. The open source OpenObserve has no roles, so that user is a full administrator, but you can remove it without affecting the part that reads logs. This service needs internet access to `codeload.github.com`, `api.github.com`, `raw.githubusercontent.com`, `www.spamhaus.org`, `feeds.dshield.org`, `cinsscore.com` and `rules.emergingthreats.net`, and to the servers of [your own lists](#your-own-lists). It sends no log data there.

- **Which rules:** those for DNS queries and firewalls of medium level and above that only use fields these streams have. Sigma's threat hunting rules are left out, because Sigma advises against alerting on them.
- **Scans and floods:** a few older Sigma rules count matches, such as one device that was blocked on more than 10 ports in 24 hours, or that made more than 1000 DNS requests in a minute. Sigma no longer maintains these. OpenObserve would run a rule that counts over a day only at midnight, so the `rules` service runs those itself every 15 minutes.
- **DNS answers:** a Sigma rule can also look at what a DNS server answered, for example for commands hidden in a TXT record. Pi-hole logs an answer without the device, so log-sentry adds the devices that looked up the same name up to 10 seconds before. If there are several, the match says so, because one of them may have got another answer. This needs the fields `action` (`reply` or `cached`), `domain` and `reply` in the `pihole` stream.
- **Blocked connections:** UniFi logs these in two forms. In the lines of a firewall rule, the rule's name says so, for example `[LAN_WAN-D-10000]`, where `D` is drop and `R` is reject. The other form is text that includes device names. If a device's name looks like one of the fields, its source is reported as `unclear`.
- **Held back:** a rule that OpenObserve rejects, and a new low or medium rule that matched more than 5 devices in the last 7 days.
- **Still running, but matching a lot:** an installed rule that reaches that limit stays, because it could be seeing an attack that spreads. The update reports it and keeps the installed version. If it is only noise, turn it off with `rules disable`.
- **Nothing changes** if the download fails, or if more than half of the rules would go away. If an install fails halfway, the earlier rules are put back.
- **Turned off in OpenObserve:** a pipeline that you turn off there stays off.

Run the other commands in the running container, for example `docker compose exec rules /sentry-cli rules list`:

| Command | What it does |
|---|---|
| `rules update` | Updates now, and shows its progress if it runs in a terminal. Add `--dry-run` to only see the changes. |
| `rules list` | Lists the installed rules and their IDs, and the lists of known bad addresses and domains. |
| `rules rollback` | Restores the rules from before the last change and pauses updates. |
| `rules resume` | Lets updates continue. |
| `rules disable <id>`, `rules enable <id>` | Turns a rule off for good, or lets the next update add it again. |

The Sigma rules keep their own licence, the [Detection Rule License](https://github.com/SigmaHQ/Detection-Rule-License). Each match names the rule and its authors, as that licence requires.

### Rules in real time

A scheduled rule can store a match up to 17 minutes after it happened. With `LOG_SENTRY_REALTIME_RULES=true`, OpenObserve checks each lookup in Pi-hole's logs as it arrives, for the rules where that makes sense. It is off by default, because all of Pi-hole's logs then go through one pipeline.

Put the setting in `.env`, start the service again, and install the rules:

```sh
docker compose --profile rules up -d rules
docker compose exec rules /sentry-cli rules update
```

- **Which rules:** Sigma's DNS rules of high and critical level that look at a single lookup, and Microsoft's rule about Ngrok. In January 2027, those were 13 and 1. All other rules stay on their schedule, because they count or compare many lines, or also match in normal use.
- **Your logs:** the pipeline is called `log_sentry_realtime`. It sends every line straight back to `pihole`, and a copy to a function with the same name that checks it. Do not remove the way back, because OpenObserve would then throw the logs away. `rules update` repairs it, but lines from before that are lost.
- **Only one is possible:** OpenObserve allows one real-time pipeline for each stream. If `pihole` already has one that is not from log-sentry, it is not touched, and all rules stay on their schedule. `rules update --dry-run` tells you if that is so.
- **More rows:** every matching lookup is a row of its own in `sigma_alerts`, without the limit of 100 for each run.
- **Lookups sent straight to Unbound** are still checked every 15 minutes, or every hour for the rule about Ngrok.
- **The review is not faster.** `sentry-cli run` still reads the matches once an hour.
- **To go back,** set it to `false` and do the same two steps. The rules get their schedule back before the pipeline is removed. Do this before you install a version of log-sentry older than this setting, because that one does not know the pipeline.
- **Turned off in OpenObserve:** if you turn the pipeline off there, all of its rules are off.

This was tested with made-up logs on OpenObserve 1.3.0, where the rules matched the same names as their scheduled searches and the stored logs did not change. It has not been tested on a real network yet.

### Microsoft Sentinel's rules

log-sentry also downloads two of Microsoft's sets of rules: [Network Session Essentials](https://github.com/Azure/Azure-Sentinel/tree/master/Solutions/Network%20Session%20Essentials) for network connections and [DNS Essentials](https://github.com/Azure/Azure-Sentinel/tree/master/Solutions/DNS%20Essentials) for lookups. They are under the MIT licence. It checks for changes once a day. It translates the parts of their query language that it knows into SQL, and skips and lists every rule that needs anything else. In December 2026, five of the nine rules for connections and five of the nine for DNS could be used:

| Rule | What it finds |
|---|---|
| Potential beaconing activity | A device that contacts the same internet address at a fixed interval, as malware does to get its orders. Many normal apps do this too. |
| Port scan detected | An internet address that tries more than 50 ports in 5 minutes |
| Network port sweep | An internet address that tries one port on more than 20 of your addresses |
| Remote Desktop brute force | An internet address that is blocked on port 3389 at least 25 times in 5 minutes |
| Excessive failed connections | More than 5000 blocked connections from one address in 5 minutes |
| Excessive NXDOMAIN DNS queries | A device with more than 200 lookups of names that don't exist in 15 minutes. `failed_lookups` checks the same every 5 minutes, so both can report it. |
| DNS queries with errors from different clients | Two or more devices whose lookup of the same name failed within 10 minutes, as infected devices with the same malware do. Two phones with the same app can do this too. |
| Ngrok reverse proxy | A device that looked up a name of Ngrok, a service that makes a device at home reachable from the internet |
| Potential DGA, static threshold | A device that looked up more than 100 names that don't exist in the last day, but on none of the nine days before. Malware does this if it makes up names until it finds its owner's server. |
| Rare client with many reverse DNS lookups | A device that asked for the names of more than 10 addresses in the last day, but on none of the nine days before. Programs that scan a network do this. |

- **OpenObserve runs them once an hour**, each time on the hour before. The last two are different, and the one about Ngrok can [run in real time](#rules-in-real-time).
- **The last two compare the last day with the nine days before.** The `rules` service runs them once a day. They need at least three earlier days with lookups in OpenObserve, and wait until there are that many. With fewer than nine days they still run, but may report a device that does this regularly. `rules update` says how many days it found. If OpenObserve deletes your `pihole` logs sooner, keep them for at least 10 days.
- **Slow beacons:** Microsoft's beaconing rule needs more than 15 connections in an hour, and misses devices that make other connections in between. So log-sentry also installs a changed version, "counted per day". It runs once a day, at midnight UTC, and looks at the time between connections with the same address and port. That finds connections up to about 90 minutes apart. Neither version finds malware that varies its timing.
- **The rules for connections only see what UniFi logs.** Beaconing needs logging for allowed internet traffic, and the rules about internet addresses need logging for blocked traffic from the internet.
- **Who asked for a failed name:** Pi-hole's line about it doesn't say. So a lookup counts as failed if the same name failed at about the same time, from 5 seconds before the lookup to 10 seconds after it.
- **Other errors need Unbound:** Pi-hole logs the errors `SERVFAIL` and `REFUSED` without the name. The rule about different clients sees them only if Unbound [logs its answers](#devices-that-ask-unbound-directly).
- **The rule about different clients may be held back.** Like any medium rule, it is not installed if it matches more than 5 devices in your last 7 days of logs. `rules update` then says so.
- **DNS rules that are skipped:** four learn what is normal from 14 days of logs, using a function that OpenObserve doesn't have.
- **If the download fails**, the installed ones stay.
- **To turn all of them off**, set `LOG_SENTRY_SENTINEL_RULES=false`. To turn one off, use `rules disable`.

### Lists of known bad addresses and domains

The `rules` service downloads these lists once a day and compares them with your logs once an hour. The comparison happens on your computer, so nothing from your logs is sent anywhere. It only reports, and blocks nothing.

| Name | List | Compared with | Level |
|---|---|---|---|
| `spamhaus` | [DROP](https://www.spamhaus.org/drop/) by The Spamhaus Project: networks that criminals control | Firewall logs | High |
| `dshield` | [Block list](https://www.dshield.org/feeds_doc.html) by the SANS Technology Institute, Internet Storm Center: the 20 networks that attacked the most targets in three days | Firewall logs | Medium |
| `cins` | [CINS Army](https://cinsscore.com/) by Sentinel IPS: addresses that recently scanned or attacked others | Firewall logs | Medium |
| `emerging-threats` | [Block list](https://rules.emergingthreats.net/) by Proofpoint Emerging Threats: a bundle that includes Spamhaus and DShield | Firewall logs | High |
| `firehol` | [Level 1](https://iplists.firehol.org/?ipset=firehol_level1) by FireHOL: a bundle that includes Spamhaus and DShield | Firewall logs | High |
| `hagezi` | [Threat intelligence feeds, medium](https://github.com/hagezi/dns-blocklists) by HaGeZi: domains for malware, scams and phishing | Pi-hole logs, and lookups that skip it | Medium |
| `hagezi-dns` | [Encrypted DNS servers](https://github.com/hagezi/dns-blocklists#bypass) by HaGeZi: names of servers for DNS over HTTPS and similar, which let a device skip Pi-hole | Pi-hole logs, and lookups that skip it | Low |
| `hagezi-dns-addresses` | The addresses of such servers, also by HaGeZi | Firewall logs, port 443 only | Low |

- **Reported:** connections with a listed address that the firewall allowed, in either direction, and lookups of a listed domain or a name under it. A device that tried to reach a listed address and was blocked is medium, or low for the lists of encrypted DNS servers.
- **Encrypted DNS is often normal:** browsers and phones use these servers by themselves, so a match does not mean that something is wrong. It shows which device can get around Pi-hole. A server that is on neither list is not seen. To stop these lookups, add the first list to Pi-hole.
- **Left out:** blocked attempts from the internet, because those happen all the time.
- **One match for each connection**, even if several lists agree. It is named after the first list in the table, and the field `lists` in `sigma_alerts` has all of them.
- **What the firewall has to log:** log-sentry only sees connections that a UniFi rule logs. To find a device that reaches a listed address, turn on logging for the rule that allows its internet traffic. Do the same for incoming traffic that you allow, such as port forwards. Domains need no firewall logging.
- **Long lists cost little:** the lists never become part of a search. OpenObserve gets one search of each kind of log an hour, whatever the length of the lists, and your firewall is not involved.
- **Home networks:** FireHOL's list also has private and reserved addresses, because it is meant for the outside of a router. log-sentry leaves those out.
- **Pi-hole may have blocked it:** a lookup is reported even if Pi-hole did not answer it, because the device still tried.

`rules list` shows the size and age of each list, and how many matches it had. That tells you what blocking with a list would do. If a download fails, or has an unexpected form, the last list stays in use and the next try is an hour later.

To choose the lists, set `LOG_SENTRY_LISTS` to their names with commas in between, or leave it empty for none. Spamhaus has its own setting, `LOG_SENTRY_SPAMHAUS_DROP=false`. You can also add [your own lists](#your-own-lists).

The lists belong to their publishers and have their own terms. DShield's file has a licence for non-commercial use.

### Your own lists

You can add any public block list with a YAML file. Copy `lists.example.yaml` to `lists.local.yaml`, which Git ignores, and fill it in:

```yaml
lists:
  - name: fake-shops
    url: https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/fake-onlydomains.txt
    format: domains
    category: scams
    level: medium
```

| Setting | Meaning |
|---|---|
| `name` | Lower case letters, digits and hyphens. Matches have the `rule_id` `own_` and this name, with `_` for each hyphen. |
| `url` | Where the list is. It has to start with `https://`. Only an address in your own network, such as `http://192.168.1.5/list.txt`, can use `http`. |
| `format` | `addresses`, `domains` or `hosts`, see below |
| `category` | Your own word for what is on the list. It is in the title of each match, and the model sees it too. |
| `level` | `low`, `medium`, `high` or `critical` |

| Format | What is on each line | What matches |
|---|---|---|
| `addresses` | An address, or a network such as `203.0.113.0/24` | Connections in the firewall logs |
| `domains` | A domain | Lookups of it and of every name under it |
| `hosts` | A line of a hosts file, such as `0.0.0.0 ads.example.net`, or only the name | Lookups of exactly that name |

Set `LOG_SENTRY_OWN_LISTS=./lists.local.yaml` in `.env` and start the `rules` service again. If you have a compose file of your own, mount the file there and give its path in the container:

```yaml
    environment:
      LOG_SENTRY_OWN_LISTS: /lists.yaml
    volumes:
      - ./lists.local.yaml:/lists.yaml:ro
```

The file is read when the service starts, so restart it after a change. A mistake in the file stops the service, and its log says what is wrong. A few minutes later, `rules list` shows how many entries each list has, or why it could not be downloaded.

To see which devices matched which lists, search `sigma_alerts` in OpenObserve:

```sql
SELECT device, lists, rule_level, count(*) AS times FROM "sigma_alerts"
WHERE lists <> '' GROUP BY device, lists, rule_level ORDER BY times DESC
```

- **Choose lists where a match is worth an alert.** Every match goes to the hourly review. A list of adverts matches all day, and only 100 matches are stored for each search, so it can push out others with the same or a lower level. Such lists belong in Pi-hole.
- **Several lists:** there is still one match for each connection or lookup. It has the name and level of the list with the higher level, if one of them is yours, and `lists` names all of them.
- **Redirects are not followed.** Use the address that the list is really at. If it moved, `rules list` shows a status such as `302 Found`.
- **Lists for ad blockers**, with lines such as `||example.net^`, can't be read. Most publishers also have a list of domains or a hosts file.
- **Limits:** 50 lists, each with at most 1,000,000 entries and 32 MB.
- **Firewall control does not use them.** It only blocks with the lists in the table above.

### Test the rules

`sentry-cli replay` proves that the installed rules work from end to end. It makes real lookups that Pi-hole logs, waits until OpenObserve has run the rules, and reports which ones stored a match in `sigma_alerts`. It reads the rules that are installed at that moment, so it needs no changes when they are updated.

It takes up to 25 minutes, and only runs when you start it. Give it a free address on the Docker network that Pi-hole is on, for example a `macvlan` network. Then its matches are easy to tell apart, and Pi-hole's limit of 1000 lookups a minute does not hit your other containers. Without its own address, it leaves out the rules that need many lookups. Add to `.env`:

```sh
LOG_SENTRY_REPLAY_DNS=192.168.1.2
LOG_SENTRY_REPLAY_NETWORK=lan
LOG_SENTRY_REPLAY_ADDRESS=192.168.1.250
```

Look at what it would send first, then run it:

```sh
docker compose --profile replay run --rm --build replay replay --dry-run
docker compose --profile replay run --rm replay
```

To see what each rule and list stored in the last 7 days, without sending anything:

```sh
docker compose --profile replay run --rm replay replay --past
```

The test exits with 0 only if every rule that it tested reacted. For a rule that failed, the report says whether the logs were missing or its pipeline stored nothing. The results are also in the `log_sentry_replay` stream.

- **Little to store:** in December 2026 it made about 1,200 lookups. About 1,050 of them are for the rule about too many DNS requests. To test a single rule, add `--rule <id>`.
- **No contact with criminals:** it only looks names up, and never connects to them. Where a rule allows it, the name ends in `.test`, which never leaves your network. The dry run shows which names go to the internet. Your intrusion detection system may report those, or block your resolver if it is set to block.
- **Matches stay in `sigma_alerts`**, because OpenObserve can only delete whole periods. The hourly review leaves out matches that have the rule, device, target and time of a test. No rule ignores the container, so it is not a blind spot. Alerts from other checks, such as `ips_alert`, are still triaged.
- **Scan rules** need connections that your firewall blocks and logs. Add `--blocked-address` with a private address that the container is not allowed to reach. It then tries 13 ports there and 13 addresses that start the same.
- **The rule about DNS in the firewall log** needs `--outside-dns`, which sends about 1,050 packets to an address that is reserved for documentation. The `pihole_bypass` check will report that.
- **Not tested:** rules that would need contact with a criminal's server, rules about DNS answers, Microsoft's rules, which run once an hour or a day, and the lists of known bad addresses and domains. For those, `replay --past` shows what each stored in the last 7 days, and how many connections of each kind your firewall logged. It sends nothing. Some names that it looks up are on HaGeZi's list, so they can be reported as `hagezi_threats`.

### Review of the matches

`sentry-cli run` reads `sigma_alerts` once an hour, half an hour behind, because OpenObserve stores a match some time after it happens. No setting is needed, and it does nothing until a rule has matched.

- **One case** covers one rule, one device and one domain or address. It is not reported again for 24 hours.
- **The most serious rules go first.** One review handles at most 30 cases, and the rest wait for the next one.
- **Slow activity:** if what a rule matched took 2 hours or more, the model gets logs from that whole time, and not only from 10 minutes around it. It also gets a count of the device's lookups and connections for the last 10 days, and the domains with the most names. That shows whether the device always does this. Like the other lookups here, these are only the ones through Pi-hole.
- **More logs:** if the model answers `insufficient_evidence`, log-sentry searches 2 hours on either side instead of 10 minutes and asks once more. The model cannot choose what is searched.
- **Benign matches stay on record** in `sigma_alerts` and `llm_triage`.

## Firewall control

`sentry-cli control` works out what your firewall should block, from the connections with [known bad addresses](#lists-of-known-bad-addresses-and-domains) that the `rules` service finds. It has two modes:

- **`audit`**, the default, records what it would block, and changes nothing.
- **`block`** also adds a few rules to the gateway that block those addresses. You have to [turn it on](#turn-on-blocking) in two places.

UniFi gateways are the first firewall that it supports. `control check`, `control export` and `control audit` can only send reads to the gateway. The code that they use has no way to send a change.

### What you need

- **The zone-based firewall.** This is a requirement. log-sentry does not support UniFi's older firewall rules, and stops with an error if the zone-based firewall is off.
- **UniFi Network 10.1 or later**, because older versions have no API for the firewall's rules. log-sentry is made for 11.1, on a UDM Pro with UniFi OS 6.1.
- **The `rules` service**, which finds the connections. See [Sigma rules](#sigma-rules).
- **Logging on the rule that allows your internet traffic.** log-sentry only sees connections that a UniFi rule logs. This adds log lines but does not change what is allowed.

### Set it up

1. Make an API key that can only read. A key has the same permissions as the user who creates it, so give log-sentry a user of its own:
   - On the gateway, add a user with the role **View Only** for the Network application, and no access to other applications.
   - Sign in as that user. In UniFi Network, go to Settings, then Control Plane, then Integrations, and create an API key. The names can differ a little between versions.
   - UniFi shows the key only once. Put it in `secrets/unifi_api_key`.

   View Only is enough for audit mode. A key from an administrator works too, but it could change the gateway if someone stole it. [fwcheck](https://github.com/larmic/fwcheck) reads the firewall with a View Only key on Network 11.1.61. log-sentry has not been tested with one on a real gateway yet.
2. Copy `control.example.yaml` to `control.local.yaml` and choose your zones. Git ignores that file.
3. Add to `.env`, next to the OpenObserve settings for [detection](#detection):

   ```sh
   UNIFI_URL=https://192.168.1.1
   ```

4. Look at your zones, and where the rules would go. This does not need OpenObserve:

   ```sh
   docker compose --profile control run --rm --build control control check
   ```

   The first time, it stops and shows the fingerprint of the gateway's certificate. UniFi makes that certificate itself, so nobody vouches for it. Compare the fingerprint with the one that your browser shows for the gateway, and add it to `.env` as `UNIFI_CERT_SHA256`. Then run the check again.

5. Start audit mode:

   ```sh
   docker compose --profile control up -d --build control
   ```

It runs once an hour, half an hour behind, and stores its decisions in the `log_sentry_control` stream. The first run covers the last 24 hours. The OpenObserve account needs to read `sigma_alerts` and write `log_sentry_control`. To see the decisions without storing them, use `control audit --dry-run`.

### Export the firewall's setup

`control export` prints how the firewall is set up, so that you can check it or have someone check it for you. It shows which traffic no rule logs, for example, or which rules allow more than you meant. It needs the API key and `UNIFI_URL`, but not OpenObserve, and it only reads:

```sh
docker compose --profile control run --rm -T --build control control export > firewall.local.json
```

Git ignores files that end in `.local.json`.

- **The key** comes from the file that `UNIFI_API_KEY_FILE` names, or from `UNIFI_API_KEY`. It is never in the export.
- **What it has:** the zones, networks, address and port lists, rules for switches (ACL), names of the VPNs, and every firewall rule with its filters and whether it is logged. That includes the rules that UniFi makes itself, such as "Block All Traffic".
- **What it leaves out:** log-sentry only copies fields that it knows. Wi-Fi settings, passwords and VPN keys are not among them. UniFi's settings for sending logs are not in it either, so check those in UniFi.
- **If something is missing,** `notRead` says which part the gateway did not give, and why.

**The file describes your home network.** It has the addresses of your networks, and the names and device addresses in your rules. Look through it before you give it to anyone, and do not post it in public. log-sentry itself sends it nowhere.

It has been tested with the imitation of the UniFi API, and not on a real gateway yet.

### Settings for the zones

| Setting | What it does |
|---|---|
| `mode` | `audit` or `block`. See [Turn on blocking](#turn-on-blocking). |
| `lists` | The lists that would block. The example leaves out `cins`, because an address on it can be an infected home computer or change hands. The domains of `hagezi` belong in Pi-hole, because a firewall sees addresses. |
| `zones` | The zones to protect, by their names in UniFi. Other zones are left alone. |
| `zones.<name>.directions` | `outgoing`, `incoming` or both, which is the default. |
| `zones.<name>.safe` | What is never blocked in this zone. |
| `zones.<name>.position` | Replaces `position` for this zone. |
| `safe` | What is never blocked in any zone. |
| `position` | Where the rules go among your own: `before`, `after` or a starting ID. See below. |

A safe entry is an address, a network such as `192.0.2.0/24`, or a domain name. It can be one of your devices or something on the internet. A domain stands for that exact name and not for the names under it. log-sentry looks up its addresses at every run and remembers them for a day.

### Before or after your own rules

UniFi checks the rules between two zones from the top, and the first one that fits decides. Your custom rules come before UniFi's own.

**We recommend `before`, which is the default.** A block rule only works if no earlier rule allows the connection. If you have a custom rule such as "allow this computer to the internet", a block rule after it would never see that computer's traffic. That includes the traffic of an infected computer.

| Position | Good for | Watch out for |
|---|---|---|
| `before` | Most homes. Everything is checked against the lists. | A mistake on a list can block something that you allowed. Put what must always work in `safe`. |
| A starting ID, such as `10005` | A few rules that must always win, such as the one for a work VPN. Put those at the top in UniFi, and use the ID of the first rule after them. | What the rules above allow is not checked against the lists. |
| `after` | Networks where your own rules must always decide. The lists then only cover what your rules leave open. | Any custom rule that allows traffic goes around the lists. |

**You cannot choose the ID that a rule gets.** UniFi numbers the rules itself, from their order, and its API only lets a client change the order. So a starting ID means: just before the first of your rules that has this ID or a higher one. If there is none, it means after all your rules. The IDs count as if log-sentry had no rules there, so its own rules do not move the place. The IDs change when you move rules in UniFi, so run `control check` again afterwards.

`control check` shows the place for each zone and direction. It also names the custom rules that would let traffic go around the lists.

### Read the results

| `decision` | Meaning |
|---|---|
| `would_block` | The firewall allowed it, and log-sentry would block it. |
| `already_blocked` | A rule blocked it, either yours or one of log-sentry. |
| `safe` | It is on a safe list. `safe_entry` says which entry. |
| `list_not_chosen` | It is only on lists that you did not choose. `lists` has their names. |
| `zone_off`, `direction_off` | You did not choose this zone or direction. |
| `unknown_zone` | The device's address is in none of the networks that UniFi reports, such as a VPN client, or an IPv6 address that your internet provider hands out. |

Look for `would_block` over a week or two before you decide to block anything:

```sql
SELECT target, lists, zone, count(*) AS times FROM "log_sentry_control"
WHERE decision = 'would_block' GROUP BY target, lists, zone ORDER BY times DESC
```

- **Audit mode does not slow your network.** log-sentry reads the settings of the gateway once an hour, and compares addresses on your own computer.
- **UniFi's own lists:** UniFi Network 11 can load a list from a web address under its network lists. Its API does not offer that yet, so log-sentry cannot set it up for you.

### Turn on blocking

**Blocking has only been tested with the imitation of the UniFi API, and not on a real gateway yet.** The first time, choose a moment when a short interruption is fine, and make a backup of the UniFi settings.

Run audit mode for a week or two first, and look at what it would block. Then:

1. **Fill in `safe`.** Add what must always work: the DNS servers that your home uses, your VPN and your work. The safe lists always win. log-sentry takes safe addresses out of its block lists, and its rules skip safe devices. It never adds a rule that allows something, because that could go around your own block rules.
2. **Give log-sentry a key that can make changes.** Create the API key as a user who may change the Network application, and put it in `secrets/unifi_api_key`. A View Only key is enough for everything else, and with one log-sentry cannot block at all.
3. Set `mode: block` in `control.local.yaml`.
4. **Look at the preview.** It shows every change, and makes none:

   ```sh
   docker compose --profile control run --rm --build control control run --dry-run
   ```

5. Add `LOG_SENTRY_CONTROL=run` to `.env`, and start the service again:

   ```sh
   docker compose --profile control up -d --build control
   ```

It then checks the gateway once an hour, and still records its decisions like audit mode does.

#### What it adds

- **A few rules, and not one for each address.** There is one rule for each zone, direction and IP version. They all point to the same address lists, so long lists do not mean more rules. The names start with `log-sentry: `.
- **Only new connections are checked.** Connections that are open when you turn blocking on continue until they end. Answers to connections that are allowed are not checked again.
- **Every block is logged**, so you can see it in UniFi and in OpenObserve.
- **Only the lists that you chose.** Log text and the model's verdict never block anything. An address list can have at most 10,000 entries, because [others saw](https://github.com/Ozark-Connect/NetworkOptimizer/pull/1281) a gateway refuse all of its settings with a longer one. If your lists do not fit, log-sentry leaves out whole lists and says which. On 30 December 2026, `spamhaus`, `dshield`, `emerging-threats` and `firehol` made 4,623 IPv4 and 85 IPv6 entries together, and `cins` did not fit next to them.
- **The addresses change at most once a day**, because UniFi loads its settings again each time. A new safe entry that matters is used at the next run, which is at most an hour later. To use it at once, restart the service.

log-sentry never changes your own rules and lists, and it keeps their order. It undoes changes to its own, with one exception: if you turn off one of its rules in UniFi, it stays off.

If something is unclear, it changes nothing and says why. Examples are a zone that does not exist, a safe name that cannot be looked up, or a list that was never downloaded. A list that is more than 7 days old is left out. If a run stops halfway, the next one finishes the work.

Some versions of UniFi may not let log-sentry put its own rules in order. It then shows a warning, and you can move the rules in UniFi.

#### Turn it off

```sh
docker compose --profile control run --rm control control remove
```

This removes every rule and list that log-sentry added, and nothing else. `--dry-run` shows them first. Blocking stays off, also after a restart, until you run `control resume` in the same way. `mode: audit` with `LOG_SENTRY_CONTROL=run` removes them too, at the next run.

**The rules stay on the gateway if you only stop log-sentry.** They then keep blocking old addresses, so run `control remove` before you uninstall it. If log-sentry no longer works, delete the rules that start with `log-sentry: ` in UniFi, and then the lists.

### Try it without a gateway

`log-sentry-unifi-sim` imitates the firewall part of the UniFi Network API. It also accepts changes, so blocking can be tried without touching a real gateway. It listens on this computer only:

```sh
cargo run -p log-sentry-unifi-sim
UNIFI_URL=http://127.0.0.1:8443 UNIFI_API_KEY=imitation \
  sentry-cli control check --config control.example.yaml
```

## Triage

The model gets one case at a time and answers with a verdict (`benign`, `suspicious`, `malicious` or `insufficient_evidence`), a severity, a confidence, evidence, an explanation and next checks.

- **Log text is untrusted.** It is marked as data, and `<` and `>` are replaced, so it cannot use the model's control tags. The model has no tools and cannot trigger anything.
- **Evidence is checked.** Each piece has to be an exact copy of part of one log line, as the model saw it.
- **Bad answers are never guessed at.** An answer that is not valid is asked for once more. After that, the row gets the status `manual_review` and no verdict.

The verdict is an opinion from a small model. Use `status`, `verdict` and `evidence` to decide what to look at first, not to dismiss alerts unseen.

By default the server forces answers into a JSON schema, which is faster but stops the model from reasoning first. Set `LOG_SENTRY_REASONING=true` to let it reason and use the JSON at the end.

### Tune the verdicts

The `context` folder holds rules and facts about your network. The model gets only the files that apply to a case:

| Files | Used for |
|---|---|
| `context/*.md` | Every case |
| `context/ips_alert/*.md` | Alerts from the intrusion detection system |
| `context/failed_lookups/*.md` | Devices with many failed lookups. There are no rules for these yet |
| `context/sigma_match/*.md` | Matches of rules and lists |
| `context/pihole_bypass/*.md` | Devices that bypass the DNS filter |
| `context/devices/192.168.1.5.md` | Cases about the device with that address |

Files in a folder are joined in the order of their names. `run` reads them again before it triages new cases, so there is no need to rebuild or restart.

Base rules on [Sigma](https://github.com/SigmaHQ/sigma) where it has a rule that fits the logs. Name each rule, its ID and its authors in an HTML comment at the top of the file, as [dns.md](context/ips_alert/dns.md) does. Its licence requires that, and the model does not get the comments.

The repository is public, so keep private details in `context/devices` or in a file whose name ends in `.local.md`. Git and the Docker image leave these out.

- **Limits:** a file can have 150 lines. The shared rules and those of one detector can have 3000 characters together, and the notes about a device 1000.
- **Mistakes are errors:** log-sentry does not triage while a folder has an unknown name or the shared rules are missing.
- **Fixed rules:** the rules about untrusted log text and the format of the answer are in the code, so an edit cannot remove them.

Run `sentry-cli eval` after a change to see its effect. It does not use the notes about devices.

## Alerts

`run` can also send alerts to any of these outputs. Each one is off until you set it.

| Output | Turn it on with |
|---|---|
| An OpenObserve stream | `LOG_SENTRY_ALERT_STREAM=log_sentry_alerts` |
| A log file for a collector such as Vector | `LOG_SENTRY_ALERT_FILE=/alerts/alerts.jsonl` |
| An MQTT broker, for Home Assistant | `MQTT_URL=mqtt://192.168.1.10:1883`, with `MQTT_USER` and `MQTT_PASSWORD` if the broker needs them |

`llm_triage` keeps the full result of every case. An alert is a short notice, and only for the results in `LOG_SENTRY_ALERT_ON`: `malicious`, `suspicious` and `manual_review` unless you change it. The other values are `insufficient_evidence` and `benign`.

If an output fails, the scan and the other outputs carry on. Its alerts are saved, up to 500, and sent after a later scan. In rare cases an alert is sent twice, with the same `id`.

To check your settings, send a test alert to every output that is on:

```sh
docker compose --profile detect run --rm --build detect test-alert
```

Alerts contain text from the logs and the model, which an attacker can influence. Control characters are removed, and the MQTT copy also leaves out the evidence and anything that could become a link, a tag or a template. Do not use alert text to decide what an automation does.

### Home Assistant

log-sentry uses [MQTT discovery](https://www.home-assistant.io/integrations/mqtt/#mqtt-discovery), so the entity `event.log_sentry_alert` appears by itself. Its `event_type` is the verdict or `manual_review`, and the other details are attributes. The connection is not encrypted, so only use a broker on your own network, with an MQTT user made for log-sentry. That user needs to publish to `log-sentry/alert` and `homeassistant/event/log_sentry/alert/config`.

This automation sends a notification:

```yaml
alias: log-sentry alert
triggers:
  - trigger: state
    entity_id: event.log_sentry_alert
    not_from: unavailable
    not_to: [unavailable, unknown]
actions:
  - action: notify.notify
    data:
      title: "log-sentry: {{ trigger.to_state.attributes.event_type }}"
      message: "{{ trigger.to_state.attributes.explanation }}"
```

### Vector

In Docker, the file is in the volume `log-sentry_alerts`. Mount it read-only in the Vector container, for example at `/var/log/log-sentry`, and add:

```yaml
sources:
  log_sentry_file:
    type: file
    include: [/var/log/log-sentry/alerts.jsonl]
transforms:
  log_sentry_alerts:
    type: remap
    inputs: [log_sentry_file]
    source: . = parse_json!(string!(.message))
```

Send `log_sentry_alerts` to a stream of its own, never to `unifi` or `pihole`, because log-sentry searches those. If it goes to OpenObserve, leave `LOG_SENTRY_ALERT_STREAM` unset, or you get every alert twice. At 10 MB the file is renamed to `alerts.jsonl.1` and a new one is started.

## Commands

| Command | What it does |
|---|---|
| `sentry-cli preload` | Waits for the server, downloads the model if it is missing, and loads it with no unload timer. |
| `sentry-cli preload --watch` | Does the same, then checks every 30 seconds and loads the model again if it is gone, for example after a server restart. The container runs this. |
| `sentry-cli preload --accept-digest` | Trusts the model's current digest after it has changed. |
| `sentry-cli health` | Reports the memory used, the share in VRAM, the context size and the digest. Exits with 0 only if the model is loaded. |
| `sentry-cli run` | Scans OpenObserve on a schedule and triages what it finds. |
| `sentry-cli run --once` | Scans once. Exits with 0 only if every check and alert output worked. |
| `sentry-cli run --once --dry-run` | Prints the results without storing them or saving progress. |
| `sentry-cli rules` | Keeps the Sigma rules in OpenObserve up to date. See [Sigma rules](#sigma-rules). |
| `sentry-cli control check` | Connects to the firewall, and shows its zones and where the rules would go. Exits with 0 only if it has all the zones in your settings. See [Firewall control](#firewall-control). |
| `sentry-cli control export` | Prints how the firewall is set up, as JSON and without passwords or keys. See [Export the firewall's setup](#export-the-firewalls-setup). |
| `sentry-cli control audit` | Records once an hour what the firewall should block, without changing it. `--once` runs it once. |
| `sentry-cli control run` | Does what `mode` says, once an hour. `block` adds rules to the firewall, `audit` removes them. `--once` runs it once, and `--dry-run` only shows what would change. |
| `sentry-cli control remove` | Removes every rule and list that log-sentry added to the firewall, and stops blocking. `--dry-run` only shows them. |
| `sentry-cli control resume` | Lets `control run` block again after `control remove`. |
| `sentry-cli replay` | Tests the installed rules with real traffic. See [Test the rules](#test-the-rules). |
| `sentry-cli test-alert` | Sends a test alert to every alert output that is on. Exits with 0 only if they all worked. |
| `sentry-cli eval` | Tests the model on 26 labelled cases and reports false positives and misses. |

The first digest seen for a model is saved. If it changes later, both commands warn until you accept the new one.

## Settings

| Variable | Default |
|---|---|
| `LOG_SENTRY_SERVER_URL` | `http://127.0.0.1:11434` |
| `LOG_SENTRY_MODEL` | `hf.co/fdtn-ai/Foundation-Sec-8B-Reasoning-Q8_0-GGUF:Q8_0` |
| `LOG_SENTRY_STATE_DIR` | `state` (`/state` in the container) |
| `OPENOBSERVE_URL`, `OPENOBSERVE_USER` | none, needed by `run`, `control audit` and `control run` |
| `OPENOBSERVE_PASSWORD_FILE` or `OPENOBSERVE_PASSWORD` | none, needed by `run`, `control audit` and `control run` |
| `OPENOBSERVE_ORG` | `default` |
| `LOG_SENTRY_ALLOWED_RESOLVERS` | none, needed by `run`. `rules` uses it for logs of Unbound |
| `UNIFI_URL` | none, needed by `control` |
| `UNIFI_API_KEY_FILE` or `UNIFI_API_KEY` | none, needed by `control` |
| `UNIFI_CERT_SHA256` | none, needed if the system does not trust the gateway's certificate |
| `UNIFI_SITE` | the only site, or the default one |
| `LOG_SENTRY_CONTROL_CONFIG` | `control.local.yaml` |
| `LOG_SENTRY_CONTROL` | `audit`. Only for Compose: `run` lets the `control` service block |
| `LOG_SENTRY_LISTS_DIR` | the state folder. Where `control run` reads the lists that `rules` downloaded |
| `OPENOBSERVE_RULES_USER` | none, needed by `rules` |
| `OPENOBSERVE_RULES_PASSWORD_FILE` or `OPENOBSERVE_RULES_PASSWORD` | none, needed by `rules` |
| `LOG_SENTRY_RULES_SOURCE` | the main branch of Sigma on GitHub |
| `LOG_SENTRY_SENTINEL_RULES`, `LOG_SENTRY_SPAMHAUS_DROP` | `true` |
| `LOG_SENTRY_REALTIME_RULES` | `false`. `true` checks Pi-hole's lookups [as they arrive](#rules-in-real-time) |
| `LOG_SENTRY_LISTS` | `dshield,cins,emerging-threats,firehol,hagezi,hagezi-dns,hagezi-dns-addresses` |
| `LOG_SENTRY_OWN_LISTS` | none. A YAML file with [your own lists](#your-own-lists) |
| `LOG_SENTRY_REPLAY_DNS` | none, needed by `replay` |
| `LOG_SENTRY_REPLAY_NETWORK`, `LOG_SENTRY_REPLAY_ADDRESS` | `lan` and none. Only for Compose: the Docker network and the address of the `replay` container |
| `LOG_SENTRY_REPLAY_OPENOBSERVE_URL` | `http://host.docker.internal:5080`. Only for Compose: how the `replay` container reaches OpenObserve |
| `LOG_SENTRY_REPLAY_BLOCKED_ADDRESS` | none |
| `LOG_SENTRY_REPLAY_OUTSIDE_DNS` | `false` |
| `LOG_SENTRY_REASONING` | `false` |
| `LOG_SENTRY_CONTEXT` | `context` |
| `LOG_SENTRY_ALERT_ON` | `malicious,suspicious,manual_review` |
| `LOG_SENTRY_ALERT_STREAM`, `LOG_SENTRY_ALERT_FILE`, `MQTT_URL` | none, so no alerts are sent |
| `MQTT_USER` | none |
| `MQTT_PASSWORD_FILE` or `MQTT_PASSWORD` | none, needed with `MQTT_USER` |
| `RUST_LOG` | `info` |

The context size is fixed at 8192 tokens, because changing it makes the server reload the model.

## Releasing

1. Set the new version in `Cargo.toml`: `version` under `[workspace.package]`, and the same number on each `sentry-*` and `log-sentry-*` line under `[workspace.dependencies]`.
2. Run `cargo check` so that `Cargo.lock` picks it up.
3. If you want to write the release notes yourself, put them in `.github/release-notes/v<version>.md`. Otherwise GitHub writes them from the merged pull requests.
4. Merge to `main`.

When the checks pass, CI tags `v<version>` and publishes a [release](https://github.com/tastyfrankfurt/log-sentry/releases) with a Linux x86-64 binary, and pushes the normal and the debug Docker image to `ghcr.io/tastyfrankfurt/log-sentry`. The release notes give the digest of each. Nothing is published if that version is already released.

## Development

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo test --workspace --locked
cargo audit
cargo deny check
```

Outside tests, CI rejects `#[allow(...)]` and `#[expect(...)]`, so fix the finding instead.

The Docker images and the release binary are built with [cargo auditable](https://github.com/rust-secure-code/cargo-auditable), which stores the dependency list inside the binary. To check one for known vulnerabilities, run `cargo audit bin sentry-cli`.

Two sets of tests use a real OpenObserve. They write made-up logs and remove log-sentry's pipelines, so only use a new, throwaway instance. Some logs are 11 days old, so start it with `ZO_INGEST_ALLOWED_UPTO=480`. Set `TEST_OPENOBSERVE_URL`, `TEST_OPENOBSERVE_USER` and `TEST_OPENOBSERVE_PASSWORD`, then run them in this order. CI does the same for each pull request.

```sh
cargo test -p sentry-detect --test detectors -- --ignored
cargo test -p log-sentry-openobserve --test real -- --ignored
```

### Detection modules

A detection module lets log-sentry run its rules in one kind of log store. OpenObserve is the first and only one so far. Splunk, Elastic or OpenSearch would each get a crate of their own.

| Crate | What it does |
|---|---|
| `log-sentry-detection` | Everything that does not depend on the log store: it downloads the rules, checks them, tries them on past logs, updates them and rolls them back. It also defines what a module has to do. |
| `log-sentry-openobserve` | The module for OpenObserve. It turns rules into SQL, installs them as pipelines and stores the matches in `sigma_alerts`. It also has the client that the other crates search and write with. |

A new module implements five traits from `log-sentry-detection`: `RuleConverter` turns rules into searches, `DetectionModule` installs and runs them, `ReviewLogs` gives the hourly review the matches and related logs, `CheckLogs` gives the other checks theirs, and `ReplayLogs` lets `sentry-cli replay` test the rules. The file `tests/module.rs` in `log-sentry-detection`, `sentry-detect` and `sentry-replay` has a small example. The module is created in `rules.rs`, `run.rs` and `replay.rs` in `crates/sentry-cli/src`.

The rules, all the checks in `sentry-detect` and `sentry-cli replay` are behind this interface. The results in `llm_triage` and the results of the firewall control still work with OpenObserve only.

### Control modules

A control module lets log-sentry work with one kind of firewall. UniFi is the first. Juniper, Cisco or Palo Alto would each get a crate of their own.

| Crate | What it does |
|---|---|
| `log-sentry-control` | Everything that does not depend on the firewall: the settings, the safe lists, the place among the user's rules, audit mode, and which rules and lists the firewall should have. |
| `log-sentry-unifi` | The module for UniFi gateways. `UniFi` implements the `Firewall` trait, which can only read. `UniFiEnforcer` also implements `Enforcer`, which changes the rules and lists of log-sentry. |
| `log-sentry-unifi-sim` | The imitation of the UniFi API, for tests. It is not in the released program. |

### Fuzzing

`crates/sentry-fuzz` feeds made-up hostile input to the code that handles text from the network. It uses [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz), which needs a nightly compiler and runs on Linux or macOS. On Windows, use WSL.

| Target | What it checks |
|---|---|
| `cef_field` | The parser for UniFi alerts never picks a value that a device could have forged. |
| `detection` | Every check and the scanner, against a fake OpenObserve. Log text never changes a query, and one log row never looks like several. |
| `model_server` | The model client copes with any answer from the model server. |
| `known_bad_list` | A downloaded list never matches a home address, and never matches an address or name that is not on it. |
| `sigma_rule`, `sentinel_rule` | Text in a downloaded rule never leaves its quotes in the SQL. |

Every target also fails on a panic, an integer overflow or a hang.

```sh
rustup toolchain install nightly
cargo install cargo-fuzz --locked
cargo +nightly fuzz run --fuzz-dir crates/sentry-fuzz detection
```

It runs until it finds a problem or you stop it. To stop after ten minutes, add `-- -max_total_time=600`. A failing input is saved in `crates/sentry-fuzz/artifacts`, which Git ignores. If it shows a way to attack log-sentry, do not post it in a public issue.

CI runs every target for a minute on each pull request and after each merge, and for 15 minutes once a week.
