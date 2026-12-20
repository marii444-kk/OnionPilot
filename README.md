# OnionPilot

**Choose which websites use Tor from your existing 3X-UI server.**

By **MARII** · Singapore exit preference · Ubuntu and Debian · Release candidate `1.0.0-rc3`

OnionPilot configures Tor and Xray on the same VPS. Add a domain, press **Enter**, and repeat. **Ctrl+S** applies all your edits together. Devices can keep their existing profiles. Traffic that matches no rule keeps the server’s usual direct route.

**No second VPS or paid VPN subscription is needed.** Tor is volunteer-run. Your hosting, bandwidth and data transfer charges still apply. Performance varies, especially for video.

[Setup](#setup) · [Domains](#domains) · [Verify](#verification) · [3X-UI](#panel-settings) · [Recovery](#recovery) · [Test report](TESTING.md) · [Publishing](RELEASING.md)

![OnionPilot menu with the two-colour MARII banner and eight actions](docs/screenshots/01-menu.png)

> **Known issue in rc3** — Full installation rolled back during a live panel restart. Tor-only setup with existing rules passed the separate route checks. See [test report](TESTING.md).

> **Before using a server you rely on**
>
> Use a spare host first. Save a private panel backup and confirm you have SSH or a provider console that works independently of this tunnel. Applying changes may briefly interrupt every connection on the panel. The [3X-UI maintainers](https://github.com/MHSanaei/3x-ui) describe their project as intended for personal use and advise against production deployment.

## Setup

### 1. Check the host

Use a native Ubuntu or Debian installation with systemd, APT, Python 3.9 or later and `ss` from iproute2. Start with a working 3X-UI panel and one enabled local VLESS inbound. If you need to create it, read [Inbound](#inbound) first.

| Component | What the installer expects |
| --- | --- |
| 3X-UI | `x-ui.service` and SQLite at `/etc/x-ui/x-ui.db` |
| Xray | One executable `xray-linux-*` and the generated `config.json` in `/usr/local/x-ui/bin/` |
| Outbounds | `direct` using freedom first, plus a blackhole called `blocked` |
| Tor | A fresh installation, a stock torrc, or the three matching options below |
| Firewall | Keep the existing VLESS and administration access. Keep **TCP 9050 private** on loopback. No inbound allow rule in UFW or the cloud security group. |

OnionPilot manages **one inbound per installation**. It skips remote nodes. If the panel uses Docker, PostgreSQL, custom paths or complex routing, use the [manual settings](#panel-settings) as a reference. A container usually has a separate loopback interface.

### 2. Start with a read-only check

Unpack the release. Transfer `onionpilot.py` to a private folder on the server. Check the source before running it with sudo. All commands below run in that folder on Linux except the client tests marked Windows.

```bash
/usr/bin/python3 -I onionpilot.py --version
sudo /usr/bin/python3 -I onionpilot.py audit --port 443
sudo /usr/bin/python3 -I onionpilot.py plan --port 443
```

Use your actual VLESS port. Audit checks the database, selected inbound, generated configuration, Xray syntax and existing Tor settings. Plan also validates the proposed configuration. Neither applies settings or restarts services. They cannot prove what a remote browser will do.

**Already have a manual Tor route?** Read [Existing installations](#existing-installations) before choosing Install.

### 3. Install

```bash
sudo /usr/bin/python3 -I onionpilot.py
```

1. Choose **1  Install**. The menu finds the local VLESS port or asks which one to use.
2. Review the chosen port and entry count. Type `y` and press Enter. A fresh public install includes only `check.torproject.org`.
3. Wait for **Tor UP** and **3X-UI ready**. APT may take several minutes. See **4  View log** for details.
4. Press Enter to return. Choose **2  Domains** when ready.

![Quiet installation and confirmed Tor status on the simulated host](docs/screenshots/02-install.png)

*The terminal images use recorded sessions. The server examples use a simulated panel and Tor response. The panel illustrations below show example fields.*

Install checks the panel first, obtains missing packages from APT, tests the local SOCKS listener and checks one exit through the Tor Project. It backs up the panel database before applying changes. Repeating Install preserves the managed list. An unchanged panel skips the restart.

## Domains

Start with **2  Domains**. Type `example.org` and press **Enter**. Type `example.net` and press **Enter**. Press **Ctrl+S** once to save both changes. A save can restart 3X-UI once for the batch.

![Editor with two staged hostnames and the pinned check domain](docs/screenshots/03-domains.png)

| Key or input | Effect |
| --- | --- |
| Enter | Stage one hostname or a comma-separated line |
| Ctrl+S | Include the current valid entry and save the batch |
| `:save` then Enter | Save if your terminal intercepts Ctrl+S |
| Ctrl+C or `:cancel` then Enter | Discard pending edits before saving |
| `-example.net` then Enter | Stage removal of that entry |
| `:list` then Enter | Cycle through older entries |
| Ctrl+U | Clear the current line |

Use plain ASCII hostnames. OnionPilot normalizes case, removes duplicates and rejects URLs, paths, wildcards and IP addresses. Each `domain:` entry covers the named host and its subdomains. The Tor check stays pinned. The limit is 5,000 distinct entries including the check.

If someone changes the panel while you are editing, reopen Domains and review the current list. If saving fails, check the log before retrying.

### Command line

The menu clears the screen and restores your previous terminal view when you exit. Use `--plain` to disable the alternate screen and colour. Set `NO_COLOR=1` for an uncoloured full-screen menu.

```bash
# Add to the managed list
sudo /usr/bin/python3 -I onionpilot.py install --port 443 --hosts example.org,example.net

# Preview a replacement list before applying it
cp domains.example.txt my-domains.txt
sudo /usr/bin/python3 -I onionpilot.py plan --port 443 --domains my-domains.txt
sudo /usr/bin/python3 -I onionpilot.py install --port 443 --domains my-domains.txt
```

Edit `my-domains.txt` before the preview. A text list replaces the managed set, including when it contains only comments. Use UTF-8, one hostname per line, up to 512 KiB. Lines may contain commas or `#` comments. `--yes` skips the confirmation on named actions. Keep personal lists outside the public repository.

## Verification

**3  Status** checks that the expected Tor process owns the local socket, asks the Tor Project to confirm Tor, and looks up the returned exit in the local Tor GeoIP database. It checks the generated rules, sniffing and Xray listener separately.

![Status shows Tor UP in Singapore and three listed entries on port 443](docs/screenshots/04-status.png)

**Tor UP** means the sampled Tor request passed. An exit may change between connections and location databases can disagree. The check does not establish which exit every application will use.

### Test the client

Keep the client connected through the chosen VLESS profile. Run these two commands in **Windows Command Prompt**. Use a separate terminal from your Ubuntu SSH session.

```bat
curl.exe -4 --http1.1 --max-time 30 https://check.torproject.org/api/ip
curl.exe -4 --http1.1 --max-time 20 https://checkip.amazonaws.com
```

Expect `"IsTor":true` for the first request. The second should show the ordinary VPS address if that hostname is unlisted and no earlier rule changes its path. Compare it privately. The test works without disconnecting your profile. A request from the server shell normally skips the inbound.

### Route Tester

In **Routing → Route Tester**, select the actual VLESS inbound for every row. Use the hostname without a scheme. Route Tester evaluates the rules without sending traffic.

| Destination | Network and port | Expected result on a standard setup |
| --- | --- | --- |
| `check.torproject.org` | TCP 443 | `tor-singapore` |
| `check.torproject.org` | UDP 443 | `blocked` |
| `checkip.amazonaws.com` when unlisted | TCP 443 | Default `direct` if no earlier match |

## Panel settings

Automatic setup already creates the outbound and rules. Use these illustrations to review the result. **Avoid importing a second copy.** For manual setup, use **8  Tor only** on a compatible host and **7  Export JSON** for the three panel snippets. Manual panel changes need their own backup.

### Inbound

Open **Inbounds → Add Inbound** or edit your existing inbound. For a new test profile, enable VLESS, choose an available TCP port such as 443, add a client using the panel-generated UUID and choose RAW/TCP with TLS. Use your own hostname, a certificate valid for it and the matching private key. Save and confirm the client connects before adding routing. Preserve a working profile’s existing transport, certificate and client settings.

In **Sniffing**, enable HTTP, TLS, QUIC and Route Only. Leave Metadata Only off. Record the actual Xray tag. An example tag is `in-443-tcp`. The visible remark can differ from the tag.

![3X-UI field guide for VLESS, TLS and route-only sniffing](docs/screenshots/06-inbound.png)

[sniffing.json](examples/sniffing.json) contains only the sniffing object. It belongs under `sniffing` on the chosen inbound. It contains no users, UUIDs or key material.

### Outbound

Open **Outbounds → Add → JSON** and paste the single object from [outbound.json](examples/outbound.json). Keep `direct` first. If using the form, enter `127.0.0.1` in **Address**. Leave **Send Through** blank.

![SOCKS outbound field guide with loopback address and port 9050](docs/screenshots/07-outbound.png)

### Routing rules

Open **Routing → Routing Rules**. Append the two objects in [rules.json](examples/rules.json) once. Keep the existing API, private network and other policy rules in place. If an import would replace the entire table, enter each rule manually instead. Check both inbound tags and both domain lists before saving. Leave unrelated filters blank.

![3X-UI routing field guide for listed TCP and UDP 443 traffic](docs/screenshots/08-rules.png)

TCP uses `tor-singapore`. Blocking matched UDP on destination port 443 lets compatible browsers retry over TCP. Other UDP ports are unaffected by these two rules. An earlier matching rule takes priority. Save and apply the panel changes, reconnect if required, then run [Verification](#verification).

### Export files

Run without sudo in a new working directory. Replace the example tag with your actual inbound tag.

```bash
/usr/bin/python3 -I onionpilot.py export --tag in-443-tcp --output panel-export
/usr/bin/python3 -I onionpilot.py outbound
```

Export creates `sniffing.json`, `outbound.json` and `rules.json`. It refuses to overwrite an existing directory. The second command prints only the outbound JSON. Export starts a fresh list and accepts `--hosts` or `--domains`. It does not copy private panel data.

## Existing installations

For a working manual setup, run `audit`, `plan` and `check` first. The check contacts the Tor Project through the configured local Tor service.

```bash
sudo /usr/bin/python3 -I onionpilot.py check --port 443
```

Install can recognize an existing manual `tor-singapore` pair and will display a confirmation before taking over its management. The pair must be enabled, plain, untagged by rule name, and have identical lists including `domain:check.torproject.org`. Global rules are eligible only if the panel has one user inbound. Adoption preserves the entries and limits both rules to that inbound. The separate CLI action is `adopt --port 443`.

If rules are disabled, duplicated, customized or ambiguous, keep the current configuration and inspect it manually. Do not delete working rules just to make detection pass. An existing OnionPilot list with both managed tags is preserved by Install.

## Recovery

**4  View log** displays recent activity in UTC. Press `P` and Enter for older pages. The log captures counts, stages, errors and recovery locations. It omits entered domain lists, credentials, raw command output and detected exit addresses.

![Example private activity log with a redacted recovery path](docs/screenshots/05-log.png)

**6  Roll back** restores the last applied or interrupted change after confirmation. It checks the recorded fields for later edits before writing. Installed packages remain. Manual imports require your own panel backup.

```bash
sudo /usr/bin/python3 -I onionpilot.py logs
sudo /usr/bin/python3 -I onionpilot.py rollback
```

The script holds an exclusive lock while changing settings. It updates the Xray template and the selected inbound’s sniffing field inside a SQLite transaction while the panel is stopped. A failed verification triggers a recovery attempt. Interrupted operations can leave a pending journal.

Keep `/var/lib/onionpilot/` private. Recovery folders can contain full panel databases, credentials and domain lists. The activity log rotates after about 128 KiB. Recovery folders remain until you remove them, so monitor free disk space.

| Symptom | What to check |
| --- | --- |
| No local VLESS port | Confirm the correct machine, enabled inbound, actual port and local node. Run Audit. |
| Port 9050 already occupied | Inspect `sudo ss -ltnp 'sport = :9050'`. Never expose it publicly. |
| SG could not be confirmed | Check the clock, package availability and `sudo journalctl -u tor@default -n 25 --no-pager`. |
| Server status passes but the client shows direct | Select the correct inbound in Route Tester. Check earlier rules, host visibility and whether the client carries the request. |
| Panel failed to restart | Check `sudo journalctl -u x-ui -n 25 --no-pager`. Use the independent console and review the latest recovery folder. |
| Ctrl+S has no effect | In the editor type `:save` on its own line. If the terminal itself paused output, Ctrl+Q may resume it. |

## Scope and responsible use

Tor runs locally with `ClientOnly 1`, `SocksPort 127.0.0.1:9050` and `ExitNodes {sg}`. Local processes may use that listener. Clients can share Tor circuits. Use HTTPS and explain to users that hostname detection operates on the selected inbound.

Some traffic lacks a visible hostname. Encrypted handshakes, other hostnames used by a page and existing rules can change the outcome. This configuration cannot guarantee anonymity, location, access, playback quality or isolation between clients. Follow applicable laws, provider terms and site requirements, including any required age checks.

No project license has been granted. See [GitHub’s licensing guidance](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/licensing-a-repository). Third-party projects retain their respective licenses.

Created by **MARII**. Independent of [3X-UI](https://github.com/MHSanaei/3x-ui), [Xray-core](https://github.com/XTLS/Xray-core) and [The Tor Project](https://www.torproject.org/). See [Xray routing](https://xtls.github.io/en/config/routing), [inbound options](https://xtls.github.io/en/config/inbound.html) and [Tor client configuration](https://manpages.debian.org/trixie/tor/tor.1.en.html).

<details>
<summary>OnionPilot terminal banner in plain text</summary>

```text
   .aMMMb  dMMMMb  dMP .aMMMb  dMMMMb
  dMP"dMP dAP dMP amr dMP"dMP dMP dMP
 dMP dMP dAP dMP dMP dMP dMP dMP dMP
dMP.aMP dAP dMP dMP dMP.aMP dMP dMP
VMMMP" dMP dMP dMP  VMMMP" dMP dMP

        dMMMMb  dMP dMP    .aMMMb dMMMMMMP
       dMP.dMP amr dMP    dMP"dMP   dMP
      dMMMMP" dMP dMP    dMP dMP   dMP
     dMP     dMP dMP    dMP.aMP   dMP
    dMP     dMP dMMMMMP VMMMP"   dMP    Created By : MARII
```

</details>
