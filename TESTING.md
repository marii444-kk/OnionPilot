# Test report

OnionPilot `1.0.0-rc3` · Local release checks

**43 automated tests passed on both Python 3.12.16 and Python 3.13.5.** The combined checks also ran a real Xray process and Tor’s configuration validator. The offline tests use a temporary SQLite database and test fixtures for panel and service responses. The automated suite ran locally. A separate user-run AU check is summarized below.

![Terminal output from the 43 offline tests](docs/screenshots/09-tests.png)

## Coverage

| Check | Result and limits |
| --- | --- |
| Terminal | The test opened a real Linux pseudoterminal. Enter, Ctrl+S with pending input, `:save`, Ctrl+C, `:cancel`, backspace, Ctrl+U, alternate screen and terminal restoration passed. |
| Complete menu sequence | Install, edit two domains, save, check status, view the log, roll back and recheck the original list passed using the offline test fixtures. |
| Database | Real temporary SQLite databases used local and remote rows, including the VLESS tag `in-443-tcp` and null `node_id`. Reinstallation, fresh templates, manual pair adoption, conflict detection, counters and rollback passed. |
| Failure handling | Wrong location, unsafe listener, custom Tor configuration, overlapping rules, disabled manual pair, concurrent edits, restart failure and pending recovery were exercised. |
| Configuration | Tor 0.4.9.15 accepted the generated configuration. Xray 26.11.9 accepted a proposed configuration including the selected VLESS inbound and the standard policy rules. |
| Routing | Xray selected the expected outbound tags for 226 TCP destinations and 226 UDP/443 destinations. Subdomain, unlisted and separate inbound controls passed. The test terminates traffic locally. |
| VLESS/TLS | A real Xray process received VLESS requests inside a verified TLS session using a short-lived local test certificate. The HTTP Host on a listed name and its subdomain selected the Tor tag. An unlisted name selected the direct tag. Both tags used local SOCKS test receivers. |
| Exports and logs | All three public JSON examples match the CLI export. The public list contains only the Tor check. The activity log excludes the test exit address and user list. |

During development one fixed-delay routing test missed a UDP log event. The revised test waits for both decisions before moving to the next domain and fails on missing or incorrect decisions. The complete local suite then passed three consecutive runs. A local loopback origin was also rejected by Xray’s direct outbound protection, so the VLESS test uses two local receivers and leaves the installed configuration unchanged.

## Repeat locally

Run these commands from the extracted repository root on Linux. No sudo, package downloads, public listeners or live Tor connection are required for the test suite. The first command uses the Python standard library only.

```bash
python3 tests/run_all.py
```

To include the local binary checks, supply your own trusted Xray and Tor executables, the Tor GeoIP directory and the `openssl` command. Replace the executable paths as necessary.

```bash
python3 tests/run_all.py --xray /path/to/xray --tor /usr/bin/tor --geoip /usr/share/tor
```

The full runner generates 225 reserved example names and adds the pinned check. It never sends traffic to those names. The scripts use temporary directories and loopback sockets. The GitHub workflow runs the standard-library checks. The optional routing checks require the local binaries.

## Live server checklist

On an AU VPS, the full installer rolled back during a panel restart. The cause of the interruption remains unknown. Tor-only setup with existing panel rules passed Singapore exit verification and separate client checks for Tor and direct traffic. The server reported 226 listed entries. This does not verify every destination. Both the login session and the server itself must be independent of any connection the panel restart could interrupt. Use a disposable native host for the first trial.

1. Record the OS, panel and core versions. Back up the panel through **Backup & Restore** and record the working client profile privately.
2. Run `audit --port 443` and `plan --port 443` with the [setup commands](README.md#setup). If a manual route exists, run `check --port 443` before making changes.
3. Confirm the correct port and rule scope. On a new test panel, run Install and verify that only the pinned entry is present.
4. Check the listener, services and live panel configuration.

```bash
systemctl is-active x-ui tor@default
sudo ss -ltnp 'sport = :9050'
sudo /usr/bin/python3 -I onionpilot.py check --port 443
```

5. Confirm the only TCP listener on port 9050 belongs to Tor on `127.0.0.1`. Keep the port closed to external traffic. Use the [Route Tester](README.md#route-tester) and both client checks.
6. Add two example domains, save once and repeat Install. Verify that there are exactly two managed rules and no duplicate Tor outbound. Check unrelated inbounds and traffic counters.
7. On the disposable server, test reboot persistence, the two client routes and Roll back. Repeat the checks after rollback. Keep any real IPs, UUIDs, screenshots and configuration exports private.

Live service startup, real panel regeneration across versions, exit availability, client playback, load capacity and NetMod throughput remain unverified. Passing offline checks cannot predict streaming performance.
