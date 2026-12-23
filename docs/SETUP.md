# Setup: repeat the investigations

Used here: Ubuntu 24.04 virtual machine, 2 processors, 6 GB memory, about 15 GB free disk, Splunk Enterprise 10.6.1.1.

> BOTS contains traces of real malware. Use a separate virtual machine, and do not open it to the internet.

## 1. Install Splunk
1. Take a snapshot of the virtual machine.
2. Download Splunk Enterprise from [splunk.com](https://www.splunk.com/en_us/download/splunk-enterprise.html) and compare the SHA-512 value with the published one.
3. Install it, start it once and choose your own admin password. Run it as the user `splunk`, not as root.
4. Allow port 8000 only from your lab network. Example: `sudo ufw allow from <your lab network> to any port 8000 proto tcp`

The trial licence lasts 60 days. After that, Splunk Free can still search, but it cannot run alerts on a schedule.

## 2. Add the data
Both sets are already indexed, so they do not use the daily licence volume.

1. Download the *attack only* version of [BOTS v1](https://github.com/splunk/botsv1) and [BOTS v3](https://github.com/splunk/botsv3).
2. Check the files. BOTS v3 has a published MD5 value. None was found for BOTS v1; the file used here has the SHA-256 value
   `a52ec0f10cbd9096cf886a13c1b67abf28756528aeb1689c5b50ff27adfa45e3`
3. Unpack them and copy this repository's app next to them:
```bash
sudo tar -xzf botsv1-attack-only.tgz -C /opt/splunk/etc/apps/
sudo tar -xzf botsv3_data_set.tgz    -C /opt/splunk/etc/apps/
sudo cp -r splunk/soc_casebook       /opt/splunk/etc/apps/
sudo chown -R splunk:splunk /opt/splunk/etc/apps
sudo systemctl restart Splunkd   # or: sudo -u splunk /opt/splunk/bin/splunk restart
```

## 3. What the app does
| File | Purpose |
|---|---|
| `props.conf`, `transforms.conf` | Read the fields of Sysmon events and of the JSON logs, without extra add-ons |
| `savedsearches.conf`, `macros.conf` | The four [alerts](ALERTS.md), installed switched off |
| `user-prefs.conf` | Shows times in UTC |

The settings are in the `default` folder, as usual for a shared app. Your own changes belong in a `local` folder, which Splunk reads first.

## 4. Check the result
Set the time range to **All time**, then run:
```spl
| tstats count dc(sourcetype) as sourcetypes where index=botsv1 OR index=botsv3 by index
```
| Index | Events | Source types |
|---|---|---|
| botsv1 | 955,807 | 22 |
| botsv3 | 1,944,092 | 107 |

Then run the first query of [case 03](../cases/03-password-guessing/CASE.md). It must return two rows, with 412 attempts and 1 attempt.
If the columns are empty, the app is missing or Splunk was not restarted.

## 5. Notes
- **Splunk deletes old data.** The two data sets keep events for about 12 years (`frozenTimePeriodInSecs`), so the 2016 data would disappear in August 2028.
  To use it after that, set a higher value in `indexes.conf` before that date.
- The BOTS pages list many official add-ons. They are not needed for these tickets, but without them some field names differ from other write-ups.
- Not tested: this guide was written from one working installation and has not been repeated on an empty machine.
- Every query in the tickets expects the time range *All time*. Where a shorter time matters, it is written in the query.
- Cases 01 and 11 do not use Splunk.
