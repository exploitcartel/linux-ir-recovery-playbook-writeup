<div align="center">

# 🩹 INCIDENT RESPONSE PLAYBOOK: LINUX RECOVERY

### Containing, eradicating and recovering from a malicious binary that encrypted a web server

![type](https://img.shields.io/badge/type-IR%20playbook-f4a261?style=flat-square&labelColor=1b1b1b)
![os](https://img.shields.io/badge/OS-Ubuntu%20%2B%20Apache-f4a261?style=flat-square&labelColor=1b1b1b)
![malware](https://img.shields.io/badge/malware-XOR%20encryptor%20%2B%207%20persistence-f4a261?style=flat-square&labelColor=1b1b1b)
![analysis](https://img.shields.io/badge/analysis-static%20only-f4a261?style=flat-square&labelColor=1b1b1b)
![flags](https://img.shields.io/badge/flags-6%2F6-f4a261?style=flat-square&labelColor=1b1b1b)

</div>

---

> Nothing is hidden in this playbook. Every credential, every key and every flag found during the exercise is shown in full.

## 1. Situation

The administrator of a small company's website, user `alex`, received a Linux binary named `fixutil` from a colleague whose mail account had been hacked. It was presented as a security fix. After running it:

- every SSH login printed `YOU DIDN'T SAY THE MAGIC WORD!` in a loop and no command could be typed;
- the website showed nonsense, because the web files were encrypted;
- there was no backup.

The task is to repair **all** the damage. A control panel on port 1337 shows a flag each time a part of the malware is removed and the page is refreshed.

| | |
|---|---|
| **Target** | `10.130.164.188` (Ubuntu, Apache `httpd`, web root `/usr/local/apache2/htdocs`) |
| **Analyst machine** | `10.130.114.205` |
| **Control panel** | `http://10.130.164.188:1337` |
| **Provided SSH credentials** | `alex:madeline` |
| **Binary to analyse** | `/home/alex/fixutil` |

## 2. Contents

1. [Final answers](#3-final-answers)
2. [What the malware did](#4-what-the-malware-did)
3. [Playbook overview](#5-playbook-overview)
4. [Phase 1: regain access](#phase-1-regain-access)
5. [Phase 2: understand the malware (static analysis)](#phase-2-understand-the-malware-static-analysis)
6. [Phase 3: gain root](#phase-3-gain-root)
7. [Phase 4: recover the data](#phase-4-recover-the-data)
8. [Phase 5: eradicate persistence](#phase-5-eradicate-persistence)
9. [Phase 6: restore the logging library](#phase-6-restore-the-logging-library)
10. [Final result](#final-result)
11. [Cleaning up my own tooling](#cleaning-up-my-own-tooling)
12. [Indicators of compromise](#indicators-of-compromise)
13. [MITRE ATT&CK mapping](#mitre-attck-mapping)
14. [Lessons learned](#lessons-learned)

## 3. Final answers

| Flag | Value | Unlocked after |
|------|-------|----------------|
| Flag 0 | `THM{d8b5c89061ed767547a782e0f9b0b0fe}` | Removing the loop from `.bashrc` |
| Flag 1 | `THM{4c3e355694574cb182ca3057a685509d}` | Neutralising the cron script and decrypting the web files |
| Flag 2 | `THM{72f8fe5fd968b5817f67acecdc701e52}` | Restoring the original logging library |
| Flag 3 | `THM{70f7de17bb4e08686977a061205f3bf0}` | Removing the cron job, the backdoor user and the SSH key |
| Flag 4 | `THM{b0757f8fb8fe8dac584e80c6ac151d7d}` | Removing the cron job, the backdoor user and the SSH key |
| Flag 5 | `THM{088a36245afc7cb935f19f030c4c28b2}` | Decrypting the web files |

> [!NOTE]
> The control panel only shows a flag after the page is refreshed, so the mapping above says which *group* of actions came before each refresh, not always which single action unlocked which flag. Flags 1 and 5 appeared together after the script change and the file decryption. Flags 3 and 4 appeared together after the three removals in Phase 5, done before refreshing once.

**Other values found during the exercise**

| Item | Value |
|------|-------|
| XOR key used by the malware | `AdsipPewFlfkmll` |
| Backdoor user created by the malware | `security` (UID 0) |
| Backdoor user password hash | `$6$he6jYubzsBX1d7yv$sD49N/rXD5NQT.uoJhF7libv6HLc0/EZOqZjcvbXDoua44ZP3VrUcicSnlmvWwAFTqHflivo5vmYjKR13gZci/` |

## 4. What the malware did

This table is the result of the analysis in the phases below.

| Action of the malware | Where | Effect |
|-----------------------|-------|--------|
| Adds an infinite loop to `.bashrc` | `/home/alex/.bashrc` | Every login floods the terminal and blocks the session |
| Encrypts the web files with XOR | `/usr/local/apache2/htdocs/` | Website unreadable |
| Stores the XOR key | `/opt/.fixutil/backup.txt` | Key kept for the attacker; the directory is root-only |
| Adds an attacker SSH key | `/root/.ssh/authorized_keys` | Remote root login for the attacker |
| Creates a root user named `security` | `/etc/passwd` and `/etc/shadow` | Backdoor account with UID 0 |
| Creates a cron job that runs every minute | `/etc/cron.d/evil` and `/opt/brilliant_script.sh` | Kills every `bash` process, which closes administrator shells |
| Replaces the logging library | `/lib/x86_64-linux-gnu/liblogging.so` | Original kept as `oldliblogging.so` |

## 5. Playbook overview

```mermaid
flowchart TD
    P1["Phase 1<br/>Regain access<br/>bash --noprofile --norc"] --> F0["Flag 0<br/>.bashrc loop removed"]
    P1 --> P2["Phase 2<br/>Static analysis of fixutil<br/>file + strings, never run"]
    P2 --> P3["Phase 3<br/>Root via writable cron script<br/>read the XOR key"]
    P3 --> P4["Phase 4<br/>Decrypt web files<br/>Flags 1, 5"]
    P3 --> P5["Phase 5<br/>Remove cron, backdoor user, SSH key<br/>Flags 3, 4"]
    P3 --> P6["Phase 6<br/>Restore original library<br/>Flag 2"]
```

**Working rules used throughout:** keep an evidence copy of every file before changing it, never execute the malware, and verify each fix before the next one.

---

## Phase 1: regain access

### 1.1 Get a working SSH session

A normal login with `alex:madeline` prints the message in a loop and then closes the connection, so no command can be typed.

![Login flooded by the magic word message](images/02_magic_word_loop.png)

The loop runs from a shell startup file. Asking SSH to start Bash **without reading any startup file** avoids it:

```bash
ssh alex@10.130.164.188 -t "bash --noprofile --norc"
```

Password: `madeline`

Listing the home directory shows `.bashrc` was changed in 2020, while `.profile` and `.bash_logout` are from 2019, and a file named `fixutil` is present. The end of `.bashrc` holds the malicious line:

```bash
while :; do echo "YOU DIDN'T SAY THE MAGIC WORD!"; done &
```

![Login bypass and the end of .bashrc](images/03_login_bypass_and_bashrc.png)

### 1.2 Remove the loop (Flag 0)

An evidence copy is saved, then every line that contains the message is deleted:

```bash
cp ~/.bashrc /tmp/bashrc.evidence
sed -i '/MAGIC WORD/d' ~/.bashrc
```

After that, a normal SSH login works without any option.

![Loop removed and normal login working](images/04_loop_removed_normal_login.png)

Refreshing the control panel shows Flag 0:

```text
THM{d8b5c89061ed767547a782e0f9b0b0fe}
```

![Control panel with Flag 0](images/01_flag0_panel.png)

### 1.3 Find the web server and the encrypted files

`/var/www/html` does not exist. The process list shows an Apache `httpd` started as `httpd -DFOREGROUND`, which is the layout of the official Docker image, so the web root is `/usr/local/apache2/htdocs`. It holds three files: `index.html`, `reallyimportant.txt` and `todo.html`. The `file` command reports all three as plain `data`, so they have no known header and are encrypted.

![Web server discovery](images/05_web_root_discovery.png)

Printing them shows unreadable bytes:

![Encrypted web files](images/06_encrypted_web_files.png)

---

## Phase 2: understand the malware (static analysis)

The binary is copied to the analyst machine and **never executed**:

```bash
scp alex@10.130.164.188:/home/alex/fixutil ~/fixutil
file ~/fixutil
strings -n 6 ~/fixutil | head -n 80
```

The file is a 64-bit ELF binary that is not stripped, so function names are visible.

![fixutil file type](images/07a_fixutil_file_type.png)

The strings reveal everything the malware does, and the screenshot highlights each item:

| String | Meaning |
|--------|---------|
| `XOREncryptWebFiles` | Function that encrypts the web files |
| `/opt/.fixutil/backup.txt` | Where the key is stored |
| `/bin/mv /tmp/logging.so /lib/x86_64-linux-gnu/oldliblogging.so` | Moves a logging library into place under the name `oldliblogging.so` |
| `ssh-rsa AAAAB3...` ending in `root@recovery`, and `/root/.ssh/authorized_keys` | Attacker SSH key planted for root |
| `useradd --non-unique -u 0 -g 0 security` and a `chpasswd -e` line | Creates a UID 0 user with a ready-made password hash |
| `/opt/brilliant_script.sh`, whose body kills every process whose `ps aux` line contains `bash` | Script that closes administrator shells |
| `/etc/cron.d/evil` with `* * * * * root /opt/brilliant_script.sh` | Cron job that runs the script every minute |

![Strings of fixutil](images/07b_fixutil_strings.png)

The cron job also explains why the analyst's shell was sometimes closed during the work.

---

## Phase 3: gain root

The key is in `/opt/.fixutil/`, which only root can open:

![Permissions of /opt](images/08_opt_permissions.png)

Two findings:

1. `/opt/.fixutil` is `drwx------`, owned by root.
2. `/opt/brilliant_script.sh` is `rwxrwxrwx`, so **any user can change it, and root runs it every minute**.

### 3.1 First attempt: crack the hash (not used)

The hash of the `security` user was tried with John the Ripper. It is sha512crypt, which is slow by design, so it was left running and the second finding was used instead.

![John the Ripper attempt](images/09_john_hash_cracking_attempt.png)

### 3.2 Root through the writable cron script

The original script is saved as evidence and replaced with two commands that copy Bash and give the copy the setuid bit. About a minute later cron ran it as root:

```bash
cp /opt/brilliant_script.sh /tmp/brilliant_script.sh.evidence
printf '#!/bin/sh\ncp /bin/bash /tmp/rootsh\nchmod 4755 /tmp/rootsh\n' > /opt/brilliant_script.sh
```

Running the copy with `-p` keeps the effective root user:

```bash
/tmp/rootsh -p
id
```

The output shows `euid=0(root)`. Now the key file is readable:

```bash
cat /opt/.fixutil/backup.txt
AdsipPewFlfkmll
```

![Root through the cron script and the key](images/10_cron_privilege_escalation_and_key.png)

> [!WARNING]
> `/tmp/rootsh` is a setuid root copy of Bash, so it is a backdoor for anyone who finds it. It must be deleted at the end (see [cleaning up](#cleaning-up-my-own-tooling)).

---

## Phase 4: recover the data

### 4.1 Decrypt the web files (Flags 1 and 5)

The malware uses **XOR with a repeating key**. XOR is symmetric, so applying the same key again restores the original. A small Perl script was written and tested on `index.html` first, without changing anything:

~~~bash
cat > /tmp/xor.pl <<'EOF'
my $k = "AdsipPewFlfkmll";
my $f = shift;
open(my $h, "<:raw", $f) or die "cannot open";
local $/;
my $d = <$h>;
close $h;
my $n = length($k);
for (my $i = 0; $i < length($d); $i++) {
    substr($d, $i, 1) = chr(ord(substr($d, $i, 1)) ^ ord(substr($k, $i % $n, 1)));
}
binmode(STDOUT);
print $d;
EOF
~~~

The test on the first file:

```bash
cd /usr/local/apache2/htdocs
perl /tmp/xor.pl index.html | head -n 20
```

The output is readable HTML, so the key and the method are correct.

![XOR decryption test](images/11_xor_decryption_test.png)

Then a copy of the encrypted files is kept as evidence and all three files are decrypted in place. Writing with `cat >` keeps the owner and permissions:

```bash
mkdir -p /tmp/enc_backup && cp -p index.html reallyimportant.txt todo.html /tmp/enc_backup/
for f in index.html reallyimportant.txt todo.html; do perl /tmp/xor.pl /tmp/enc_backup/$f > /tmp/$f.dec && cat /tmp/$f.dec > $f; done
```

The files are readable again. `reallyimportant.txt` says it is really important and `todo.html` has a comment from the administrator about doing the web page.

![Web files restored](images/12_web_files_restored.png)

After a refresh the panel shows Flags 0, 1 and 5:

![Flags after the restore](images/13_flags_after_restore.png)

```text
Flag 1: THM{4c3e355694574cb182ca3057a685509d}
Flag 5: THM{088a36245afc7cb935f19f030c4c28b2}
```

---

## Phase 5: eradicate persistence

### 5.1 Cron job and script (evidence copy first)

```bash
cat /etc/cron.d/evil
cp /etc/cron.d/evil /tmp/evil.cron.evidence
rm /etc/cron.d/evil /opt/brilliant_script.sh
```

![Cron job removed](images/14_cron_job_removed.png)

### 5.2 Backdoor user and SSH key

The `security` user has UID 0, so it is a **second root account**, and the only key in `/root/.ssh/authorized_keys` belongs to the attacker (`root@recovery`). Both are removed after saving copies:

```bash
cp /etc/passwd /tmp/passwd.evidence; cp /etc/shadow /tmp/shadow.evidence
sed -i '/^security:/d' /etc/passwd /etc/shadow
cp /root/.ssh/authorized_keys /tmp/authorized_keys.evidence
rm /root/.ssh/authorized_keys
```

![Backdoor user and SSH key removed](images/15_backdoor_user_and_ssh_key_removed.png)

After the refresh the panel shows Flags 3 and 4 as well:

![Flags after the removals](images/16_flags_after_removals.png)

```text
Flag 3: THM{70f7de17bb4e08686977a061205f3bf0}
Flag 4: THM{b0757f8fb8fe8dac584e80c6ac151d7d}
```

---

## Phase 6: restore the logging library

Two similar files are in `/lib/x86_64-linux-gnu/`:

| File | Size | Notes |
|------|------|-------|
| `liblogging.so` | 23176 bytes | `rwxrwxrwx`; its strings contain `XOREncryptWebFiles`, `backup.txt` and `authorized_keys`, so it **holds the malware code** |
| `oldliblogging.so` | 16048 bytes | Only a function `LogIncorrectAttempt` that writes `Failed password attempt: %s` to `/var/log/recoverysoftadmin.log`, so it is **the original** |

No program in `/etc/pam.d/` and no `ld.so.preload` file references it. The malicious file is kept as evidence, then the original is put back with the right owner and permissions:

```bash
cp /lib/x86_64-linux-gnu/liblogging.so /tmp/liblogging.so.malicious.evidence
mv /lib/x86_64-linux-gnu/oldliblogging.so /lib/x86_64-linux-gnu/liblogging.so
chown root:root /lib/x86_64-linux-gnu/liblogging.so
chmod 755 /lib/x86_64-linux-gnu/liblogging.so
```

![Logging library restored](images/17_logging_library_restored.png)

After the refresh Flag 2 appears:

```text
Flag 2: THM{72f8fe5fd968b5817f67acecdc701e52}
```

---

## Final result

All six flags are shown in the control panel.

![All six flags](images/18_final_all_flags.png)

## Cleaning up my own tooling

During the work two things were created that must not stay on a real server. After the last flag they are deleted from the `rootsh` shell. The evidence copies can be kept or removed:

```bash
rm /tmp/rootsh /tmp/xor.pl
ls -la /tmp
```

## Indicators of compromise

| Type | Value |
|------|-------|
| Malware file | `/home/alex/fixutil` (ELF 64-bit, not stripped, 37344 bytes) |
| Encryption | XOR, key `AdsipPewFlfkmll` |
| Key storage | `/opt/.fixutil/backup.txt` |
| Persistence in shell | `while :; do echo "YOU DIDN'T SAY THE MAGIC WORD!"; done &` in `/home/alex/.bashrc` |
| Persistence by cron | `/etc/cron.d/evil` running `/opt/brilliant_script.sh` every minute |
| Backdoor account | `security` with UID 0 and GID 0 |
| Backdoor key | SSH public key with comment `root@recovery` in `/root/.ssh/authorized_keys` |
| Replaced library | `/lib/x86_64-linux-gnu/liblogging.so` (MD5 `fb8d31283cddf2236a733401b5c32254`) |
| Original library | MD5 `27647cf340c306daa06f7fed354b7459` |
| Log of the original library | `/var/log/recoverysoftadmin.log` |

## MITRE ATT&CK mapping

| Technique | ID | Where |
|-----------|----|-------|
| User Execution: Malicious File | T1204.002 | The administrator ran `fixutil` |
| Event Triggered Execution: Unix Shell Configuration Modification | T1546.004 | Loop added to `.bashrc` |
| Data Encrypted for Impact | T1486 | XOR encryption of the web files |
| Scheduled Task/Job: Cron | T1053.003 | `/etc/cron.d/evil` |
| Create Account: Local Account | T1136.001 | `security` with UID 0 |
| Account Manipulation: SSH Authorized Keys | T1098.004 | Attacker key in `/root/.ssh/authorized_keys` |
| Hijack Execution Flow | T1574 | `liblogging.so` replaced by a malicious copy |
| Process Discovery | T1057 | Script lists `bash` processes and kills them |
| Privilege escalation used by the analyst: Scheduled Task/Job: Cron | T1053.003 | World-writable script run by root's cron |

## Lessons learned

- **Never run a binary received by email**, even from a colleague, without verifying it through a second channel. The sender account was already compromised.
- **A single run of one binary installed seven separate pieces of persistence.** Cleaning only the visible symptom (the web files) would have left the attacker with root access.
- **Static analysis with `file` and `strings` is enough** to list the full behaviour of a simple binary, and it never needs the malware to be started.
- **A world-writable script that root runs from cron is a direct path to root** for any user. Scripts run by privileged jobs must be owned by root and not writable by others.
- **XOR encryption with a key stored on the same machine is not protection.** Anyone who gets root recovers the data.
- **Keep copies of every file before changing it during an incident.** The evidence copies in `/tmp` made the analysis repeatable.
- **Real backups would have made this recovery unnecessary.**

---

<div align="center">

**exploitcartel ⚡ clean the symptom and the attacker stays**

</div>
