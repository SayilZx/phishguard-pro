# Running Tabbas on a server

This page takes you from nothing to a running site, one small step at a time. You need a Mac, a domain name, and an afternoon. You do not need to know anything about servers.

Each step says what to type, what you should see, and what to do if you see something else. Lines in grey boxes are typed into **Terminal** on your Mac (press Cmd+Space, type `Terminal`, press Return). Press Return after each line.

Two places matter, and it helps to know which one you are in:

- **On your Mac** the line in Terminal begins with the name of your Mac.
- **On the server** it begins with something like `ubuntu@tabbas:~$`. You get there with `ssh tabbas` and leave with `exit`.

In all examples, replace `tabbas.example.com` with your own name and `203.0.113.5` with the address of your server.

## Table of Contents

1. [What you get](#1-what-you-get)
2. [What costs money](#2-what-costs-money)
3. [Before you start: two keys on your Mac](#3-before-you-start-two-keys-on-your-mac)
4. [Creating the server](#4-creating-the-server)
5. [Opening the doors for the web](#5-opening-the-doors-for-the-web)
6. [The name of your site](#6-the-name-of-your-site)
7. [Setting up the server](#7-setting-up-the-server)
8. [Email](#8-email)
9. [Models and the first version](#9-models-and-the-first-version)
10. [The admin site](#10-the-admin-site)
11. [Inviting people](#11-inviting-people)
12. [Backups](#12-backups)
13. [Being told about problems](#13-being-told-about-problems)
14. [Updates, and going back](#14-updates-and-going-back)
15. [Moving to a new server, or after a disaster](#15-moving-to-a-new-server-or-after-a-disaster)
16. [When Oracle calls the server idle](#16-when-oracle-calls-the-server-idle)
17. [Other hosts](#17-other-hosts)
18. [If something goes wrong](#18-if-something-goes-wrong)
19. [How it is built](#19-how-it-is-built)
20. [What was tested, and what was not](#20-what-was-tested-and-what-was-not)

---

## 1. What you get

- The public site on `https://tabbas.example.com`, with a certificate that renews itself.
- The admin site, which nobody can reach from the internet. You open it through your SSH connection.
- An encrypted backup every night, which only you can open.
- Security updates that install themselves. If they need a restart, it happens at 04:30 by the clock of the server, two hours after the backup.
- A message to you when something is wrong.

It all runs on one small server. If that server is down, the site is down.

## 2. What costs money

| What | Cost |
|---|---|
| Server at Oracle | Nothing, as long as you stay inside "Always Free". For the ARM servers (A1) that is 2 OCPUs and 12 GB of memory in total. This guide uses 1 OCPU and 6 GB. |
| Domain name | A yearly price, from the company where you buy it. |
| Email | Many providers have a free amount for each day or month. Look at their price page. |
| Backblaze B2, a second place for backups | Optional. Your backups are small, but look at their price page. |
| healthchecks.io | Optional. There is a free plan. |
| Certificate (Let's Encrypt) | Nothing. |

Oracle asks for a credit card when you sign up. If you change the account to "Pay As You Go", you pay for everything above the free amount, so set a budget alert there first. Prices and limits change: check them before you rely on them.

## 3. Before you start: two keys on your Mac

You make two pairs of keys. In each pair, the **public** half may go anywhere. The **private** half stays with you.

**3.1 The key for logging in to the server**

```
ssh-keygen -t ed25519 -f ~/.ssh/tabbas
```

It asks for a passphrase. Choose one and save it in your password manager. You should see `Your public key has been saved in ...`.

If it says `already exists. Overwrite (y/n)?`, type `n`. You have this key already.

**3.2 The key for your backups**

You need the program `age` on your Mac. If you use Homebrew, type:

```
brew install age
```

If Terminal answers `command not found: brew`, you do not have Homebrew. Either install it first, as its page brew.sh shows, or get `age` alone:

1. Open the page `github.com/FiloSottile/age/releases` and look at the newest version.
2. Download the file for your Mac: `darwin-arm64` for a Mac with an Apple chip (M1 and later), `darwin-amd64` for an older one with an Intel chip.
3. Open the file with a double click. You get a folder `age`. Then type:

   ```
   sudo mkdir -p /usr/local/bin
   sudo cp ~/Downloads/age/age ~/Downloads/age/age-keygen /usr/local/bin/
   ```

   If macOS refuses to run it later, open System Settings, then Privacy & Security, and allow it there.

Check it with `age --version`. You should see a number.

Then go to the folder of the project and make the key:

```
cd ~/Documents/phishguard-pro
deploy/mac/make-backup-key.sh
```

You should see where your private key is, and a line that begins with `age1`. That line is your public key. You need it in step 7.

> **Do this now:** open the file `~/.config/tabbas/backup-key.txt` and copy everything in it into your password manager. Without this key, nobody can open your backups, not even you. It must never go to the server.

If it says `there is a key already`, all is well. Show its public half with `age-keygen -y ~/.config/tabbas/backup-key.txt`.

## 4. Creating the server

This is for Oracle. For AWS or another company, read section 17 first and come back to section 6. The names of buttons can change.

1. Sign in at cloud.oracle.com. Choose your home region with care when you sign up: free servers exist only there, and you cannot change it later.
2. Open the menu, then **Compute**, then **Instances**, then **Create instance**.
3. Name: `tabbas`.
4. **Image**: change it to **Canonical Ubuntu 24.04**. Take the ordinary one, not "Minimal". For the ARM server it says `aarch64`.
5. **Shape**: choose **Ampere**, then **VM.Standard.A1.Flex**, with **1 OCPU** and **6 GB** of memory. It should say "Always Free-eligible".
6. **Networking**: create a new network if you have none. Make sure that it assigns a **public IPv4 address**.
7. **SSH keys**: choose "Paste public keys". On your Mac, type this and paste what you see:

   ```
   cat ~/.ssh/tabbas.pub
   ```

8. **Boot volume**: leave it as it is (about 47 GB).
9. Press **Create**, and wait until it says "Running". Write down the **public IP address**.

**If it says "Out of capacity":** there is no free ARM server at the moment. Try another availability domain on the same page, or try again later, for example early in the morning. It can take days. If you do not want to wait, use another host (section 17).

**Now tell your Mac about the server.** Open the settings file for SSH:

```
nano ~/.ssh/config
```

Add these lines at the end, with your address. Then press Ctrl+O, Return, Ctrl+X.

```
Host tabbas
    HostName 203.0.113.5
    User ubuntu
    IdentityFile ~/.ssh/tabbas
```

From now on the name `tabbas` is enough. Try it:

```
ssh tabbas
```

The first time it asks `Are you sure you want to continue connecting?`. Type `yes`. You should see `ubuntu@tabbas:~$`. Type `exit` to leave.

| You see | What to do |
|---|---|
| `Permission denied (publickey)` | The key does not fit. Did you paste the text of `tabbas.pub` in step 7? |
| `Connection timed out` | Is the address right, and does the instance say "Running"? |

## 5. Opening the doors for the web

Oracle has a firewall of its own in front of the server. Only SSH is open at first.

1. In the Oracle console, open your instance and click the name of its **subnet**.
2. Open its **security list** (usually "Default Security List for ...").
3. Press **Add Ingress Rules** and add this rule twice, once with port `80` and once with port `443`:
   - Source type: `CIDR`
   - Source CIDR: `0.0.0.0/0`
   - IP protocol: `TCP`
   - Destination port range: `80` (the second time `443`)

Leave the rule for port 22 as it is. Do not open any other port.

## 6. The name of your site

At the company where you have your domain, add a DNS record:

- Type: `A`
- Name: `tabbas` (for `tabbas.example.com`)
- Value: the public IP address of your server

If your server also has an IPv6 address, you can add a record of type `AAAA` with it. If not, there must be no `AAAA` record.

Wait some minutes, then check on your Mac:

```
dig +short tabbas.example.com
```

You should see the address of your server. If you see nothing, wait longer; it can take some hours. **Do not go on before this is right**, because the certificate depends on it.

If you change this record later, tell the server to ask for its certificate again at once: `sudo systemctl restart caddy`. Otherwise it can wait for hours before the next try.

## 7. Setting up the server

**7.1 Copy the scripts.** On your Mac, in the folder of the project:

```
deploy/mac/send-setup.sh tabbas
```

You should see `Copied.`

**7.2 Make your settings file.**

```
ssh tabbas
sudo bash tabbas-setup/deploy/setup.sh
```

You should see `Your settings file is ready. Fill it in now`. Open it:

```
sudo nano /etc/tabbas/server.conf
```

Fill in `DOMAIN`, `CONTACT_EMAIL`, all lines about email (the setup refuses the ones with `example.com`), and `BACKUP_PUBLIC_KEY` (the line with `age1` from step 3.2). Each setting has an explanation above it. If you have no email provider yet, read section 8 first. No password goes into this file.

Press Ctrl+O, Return, Ctrl+X.

**7.3 Run the setup.** This takes about 10 minutes the first time:

```
sudo bash tabbas-setup/deploy/setup.sh
```

It says what it is doing, and at the end `Done.` If it says `Stopped:`, read the line. It says what is wrong. Put it right and run the same line again: it is safe to run as often as you like.

**7.4 Prove that you can still get in.** The setup makes SSH and the firewall stricter. If that locked you out, everything would go back by itself after 10 minutes. To keep the new settings, show that you can still connect:

1. Leave the window open.
2. Open a **second** Terminal window (Cmd+N) and type `ssh tabbas`.
3. In this second window, type:

```
sudo tabbas keep-ssh
sudo tabbas keep-firewall
```

You should see `Kept.` twice.

| You see | What to do |
|---|---|
| `this connection is older than the change` | You are in the first window. Use a new one. |
| You cannot connect in the second window | Do nothing for 10 minutes. The old settings come back. Then write down what the setup said, before you try again. |
| `the server was restarted before you confirmed` | The new firewall rules were gone after the restart, and nothing is lost. Run `sudo tabbas setup`, then `sudo tabbas keep-firewall` from a new window. |
| `There is nothing to confirm` | The 10 minutes are over. Run `sudo tabbas setup` and be quicker. |

From now on `sudo tabbas help` shows everything the server can do for you.

## 8. Email

Tabbas sends emails to confirm an address and to reset a password. A server cannot simply send them itself, because most mailboxes would refuse them. You need an email provider that lets you send through its mail server ("SMTP").

1. Sign up with a provider and tell it your domain. It will ask you to add some DNS records (`SPF`, `DKIM`, and often `DMARC`). Add them where you added the `A` record. Without them your emails land in the spam folder.
2. The provider shows you a server name, a port, a user name and a password. Use port **587** or **465**. Oracle and AWS block port 25.
3. Put the first three into the settings, if they are not there yet:

```
sudo tabbas settings
```

   Port 587 goes with `SMTP_SECURITY=starttls`, port 465 with `SMTP_SECURITY=tls`.

4. Enter the password. You see nothing while you type or paste. That is on purpose.

```
sudo tabbas email-password
```

5. Send yourself an email:

```
sudo tabbas test-email
```

You should see `Sent.`, and the email arrives at your `CONTACT_EMAIL`.

| You see | What to do |
|---|---|
| `refused the user name or the password` | Enter the password again. Some providers want a special "app password". |
| `could not be sent: TimeoutError` | The port or the server name is wrong. |
| `Sent.`, but nothing arrives | Look into the spam folder, then check the DNS records at your provider. |

## 9. Models and the first version

The files that judge links are not part of the project on GitHub. They are on your Mac, and you copy them once. On your Mac, in the folder of the project:

```
deploy/mac/send-models.sh tabbas
```

It checks the five files, copies them, and checks them again on the server. You should see `The 5 model files are on the server.` If the connection breaks, run it again.

Now the app itself:

```
deploy/mac/release.sh tabbas
```

This takes several minutes the first time. At the end you should see `Done. The version ... is in use.` Open `https://tabbas.example.com` in your browser.

| You see | What to do |
|---|---|
| `there are changes that are not committed` | Only a committed state can go to the server. See `git status`. |
| `there is no backup key yet` | Fill in `BACKUP_PUBLIC_KEY` with `sudo tabbas settings` on the server. |
| `the packages could not be downloaded` | The connection of the server was bad. Run it again; it goes on where it stopped. |
| `the model files ... are damaged or do not fit` | Run `send-models.sh` again, then `release.sh`. |
| The browser says the connection is not private | The certificate is not there yet. Check sections 5 and 6, then type `sudo systemctl restart caddy`, wait a minute, and look at `sudo tabbas logs caddy`. |

## 10. The admin site

The admin site is not on the internet. It answers only to the server itself. You reach it through a tunnel in your SSH connection.

**10.1 Make yourself an admin.** On the server. Have an authenticator app ready on your phone.

```
sudo tabbas admin create
```

It asks for a name, a password of at least 16 characters and a reason, shows a QR code for your phone, and asks for a code from the app. At the end it shows 10 recovery codes. Keep them in your password manager.

Everybody who can log in to the server could open the sign-in page of the admin site there. That is only you, and the page still asks for a password and a code.

**10.2 Trust the certificate, once a year.** The admin site has a certificate that your own server made. It is good for the name `tabbas-admin.localhost` and for nothing else. On your Mac:

```
ssh tabbas sudo tabbas admin-certificate > ~/Downloads/tabbas-admin.pem
security add-trusted-cert -r trustRoot -p ssl -k ~/Library/Keychains/login.keychain-db ~/Downloads/tabbas-admin.pem
```

Your Mac asks for your password. Firefox keeps its own list: there, open the site and accept the certificate once.

**10.3 Open it.** On your Mac:

```
ssh -N -L 8443:127.0.0.1:8443 tabbas
```

This line seems to hang. That is right: the tunnel is open as long as it runs. Now open this address in your browser:

```
https://tabbas-admin.localhost:8443
```

Sign in with your name, your password and a code from your phone. When you are done, press Ctrl+C in Terminal to close the tunnel.

| You see | What to do |
|---|---|
| `Address already in use` | The tunnel is open in another window already. |
| The page cannot be opened | Is the line with `ssh -N` still running? Is the address exactly the one above, with `https` and `:8443`? |
| Your Mac does not know the name | Add it once: `echo "127.0.0.1 tabbas-admin.localhost" \| sudo tee -a /etc/hosts` |
| A warning about the certificate | Do 10.2 again, then restart the browser. |

If you lose your phone: `sudo tabbas admin reset-phone`. If you forget the password: `sudo tabbas admin reset-password`.

After a year `sudo tabbas status` tells you to make a new certificate: `sudo tabbas new-admin-certificate`, then 10.2 again.

## 11. Inviting people

With `SIGN_UP=invite`, only people with an invitation can make an account.

1. Open the admin site and go to **Invitations**.
2. Write a reason (no names or addresses, because the log keeps it for good), enter a fresh code, and make the invitation.
3. The link is shown **once**. Copy it and send it to the person yourself. It works for one account.

To let everybody sign up, change `SIGN_UP` with `sudo tabbas settings`. Do that only when you have time to look after the site.

## 12. Backups

**What happens by itself.** Every night at 02:30 by the clock of the server, and before every new version, the server copies the database, encrypts it with your public key and keeps it. The server can lock the backups and cannot open them.

**14 days.** The privacy page tells people that backups and logs are deleted after 14 days, so the scripts do that, on the server and in the folder on your Mac. There are three exceptions, and the privacy page names them:

- The newest backup always stays, even if it is older. If backups fail for weeks, you still have the last good one. On your Mac this holds for each server, and also for the newest backup that has accounts in it: after a disaster an empty new server makes empty backups, and they must not push out the real ones. `fetch-backups.sh` names every old copy that it keeps for this reason. When you are sure that you do not need it, put its two files into the Trash.
- The copies on your Mac are only looked at when you run `fetch-backups.sh`. So run it every week.
- After a restore, the database of before stays on the server until you remove it (section 15).

Files with keys are never removed. There is nothing about your visitors in them.

**What you should do.** A backup on the same server does not help if the server is gone. Once a week, on your Mac:

```
deploy/mac/fetch-backups.sh tabbas
```

It copies what is new into `Documents/Tabbas-Backups`. It also copies the secret keys of the server, encrypted with your public key, each time into a new file.

**The one key that you must not lose.** `ADMIN_CODE_KEY` protects the authenticator codes of all admins. Without it no admin can sign in after a move to another server. You never see it. It is inside the file `keys-....tar.age`, and your private backup key opens that file. So these two things together are enough to bring everything back, and you need both:

- the folder `Tabbas-Backups`
- your private backup key, in your password manager

Do not keep them in the same place.

**Test a backup, once a month.** On your Mac:

```
deploy/mac/restore-test.sh tabbas
```

Your Mac opens the newest backup and sends it through SSH. The server reads it into an empty database, compares the rows of every table, checks that the action log is still protected, and removes that database again. Your private key never leaves the Mac. You should see `The backup of ... can be used.` The line `age: warning: ... future quantum computer` is only a note about the kind of key, and nothing is wrong.

**A second place that needs no thinking (optional).** The server can copy each backup to Backblaze B2.

1. At Backblaze, create a **private** bucket. Open its **Lifecycle Settings**, choose your own rule for all files, and enter: hide files after **13** days, delete hidden files after **1** day. Together that is the 14 days of the privacy page. The server itself never deletes anything there.
2. Create an **application key** that is allowed to use only this bucket. Never use the master key. If you can choose the rights, leave out the right to delete files: then nobody who breaks into the server can delete your backups.
3. On the server, set `BACKUP_REMOTE=b2:name-of-your-bucket` with `sudo tabbas settings`.
4. Enter the key. It makes a backup and copies it at once. If you see `could not be copied`, the key or the name of the bucket is wrong. The backup on the server is still good, and new versions can still be installed.

```
sudo tabbas backup-place
```

## 13. Being told about problems

Every 15 minutes the server checks itself. See the result at any time:

```
sudo tabbas status
```

Each line should begin with `ok`. A line with `PROBLEM` says what is wrong. The timer looks again after 30 seconds before it tells anybody, so a restart is no alarm.

To get an email when something is wrong:

1. Sign up at healthchecks.io and add a check. Set **Period** to 15 minutes and **Grace** to 20 minutes.
2. Copy its ping address (`https://hc-ping.com/...`). It is a secret: whoever has it could report that all is well.
3. On the server:

```
sudo tabbas watch-address
```

The service gets the word `ok`, or the names of the checks that failed, such as `disk backup`. If the whole server is down, the messages stop, and it writes to you as well.

| Check | What it means | What to do |
|---|---|---|
| `settings` | There is a mistake in the settings file | `sudo tabbas settings` |
| `disk` | More than 85% is used, or there is no room for more files | `sudo du -xh / --max-depth=2 \| sort -h \| tail` shows what is big |
| `memory` | Less than 8% is free | `sudo tabbas restart`. If it comes back, take a bigger server, and run `sudo tabbas setup` there so that the limit of the public site fits it. |
| `backup` | The newest backup is older than 26 hours | `sudo tabbas logs backup`, then `sudo tabbas backup` |
| `upload` | No copy reached the second place | `sudo tabbas backup` shows why. Is the key still right (`sudo tabbas backup-place`)? |
| `services` | A program is not running | `sudo tabbas logs`, then `sudo tabbas setup` |
| `public-site`, `admin-site` | The site does not answer as it should | `sudo tabbas logs`, then `sudo tabbas restart` |
| `certificate` | The certificate ends soon | `sudo tabbas logs caddy`. Are ports 80 and 443 still open (section 5)? |
| `admin-certificate` | It ends within 30 days | `sudo tabbas new-admin-certificate`, then 10.2 |
| `firewall` | It lets everything in, or 22, 80 or 443 is closed | `sudo tabbas setup`, then `keep-firewall` from a new window |
| `egress` | The sites could connect to places where they have no business | `sudo systemctl reload tabbas-egress` |
| `cert-list` | The copy of the CERT list is 12 hours old, its download is stopped, or a list was refused | `sudo tabbas cert-list status`, or `review` if it says so (below) |
| `crash-dumps` | The memory of a crashed program was saved, perhaps with secrets in it | `sudo tabbas setup`, then remove the files that it names |
| `updates` | Automatic updates have not run for 4 days | `sudo apt update && sudo apt upgrade` shows what is in the way |
| `old-database` | A database that a restore left behind is 14 days old | `sudo tabbas forget-old-database NAME` (section 15) |
| `restart` | Updates have waited for 2 days | `sudo reboot` |

### The warning list of CERT Polska

It is off until you turn it on, and the setup does not touch it. What it is and how it works is in [known_lists.md](known_lists.md), from section 12 on.

| Command | What it does |
|---|---|
| `sudo tabbas cert-list start` | Downloads the list now and then every 5 minutes. Visitors see nothing of it. Look at it for some days first. |
| `sudo tabbas cert-list on` | The public site uses it. Refused if there is no list from the last 24 hours. |
| `sudo tabbas cert-list off` | The public site does not use it any more, and the downloads stop. |
| `sudo tabbas cert-list status` | Is it used, and how old is the copy? |
| `sudo tabbas cert-list review` | Look at a list that was refused because too much changed |
| `sudo tabbas cert-list remove` | Takes away the download, its user, its firewall rules and its copy |

- **One missed download is no problem** and no alert. You are told when the copy is 12 hours old. After 24 hours the site stops using it and says so. Its own check goes on as always.
- **If a list was refused**, too many names are gone or new. Run `review`. It shows numbers and the entries that are held back, and no other name. Type the number of names to use the list, or press Return to leave it. Do it on the same day: healthchecks.io writes once when something begins to be wrong, and not again when a second thing goes wrong meanwhile.
- **Going back** to a version from before the list: the site works without it, and `cert-list` says so as a problem. Take a newer version, or run `cert-list off`.
- **Backups** do not have the list in them, only the numbers of each day. On a new server, run `start` and `on` again.

## 14. Updates, and going back

**Ubuntu, PostgreSQL, Python and Caddy** get their security updates by themselves.

**A new version of Tabbas.** Commit your changes, run the tests, then on your Mac:

```
deploy/mac/release.sh tabbas
```

The server makes a backup, builds the new version next to the old one, checks the model files, updates the tables, and starts the new version where nobody sees it. Only if it works there does it take over. If any step fails, the old version stays in use. During the change the site answers some seconds later than usual.

You may close Terminal or lose the connection once it says `== Backup of the database`: the server goes on alone. See how it went with `sudo tabbas logs release`. If the server itself loses its power, it is put right at the next start: within some minutes the old version or the complete new one is in use.

**Going back.** If the new version works but you do not like it, on the server:

```
sudo tabbas back
```

This takes the version that was in use before this one. It does **not** take back the database: what people saved stays. A second `back` brings you to the newer version again, not to a still older one. For that, use `sudo tabbas versions`, which shows what is there, and `sudo tabbas use NAME`. The server keeps the last 3 that were in use.

**When the scripts for the server changed** (the folder `deploy/`), copy them and run the setup again:

```
deploy/mac/send-setup.sh tabbas
ssh tabbas
sudo bash tabbas-setup/deploy/setup.sh
```

**When the models changed**, run `send-models.sh` first and then `release.sh`. A version always keeps the model files that it came with.

## 15. Moving to a new server, or after a disaster

You need the folder `Tabbas-Backups` and your private backup key on your Mac.

1. If the old server still runs, get the newest state: on it, `sudo tabbas backup`. Then on your Mac `deploy/mac/fetch-backups.sh tabbas`. To lose nothing, stop the old site before that: `sudo systemctl stop tabbas-web tabbas-admin`.
2. Create the new server (sections 4 and 5) and change its address in `~/.ssh/config`. If SSH then warns `REMOTE HOST IDENTIFICATION HAS CHANGED`, that is because it is a new server: `ssh-keygen -R` with the old address removes the old entry.
3. Do section 7. To see your old settings, open the encrypted keys on your Mac (use the name of your newest file):

   ```
   age -d -i ~/.config/tabbas/backup-key.txt ~/Documents/Tabbas-Backups/keys-....tar.age | tar -xO server.conf
   ```

   **Do not run `fetch-backups.sh` for the new server before step 5 is done.** It would bring empty backups and new keys that you do not need. The real ones on your Mac stay in any case, but you would have to tell them apart.

4. Bring the old keys. This only works while the new server is empty. If there are files of more than one server, it shows them with their time and asks you to add the name of the right one. The 8 signs before the date, such as `1a2b3c4d`, say which server a file came from. Backups have the same signs at the end of their name, so take the keys with the signs of your backup:

   ```
   deploy/mac/restore-keys.sh tabbas
   ```

5. Bring the data. Without a name it tells you the newest one. The script says how many accounts are in it. If that is far fewer than you had, it is a backup of the new server: take an older name instead:

   ```
   deploy/mac/restore.sh tabbas NAME-OF-THE-BACKUP
   ```

6. Send the models and the version, as in section 9.
7. Change the DNS record to the new address (section 6). When `dig` shows the new address, type `sudo systemctl restart caddy` on the new server, and it gets its certificate.
8. The new server has a new certificate for the admin site, so do 10.2 again. Your admin name, password and phone work as before.
9. When everything works, make a backup of the new server and fetch it (section 12). Then delete the old server. The last backup of the old one stays on your Mac until you put it into the Trash, so do that when you have looked at the new site for some days.

**The data on a server that still runs is broken.** The same `restore.sh` works there with `--keep-old` at the end. If something goes wrong on the way, the database of before is put back and the sites start again.

Afterwards the database of before is still on the server under another name, with people's data in it. `sudo tabbas status` names it. Look at the site for a day or two. If nothing is missing, remove it. After 14 days you get a message about it.

```
sudo tabbas forget-old-database NAME
```

**A file with secret keys is lost, but the data is there.** The setup then stops and says so. It does not make new keys, because no admin could sign in with them. Run `deploy/mac/restore-keys.sh tabbas` on your Mac. It only brings back what is missing, and keeps what was there as `FILE.before-DATE-TIME` in `/etc/tabbas`. If you have no copy at all: `sudo tabbas new-keys`, and then `sudo tabbas admin reset-phone` for each admin.

## 16. When Oracle calls the server idle

Oracle may take back a free ARM server that it calls idle. That is the case when, over 7 days, all three are true: the CPU was below 20% for 95% of the time, the network was below 20%, and the memory was below 20%.

A small site is quiet, so this can happen to you. Oracle's rules allow it, and this project does not fake any work to get around them.

- **How you notice:** Oracle sends an email to the address of your account, so read that mailbox. If the server is stopped, healthchecks.io writes to you too.
- **What you can do:** start it again in the console, if it is still there. If it is gone, do section 15. With last night's backup and your two keys that is about an hour of work.
- **How to avoid it:** a paid account ("Pay As You Go") or a small paid server elsewhere. As far as we know the idle rule is for free accounts only; check Oracle's page.

This is why you should fetch your backups every week.

## 17. Other hosts

Nothing here depends on Oracle. You need a server with:

- Ubuntu **24.04**, ARM (`aarch64`) or Intel/AMD (`x86_64`)
- 1 core, at least 2 GB of memory and 20 GB of disk. 4 GB is better, above all for more than a few testers: see "How much memory it needs" in section 19
- a public IPv4 address, and ports 80 and 443 open in the host's own firewall, if it has one
- email ports 587 or 465 open to the outside. Some hosts open them only on request.

**If the host only gives you the user `root`,** make a user of your own first. The setup refuses to go on as root, because it turns off logging in as root. On the server:

```
adduser --disabled-password --gecos "" ubuntu
usermod -aG sudo ubuntu
echo "ubuntu ALL=(ALL) NOPASSWD:ALL" > /etc/sudoers.d/ubuntu
chmod 440 /etc/sudoers.d/ubuntu
install -d -m 700 -o ubuntu -g ubuntu /home/ubuntu/.ssh
install -m 600 -o ubuntu -g ubuntu /root/.ssh/authorized_keys /home/ubuntu/.ssh/authorized_keys
```

Then connect as `ubuntu` in a new window **before** you close this one. The third line lets this user use `sudo` without a password. The scripts on your Mac need that, and Oracle's servers have it from the start. It means that your SSH key is the key to everything, so give it a passphrase.

### AWS instead of Oracle

Read on 1 January 2027 from the pages of AWS that are linked here. Nobody has tried this at AWS yet, and the names of buttons can change. What this part does not name is the same as at Oracle, and so are all scripts.

| | At AWS |
|---|---|
| User | `ubuntu`, [as at Oracle](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/managing-users.html) |
| Firewall in front of the server | A "security group". A new one [lets nothing in and everything out](https://docs.aws.amazon.com/vpc/latest/userguide/security-group-rules.html). |
| Address | The ordinary public address [changes when the server is stopped and started](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/using-instance-addressing.html). An "Elastic IP" [stays](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ec2-instance-lifecycle.html). |
| Email | [Port 25 is blocked](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ec2-resource-limits.html). Tabbas uses 587 or 465, which that page does not name. `sudo tabbas test-email` shows whether it works. |
| Disk | It is [deleted together with the server](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configure-root-volume-delete-on-termination.html), unless you change that |
| Idle servers | Section 16 is only about Oracle |

**What it costs.** Nothing here is promised to be free. You pay for the server, for the disk also while the server is stopped, and for the address: [0.005 dollars an hour](https://aws.amazon.com/vpc/pricing/), about 3.60 dollars in 30 days. The t4g servers are made for short bursts of work. If the processor is busy for long, [more is added to the bill](https://aws.amazon.com/ec2/instance-types/t4/), 0.04 dollars an hour for each processor. So make a [budget with an alert](https://docs.aws.amazon.com/cost-management/latest/userguide/budgets-managing-costs.html) first.

**In place of section 4, the server.** In the AWS console, choose a region near your users at the top right, and open **EC2**.

1. Under **Key Pairs**, choose **Import key pair** and paste what `cat ~/.ssh/tabbas.pub` shows on your Mac.
2. Press **Launch instance**. Name: `tabbas`.
3. Image: **Ubuntu Server 24.04 LTS** from Canonical, architecture **64-bit (Arm)**.
4. Type: **t4g.medium** (2 processors, 4 GB). **t4g.small** (2 GB) is enough for about 20 testers, see "How much memory it needs" in section 19.
5. Key pair: the one from step 1.
6. Disk: 20 GB or more. In its details, turn off that it is deleted on termination, and turn on encryption.
7. In the advanced details, set the metadata version to **V2 only**, and leave the IAM role empty. Then the server has no rights in your AWS account that somebody could steal. The firewall of Tabbas also keeps the two sites away from the address where such rights are handed out.
8. Launch it.

**In place of section 5, the doors.** Give the security group of the server three rules for incoming traffic, each from `0.0.0.0/0`: TCP port `22`, `80` and `443`. No other port. Leave the rule for outgoing traffic as it is.

**The fixed address, before section 6.** Under **Elastic IPs**, allocate an address and associate it with the server. Use this one for the DNS record and in `~/.ssh/config`. If you delete the server one day, release the address too, because it [costs money also without a server](https://aws.amazon.com/vpc/pricing/).

Then go on with the end of section 4 ("Now tell your Mac about the server"), and with section 6.

**A bigger disk later.** Make a backup, enlarge the volume in the console, and restart the server. Ubuntu should then use the new room by itself. If `df -h /` does not show it, [these two commands](https://docs.aws.amazon.com/ebs/latest/userguide/recognize-expanded-volume-linux.html) help.

**You cannot log in any more.** AWS has a serial console, but it [is off at first and needs a user with a password](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configure-access-to-serial-console.html), and Tabbas has none. Another way is to [attach the disk to a second server](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/TroubleshootingInstancesConnecting.html) and repair it there. Usually a new server from your backup (section 15) is easier.

**Your AWS account is a key to the server.** Whoever gets into it can reach the disk, and perhaps log in: Ubuntu's image at AWS [comes with EC2 Instance Connect](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ec2-instance-connect-set-up.html), which lets people with the right to do so in with a key of the moment. Protect the account with a second factor.

## 18. If something goes wrong

1. `sudo tabbas status` says which part has a problem.
2. `sudo tabbas logs` shows the last lines of both sites. `logs caddy`, `logs database`, `logs backup` and `logs try` show the others. `logs release` and `logs restore` show the last new version and the last restore. For each check the log has the name of the checked site and the IP address of the visitor. It never has a full link, a message, an email address or a password. Entries are kept for 14 days at most.
3. `sudo tabbas setup` puts right what is not as it should be. If you changed a setting and the sites do not answer with it, `sudo tabbas settings` puts the old settings back by itself. It also works when the settings file has a mistake in it.
4. `sudo tabbas back` takes the version before.
5. `sudo reboot` restarts the server. Everything starts by itself.

**You cannot log in any more:** in the Oracle console, open your instance and look for the "console connection". It works without SSH. For AWS see section 17.

**You think somebody broke in:** stop the sites with `sudo systemctl stop tabbas-web tabbas-admin caddy`, fetch the backups, and set up a new server (section 15) with a new SSH key. Do not bring the old keys: leave out step 4, change the email password at your provider, and make the admins new with `sudo tabbas admin reset-phone` and `reset-password`.

## 19. How it is built

For people who want to know more, or who help you.

- **Caddy** is the only program that listens to the outside. It passes requests on over Unix sockets that only it can open. It replaces every `X-Forwarded-For` that a visitor sends, and keeps no log of requests.
- **Two sites, three users.** `tabbas-web` and `tabbas-admin` run the sites and `tabbas-owner` owns the tables. Nobody can log in as one of them. The services see the system read-only.
- **One process and 16 threads** for the public site, one process and 2 threads for the admin site. One process, because the order of emails is kept inside it and a second one would load the models again. A check mostly waits for the answers of WHOIS and DNS, up to 4 seconds, and a waiting thread needs almost no memory. So the number of threads decides how many checks fit in at the same time. The measurements are below.
- **PostgreSQL** listens to no network and has no passwords. It asks the system who is there. `deploy/sql/grants.sql` lists what each site may do. The public site has no right to any table of the admins. The admin site can add to the action log and not change it, and it cannot read the links, messages or IP addresses of checks.
- **Redis** runs twice, once for each site. It has no network at all and only knows the few commands that counting needs. When it is full it refuses to count, and the site answers `503`.
- **Memory of the public site** has a limit that setup chooses from the memory of the server: 750 MB on a server with 2 GB, 1.5 GB with 4 GB, 2 GB with more. If the site ever takes more, Linux ends it and it starts again, and the database goes on. After a change of the server's size, run `sudo tabbas setup` once.
- **Crashed programs** leave no copy of their memory behind, because the secret keys would be in it.
- **What the sites may connect to** is limited by `deploy/egress.sh`: the public site to DNS, WHOIS and the mail server's port, the admin site to DNS and the mail server's port. The admin site needs email for one thing: telling people that their account was deleted.
- **The download of the CERT list** is a third program with a user of its own, `tabbas-cert`, and only there after `cert-list start`. It may write `/var/lib/tabbas-cert` and connect to https addresses outside, and it reaches neither the database nor Redis nor the keys.
- **Secrets** are in `/etc/tabbas/*.env`, readable by root only. systemd gives them to the services.
- **Python 3.11** comes from the PPA of "deadsnakes" and Caddy from its own package source, each checked by the fingerprint of its key. Nothing else can be installed from these two. The PPA is run by volunteers: you trust them with the Python that runs the app.
- **Whoever has `root` on the server** can do everything, including reading the keys and changing the action log.

**How much it can do.** Measured on the virtual machine from section 20, with invented addresses, 20 people who each send the next check as soon as the last one is answered, and the usual limits for each person switched off. WHOIS and DNS were stand-ins that always answer.

| Threads | WHOIS answers at once | WHOIS takes 1 second |
|---|---|---|
| 4 | 44 checks a second, half of them within 0.45 s | 3.8 checks a second, half of them within 5.2 s |
| 8 | 94 checks a second, half of them within 0.20 s | 7.3 checks a second, half of them within 2.2 s |
| **16** | **198 checks a second, half of them within 0.10 s** | **14.1 checks a second, half of them within 1.1 s** |

With 16 threads and a WHOIS that never answers in time, it was 5 checks a second, half of them within 4.1 seconds and the slowest after 8.2. An account may make 10 checks a minute, so 20 people at their limit are 3.3 checks a second. The public site used about 325 MB, the admin site about 200 MB, and the whole machine about 880 MB of its 6 GB. That machine ran on a fast Mac: the core of a rented server is slower, so expect smaller numbers there where WHOIS answers at once.

**How much memory it needs.** Measured on two virtual machines with 2 cores, an invented CERT list of 129,000 names, and people who each send the next request as soon as the last one is answered. Names were refused at once, so no lookup took time.

| Least memory still free | 2 GB | 4 GB |
|---|---|---|
| 20 people | 1,081 MB | 2,926 MB |
| 20 people, a new list every 10 seconds | 1,001 MB | 2,865 MB |
| 20 people, during a backup | 1,046 MB | 2,905 MB |
| 200 people | 862 MB | 2,734 MB |
| 20 people, during a release | 574 MB | 2,412 MB |

The public site used at most 341 MB and the admin site 180 MB. With 200 people half of the answers took more than 2.5 seconds: the processor is the limit there, not the memory. Then a program took more and more memory, once as part of the public site and once outside of it. Linux ended that program each time, and the database never restarted. Where it was part of the public site, the site started again and the slowest answers took about 8 seconds. Several days of running, slow lookups and a rented server were not measured.

## 20. What was tested, and what was not

All steps on the server were tried on a virtual machine with Ubuntu 24.04 on ARM, 1 core and 6 GB: the setup twice, restarts, releases, a release with a damaged model file, going back, backups, the restore test, moving the data, the alarms, a run of the automatic updates, and the firewall with rules written after those that Oracle publishes. Releases were also cut off in the middle, by killing them, by cutting the SSH connection, and by a restart without warning like a loss of power. Restores were cut off by killing them and by stopping PostgreSQL. The 10 minutes to confirm new settings were shortened to 20 seconds for the test.

The download of the CERT list was tried on a second such machine with 2 cores and 4 GB, with invented names and a stand-in for CERT Polska's server on the machine itself: an update from the version before, the first download, an unchanged list, failed and cut-off downloads, a full folder, a stopped timer, a copy that is too old, a refused list that was left and then accepted, a window closed in the middle of that, a restart, going back a version and forward again, switching it off, and removing it. A program with the limits of the job tried to reach everything that it must not reach, and could not.

For AWS, a third such machine with 2 cores and 4 GB began like a new server there: the user `ubuntu` and no firewall rules. Tried were the setup twice, confirming it from a second connection, the first version, a restart, and a bigger disk, which Ubuntu used by itself. A stand-in for the address where AWS hands out credentials, over IPv4 and IPv6, could not be reached by the two sites or by the user of the download.

If the whole disk is full, PostgreSQL stops and does not start by itself. Make room, then run `sudo systemctl start postgresql@16-main`.

**Not tested:**

- a real server at Oracle, AWS or anywhere else, and the pages of their consoles
- the download of the real CERT Polska list on a server. It was downloaded once, by hand, on a Mac.
- a real certificate from Let's Encrypt. The test machine made its own.
- Intel or AMD servers
- a real email provider, Backblaze B2 and healthchecks.io. Small stand-ins took their place.
- `security add-trusted-cert` and the admin site in a real browser on a Mac
- an automatic restart after updates at 04:30, and the renewal of a certificate
