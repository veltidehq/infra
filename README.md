# Infra

The machine counterpart to Armoury. Armoury shows which shipped software is vulnerable. Infra shows which system packages are vulnerable on the Linux machines below it, and helps a person fix them. A vulnerability counts as fixed only when the old version is no longer in use.

1. **Version 1, machines:** cloud VMs, physical hosts and Kubernetes nodes. An agent reports what is installed and running. A person presses a button to update packages or reboot, and Infra checks the machine after it. Talos machines are view-only.
2. **Version 2, upgrades (committed):** Terraform, Helm charts and Kubernetes clusters, including Talos. Infra opens a PR, and a person merges it.
3. **Later:** certificates, credentials, capacity and drift, and automatic updates.

Container images and application packages belong to Dependencies.

Status: early development. Infra starts and shows its interface with a Light and a Dark theme, one local account can sign in, and a Machine can join with one command. Its Agent then stays connected and reports each hour. Infra shows the system, the kernel, the services and the packages of each Machine. It also gets [the Vulnerability Data](#vulnerability-data) by itself and [compares each package with it](#how-packages-are-matched). The page of a Machine shows [its Findings and its offered updates](#findings-and-updates-of-a-machine), also [what is fixed and confirmed](#fixed-and-confirmed), and the page Findings shows [what to fix first on all Machines](#findings-of-all-machines). A person can [accept a risk](#accepted-risks) until a day. [Home](#home) says on one page if the Machines are safe. The page Machines shows [which ones need a restart or an update](#the-list-of-the-machines). Infra updates nothing yet.

## Start Infra

You need a container engine with Compose, for example Docker. From a checkout of this repository, make [the master key](#the-master-key) one time:

```sh
grep -qs '^INFRA_MASTER_KEY=.' deploy/.env || (
  umask 077
  key="$(openssl rand -base64 32)" &&
    printf '\nINFRA_MASTER_KEY=%s\n' "$key" >> deploy/.env && chmod 600 deploy/.env
)
```

A second run of this command changes nothing, because another key does not fit the same database. When the command writes the key, it also makes the file readable only for you.

Then start Infra:

```sh
docker compose -f deploy/compose.yaml up --build
```

The first build takes several minutes. Then make the password of the local account:

```sh
docker compose -f deploy/compose.yaml exec server /infra-server set-password
```

Open <http://127.0.0.1:8080> and sign in with this password. Only your own machine can open this address.
Safari needs HTTPS, because it does not keep the session cookie from an `http` address.
A browser sends a cookie to each port of an address. So other programs that you open at `127.0.0.1` also get the session cookie of Infra. When you do not trust them, use Infra through a proxy with a name of its own ("Other computers").

- The port 8443 is for Agents, and Compose opens it on each address of the host. See [The Agent port](#the-agent-port).
- Without `INFRA_MASTER_KEY`, each Compose command stops with a message, also `down` and `logs`.
- The database password is `INFRA_DATABASE_PASSWORD`, with the default `infra`. Set it before the first start: PostgreSQL keeps the first password. The port of the database is not published.
- `GET /healthz` answers when the Server runs. `GET /readyz` answers 200 only when the database answers too and this Server has the database lock.
- When the database is not available at the start, the Server stops, its log names the cause, and the container engine starts it again.
- The Server needs 12 GB of disk for [the Vulnerability Data](#vulnerability-data), and gets it from the internet by itself. It also needs [1 GB of memory](#how-packages-are-matched) for Grype.
- Only one Server can use a database. A second one stops, and its log says that another Server holds the database lock.

### The master key

Infra encrypts each secret that it must keep before it goes to the database. Now this is the private key of its certificate authority, which the Server makes at its first start with a master key. The master key is 32 random bytes in base64, and Infra never makes one itself. Give it to the Server in one of two ways, not in both:

- `INFRA_MASTER_KEY` has the key itself. The Compose file uses this one.
- `INFRA_MASTER_KEY_FILE` has the path of a file with the key, for example a secret of Kubernetes.

Without a key, with both settings, or with a key that is not usable, the Server stops, and its log names the setting.

- **Keep a copy of the key, apart from the database** and from its backups. A person who has both can pretend to be this Server.
- **Without this key,** Infra does not start with this database again, and nobody can repair that. With another key it also stops: "the master key does not fit this database". It never replaces its certificate authority, because each Machine trusts only that one.
- **Without the row of the certificate authority** in the table `machines.certificate_authorities`, Infra stops when a Machine joined before, because no Machine would trust a new one. Restore the row from a backup of the database. When no Machine joined yet, the start makes a new authority, and each older proof to join is then useless: withdraw it.
- **An upgrade** from a version without this setting needs the key before the start. An upgrade from a version without the Agent port also opens the port 8443, which must be free: see [The Agent port](#the-agent-port).

### The local account

- `infra-server set-password` makes a random password and shows it one time. Nobody can choose a password. The Server can run during the command, and it must have started one time before.
- To replace a lost password, run the command again. It also ends all sessions.
- A session ends after 12 hours, or when you sign out.
- After three wrong passwords in a row, Infra refuses the next attempt for 1 second, and this time doubles after each further one. After ten, it is 15 minutes.
- **A blocked account:** the limit is for the account, not for each computer. So a person who can open the address can block new sign-ins for everybody. Open sessions continue. The command removes the block, but it ends the sessions too, and it does not help while the attempts continue. Then limit who can open the address, for example in the proxy or the firewall.

### Joining

A new Machine needs a proof to join, with an end date of at most 365 days from now. An Administrator adds a Machine on the page Machines, in two steps:

1. **Install the Agent package.** There is no package source yet, so build the packages from a checkout of this repository, with [mise](https://mise.jdx.dev): `mise install`, then `mise run package:agent`. This makes one `deb` and one `rpm` in `target/packages/`, for the architecture of your computer. They have no signature. Copy one to the Machine, and install it with `sudo dpkg --install infra-agent_*.deb` or `sudo rpm --install infra-agent-*.rpm`.
2. **Run the command.** The page creates a proof and shows the whole command one time:

   ```sh
   echo '<proof>' | sudo infra-agent join infra.example:8443
   ```

The proof goes through the standard input, because `sudo` writes the arguments of a command to the system log and each user of the Machine can see them. Your shell possibly keeps the command in its history: remove it there, or withdraw the proof when all Machines joined.

- **The Agent checks the Server first.** The proof has the fingerprint of the certificate authority of Infra. The Agent sends nothing to another Server: "This is not the Server that made the proof."
- **The private key stays on the Machine.** The Agent saves it with its certificate in `/var/lib/infra-agent/identity.json`, which only root can read. The certificate ends after 90 days, and the Agent renews it by itself: see [The Agent on a Machine](#the-agent-on-a-machine).
- **The name of a Machine** is its host name: 1 to 64 letters, digits, `.`, `-` or `_`.
- **What a join sends:** the proof, a certificate request with the public key, the host name, and the hardware ID of the Machine, which is the UUID in its firmware (`/sys/class/dmi/id/product_uuid`). The hardware ID is in the database, and no page, API answer or log has it.
- **Each join makes a new Machine,** also with the same name, address or key, and changes no other one. When Infra has a Machine with the same hardware ID already, it asks a person: see [A Machine that was installed again](#a-machine-that-was-installed-again).
- **To join again,** stop the Agent first with `sudo systemctl stop infra-agent`. Then delete `/var/lib/infra-agent/identity.json` on the Machine and run a new command. The old row stays in the list until somebody answers that the new Machine is the old one, or removes it. The removal of the package does not delete this file.
- **Before you make an image of a Machine,** stop the Agent and delete the whole folder `/var/lib/infra-agent`, because an editor can leave a copy of the file there. Else each copy has the same private key and is the same Machine for Infra, which stops with [a conflict](#two-agents-with-one-identity). Each copy then needs its own join.
- **"Infra possibly added this Machine"** means that the answer was lost after the request. Look at the page Machines before you try again.
- **After the join, the Agent runs.** The command starts the service `infra-agent`, now and at each start of the Machine. When this fails, the Machine joined all the same, and the message has the command that starts the service.

About the proofs, which are also in Settings, Joining:

- **Infra shows a proof one time.** The database keeps only a hash of it, so nobody can show it again. When you lose it, withdraw it and create a new one.
- **A proof works for several Machines** until its end date. The list shows how many Machines used it.
- **Withdraw** ends a proof at once. Machines that joined with it stay.
- To create or withdraw a proof, you need a sign-in from the last 15 minutes. The page asks for the password again.
- The list shows an ended proof for 30 days. Its row stays in the database.

### The Agent on a Machine

The Agent is the systemd service `infra-agent`. It connects to Infra and asks for work, again and again. In this version the only work is [a report](#what-a-report-has), so the Agent changes nothing on the Machine outside its folder `/var/lib/infra-agent`. It opens no port, and it uses no HTTP proxy.

- **Look at it:** `systemctl status infra-agent`, and its log with `journalctl -u infra-agent`. The log has a line when the connection works, one when Infra has the first report, and one when one of them fails or fails for another reason. It has no line for each try or each report.
- **Stop and start it:** `sudo systemctl stop infra-agent` and `sudo systemctl enable --now infra-agent`. The service starts only when the Machine joined.
- **After an upgrade** of the package, a service that runs starts again with the new program. An upgrade from a version without the service does not start it: run `sudo systemctl enable --now infra-agent` one time.
- **After a removal and a new installation,** the Machine still has its identity, so it needs no new join. Run the same command. The removal stops and disables the service. No removal deletes the private key, also not `dpkg --purge`: to remove the Agent for good, delete the folder `/var/lib/infra-agent` after it.
- **When Infra is away,** the Machine works normally, and the Agent tries again. It waits longer after each failure, up to 5 minutes. So after a long stop of Infra, an Agent can need 5 minutes to come back. `sudo systemctl restart infra-agent` tries at once.
- **"Infra does not know the identity of this Agent"** comes, for example, after somebody restored the database of Infra from a backup that is older than the join. The Machine must then join again: see [Joining](#joining).
- **"Somebody revoked this Agent in Infra"** means that a person revoked it or removed its Machine. The Agent writes this to its log, but not again for each try. It goes on asking, at most every 5 minutes, and Infra refuses each request. Stop it, or join the Machine again: see [The end of a Machine](#the-end-of-a-machine).
- **"Two Agents use this identity"** means that Infra found a second Agent with the same `identity.json`, for example on a copy of this Machine. Infra refuses each request of both, and both must join again: see [Two Agents with one identity](#two-agents-with-one-identity).
- **"Infra has a newer session with the identity of this Agent"** means that another Agent with the same `identity.json` started after this one. When this Agent goes on, Infra finds a conflict after a minute.
- **The certificate** ends after 90 days. When less than 30 days remain by the clock of Infra, the Agent gets a new one for the same key. An Agent that was off for longer renews it at its next start: a certificate that ended opens only the renewal. So who has a copy of `identity.json` is this Machine for Infra until somebody [revokes the Agent](#the-end-of-a-machine). Keep the file out of backups that other people can read.
- **Without systemd,** for example in a container, `join` starts nothing. Run `infra-agent run` as root. Only one Agent can run on a Machine. As the first process of a container it does not see a stop signal, so start such a container with `--init`.

### A Machine that was installed again

Install the package on the Machine, and run a new command as in [Joining](#joining). When Infra has a Machine with the same hardware ID, the new one is in the group To check, and its page asks, for example, "Is this the new web-09?". A person who can manage Machines answers there. Nobody has to do something on the Machine after that.

- **Yes, continue its record:** the old record keeps its ID, the date of its join and its History. It gets the new Agent, the last report and the host name of the new Machine. The old Agent is revoked at once and for good, and the extra record ends. The [accepted risks](#accepted-risks) of both end. There is no way back.
- **No, it is a new Machine:** both stay, and Infra does not ask again about this one.
- **Until somebody answers,** the new Agent reports as each other one, and the old Machine and its Agent work as before. The question goes away when somebody removes the old Machine or revokes the new Agent, and when two Agents use the new identity.
- **Answer Yes only when somebody installed or joined the Machine again.** The hardware ID comes from the Machine, so it proves nothing: a person with a proof to join can send the ID of another Machine. A Machine that still runs with the old Agent loses its access.
- **When several Machines have the ID,** Infra asks about one of them: first one [in a conflict](#two-agents-with-one-identity), then one with the same name, then the one that joined last.
- **When Infra does not ask:** a container (also LXC) and a Machine without systemd send no hardware ID, because a container would have the one of its host. Some hardware has none in its firmware, for example some ARM64 boards, or has a placeholder of its manufacturer. A new virtual machine in the place of an old one has another ID. A Machine that joined with an Agent from before this version has none in the database. Two joins at the same moment cause no question either, and neither does a join at the moment when somebody answers Yes about the same hardware. Then the new Machine is a new record, and you can [remove the old one](#the-end-of-a-machine).
- **The Agent keeps the ID of its join** after Yes, in `identity.json` and in its log. The page and the log of Infra have the ID of the old record.
- **After a restore of the database** from a backup that is older than Yes, the question is open again, and the old Agent has its access again. Answer again. When the backup is also older than the join, the new Agent must join again.
- **Copies of a virtual machine that keep its hardware ID** cause a question for each copy that joins. The answer for a copy is No.
- **A container with systemd** can cause a question about its host when its engine leaves no mark in it, for example containerd. The answer is No.

### The end of a Machine

The page of a Machine has the menu "More" for people who can manage Machines. Both actions ask for a confirmation, are for good and have an entry in the History.

- **Revoke the Agent** ends the access of the Agent at once, for example when somebody has a copy of its key. Infra accepts nothing from it any more, also no renewal. A request for work that waits ends with the refusal after at most 60 seconds. The Machine stays in the list as one that does not report, with its last facts, until somebody removes it. A proof to join still works after this, so withdraw each one that somebody else can have.
- **Remove the Machine** also revokes its Agent, with one entry for both, and takes the Machine out of all lists. Its Findings are [Closed](#fixed-and-confirmed), and only the pages about them still name it. Its entries in the History and its last report stay in the database.
- **On the Machine, nothing changes.** Infra sends it no command and uninstalls nothing. To stop the Agent there, run `sudo systemctl disable --now infra-agent`. To remove it for good, remove the package and then delete the folder `/var/lib/infra-agent`.
- **To join again,** stop the Agent, delete `/var/lib/infra-agent/identity.json` on the Machine and run a new command, as in [Joining](#joining). This is a new Machine for Infra, and nothing blocks its name, address or hardware. On the same hardware, Infra asks if it is the old one, also when the old Agent is revoked, but not when the old Machine is removed: see [A Machine that was installed again](#a-machine-that-was-installed-again).
- **After a restore of the database** from a backup that is older than the revocation, the Agent has its access again, and a removed Machine is in the list again. Revoke or remove it again.

### Two Agents with one identity

A copy of a Machine has the same private key as its original, and so has somebody who stole `identity.json`. Infra finds this when both Agents run, normally after some minutes. Then the page of the Machine says "Two Agents use this identity. Infra starts nothing here."

- **How Infra finds it:** each start of an Agent opens a session, and each request in it has a new number. It is a conflict when a number comes a second time, or when an older session still sends a request more than 60 seconds after the next one opened. A new start of the Agent or of Infra, a lost answer and a restore of the database are no conflict.
- **What happens then:** Infra accepts nothing more from both Agents: no report, no request for work and no renewal. The Machine is in the group To check, and its page keeps the last facts, which can be from either Machine. The History has one entry, "Identity conflict found".
- **What to do:** both Agents must join again, because Infra cannot know which one is the correct one. The correct Machine joins first, and the copy only after step 4.
  1. Stop the Agent on the correct Machine: `sudo systemctl stop infra-agent`.
  2. Delete `/var/lib/infra-agent/identity.json` there.
  3. Add a Machine in Infra, and run its command there.
  4. Open the new Machine in Infra. When Infra asks if it is the old one, answer "Yes, continue its record". This ends the conflict and the shared key.
  5. When Infra does not ask, it is a new Machine. Then remove the old one.
  6. Only then, on the copy, do steps 1 to 3 and answer "No, it is a new Machine", or delete the copy.
- **When nobody copied the Machine,** somebody else has its key. Find out how that person could read the file before you join the Machine again.
- **The conflict stays** until a new Machine continues the record, or until somebody revokes the Agent or removes the Machine. A new start of the Agent or of Infra does not end it. After a restore of the database from a backup that is older than the conflict, Infra accepts both Agents again until it finds them again. Revoke the Agent or remove the Machine then.
- **A snapshot with memory looks like a copy:** when somebody sets a virtual machine back to one, its Agent sends the same numbers again. It must then join again too.
- **What Infra cannot see:** while the true Machine is off or cannot connect to Infra, nobody sees that somebody else uses its key.
- **Upgrade Infra before the Agents.** An older Agent without sessions gets the answer 400 from this version of Infra until somebody upgrades the package on the Machine. A new Agent gets 404 from an older Infra and goes on trying.

### What a report has

Infra asks an Agent for a report directly after the join, and again when the last one is 55 minutes old. The page of the Machine shows the last good report with its time. A report that Infra refuses changes nothing: the log of the Server has a line with the ID of the Machine and the reason, and the Agent tries again with growing waits.

| Part | What it has |
| --- | --- |
| System | The ID, version and name in `os-release`, and the architecture |
| Kernel | The one that runs, with the version of its package on Ubuntu and Debian, the one that the next start uses, and the boot ID |
| Services | The name and the state of each service that systemd has loaded, also of one that does not run |
| Packages | Name, version, architecture, source package, a hold, and where it comes from: the names (`Origin`) of the repositories that offer a `deb`, or the vendor that an `rpm` names itself. The version of an `rpm` has its epoch when that is not 0 (`1:1.24-5.el9`), and a package of a module has its stream (`nginx:1.24`) |
| Offered updates | The version that `apt` or `dnf` offers, also for a held package. Ubuntu gives some updates to a part of all machines first |
| Repository version | On Amazon Linux 2023, the version to which the repositories are locked. On another system with `dnf`, only the one that somebody wrote in `/etc/dnf/vars/releasever` |
| Snaps | Name and version |
| Virtual machines | How many run |
| Old versions in use | Each package of which a process still runs an old version after an update, or after somebody removed the package: the old version, the name of the process and its service, whether this service runs a virtual machine, whether the process is the first one of the system, and whether the Agent found the package of each such file |
| Kubernetes | If the Machine is a node of Amazon EKS, Azure AKS or Google GKE |

- **Not reporting:** a Machine is "Not reporting" when 3 hours passed since its last good report, or since its join when it never sent one. The page Machines then has it in the group To check, the sidebar counts it, and its page says from when the facts are.
- **What does not count:** a time in which the Server did not run or could not use its database. The Server writes every 30 seconds that it is there, and a gap of more than 90 seconds is an absence. The time before an upgrade from a version without this record does not count either. Only the clock of the database decides, never the one of a Machine.
- **What never leaves the Machine:** command lines, environment variables, the content of files, logs, and the addresses of your package repositories, which can have a password. The path of a file that a process uses and the ID of a process do not leave it either. The Agent finds a virtual machine only by the name of its program.
- **Supported systems:** Ubuntu, Debian, and version 8, 9 and 10 of RHEL, Rocky Linux, AlmaLinux and Oracle Linux, and Amazon Linux 2023. Another system can join and report too. Its page says "Infra can read this system but cannot update it" with the reason: Infra does not support it, or it is image-based, for example with `rpm-ostree` or `bootc`.
- **How the Agent finds an old version in use:** Linux says which files with code each process has in its memory, and which of them are not there any more. The Agent asks `dpkg` or `rpm` which package has such a file, and takes the old version from `/var/log/dpkg.log` or `/var/log/dnf.rpm.log` with their older files, by the time of the replacement. It never reads the memory of a process or the content of a used file. A process with a container image as its root does not count. A file below `/usr`, `/lib`, `/bin` or `/sbin` that no package has is from a package that somebody removed. The log does not name the files of a package, so when somebody removed or updated several packages in that moment, each of them counts as still in use. When no log has the update, for example because `rpm` made it without `dnf` or somebody deleted the log, the page says "Not known" for the version. When no log has a used file without a package at all, the Agent says that it does not know the uses of removed packages, and their Findings stay "Restart needed" until no process uses this file.
- **What it cannot find:** old code in the files of Python, Perl, Java and other languages that a program reads itself, because Linux does not keep them as code. After an update of such a package, restart its services yourself. For the kernel, Infra has [another way](#the-kernel).
- **What the Agent runs:** `dpkg-query`, `apt-cache`, `rpm --query`, `dnf-3 repoquery`, `dnf-3 check-update`, `grubby --default-kernel`, `systemctl show`, `snap list`, and `gzip -dc` for an older log, each for at most 60 seconds, without input and without your environment. They only read. `dnf` runs without its plugins and without the network. So a repository that only a plugin adds, for example `spacewalk`, is not there, and its updates are missing. It always writes a log, so it gets the folder `/var/lib/infra-agent/dnf`, which the Agent deletes after each report.
- **How old the offered updates can be:** the Agent never runs `apt-get update` or `dnf makecache`. So an offered version is as old as the package lists of the Machine. Ubuntu and Debian normally renew them each day, and `dnf-makecache.timer` does it on the RHEL family when it is on. When nobody did, or when one repository of `dnf` that is on has no list, the page says that Infra does not know the offered versions. On Ubuntu and Debian, the Agent also reports when the repository published the newest list, and the tab Updates shows it. After 7 days, this line is amber. A repository that rarely publishes, for example the one of a release that has ended, gives an amber line also directly after `apt-get update`. With `dnf`, nobody knows this time, and the tab says nothing about it.
- **A hold** on Ubuntu and Debian is the one of `apt-mark hold`. With `dnf`, it is a package that the plugin `versionlock` locks, or one whose newest version an `exclude` or the plugin hides. Without package lists, Infra knows only the locks.
- **A part that the Agent cannot read** has its reason on the page, and the other parts are there. For example, a container has no systemd, and the kernel for the next start is unknown when somebody chose another entry of the boot menu. The packages of a system without `dpkg` and `rpm` are unknown, and so are the offered versions where `dnf-3` is absent, for example on Fedora.
- **Packages that are not assessed:** snaps, packages from others than the vendor of the system, for example EPEL, packages whose origin nobody knows, and each package of a system that Infra does not support. Debian Backports counts as another repository, because the security team of Debian does not cover it. Infra knows such a package by the `~bpo` in its version, so a newer version in Backports says nothing about an installed package of Debian. When no repository has the installed version any more, the other versions of its source package decide. So a package from a repository that you removed can count as one of Ubuntu or Debian. The page counts them with the reason. An origin is what a repository or an `rpm` says about itself, and Infra trusts it as the Machine does.
- **SELinux** can stay in the enforcing mode. The package has no policy of its own: the Agent runs as `unconfined_service_t`, as each service without one.
- **The service has no sandbox.** The Agent is root and can start each unit through systemd, so the sandbox options of systemd are no border for it, and later versions need the rest of the system for updates.

### The Agent port

Agents connect to a port of their own, 8443. It has its own TLS 1.3 with the certificate authority of Infra, so do not put a proxy before it that ends TLS. A proxy that only passes TCP on must permit 90 seconds without data, because Infra holds a request for 60 seconds. The port answers five requests: a join, which needs a proof, and the opening of a session, the request for work, the report and the renewal of an Agent, which need its certificate. A report has at most 4 MiB. Each other request gets 401 without a certificate and 404 with a good one. Infra compares the identity in a certificate with its database at each request, so a revoked Agent gets 403 at each address except the join, which needs a new proof. The same is true for [two Agents with one identity](#two-agents-with-one-identity).

- **`INFRA_AGENT_ADDRESS`** is the host and the port in the command. Without it, the command has the host of `INFRA_URL` with the port 8443. After a start with the defaults, this is `127.0.0.1:8443`, which only the host of Infra itself can use: set it for other Machines, for example `INFRA_AGENT_ADDRESS=infra.example:8443`. Agents do not compare the address with the certificate, so it can change later for new joins. An Agent that joined keeps the address of its join, so use a DNS name that can move with Infra. To give an Agent another address, stop it, change `address` in `/var/lib/infra-agent/identity.json` on its Machine, and start it again.
- **Who can delay a join or an Agent:** the port takes 100 connections without a certificate at a time and gives each one 10 seconds. A new connection of an Agent is one of them until its handshake ends. So a person who can reach the port can fill it with silent connections, and a join or an Agent then waits for a free place. An Agent tries again by itself. After 10 seconds without one, the command `join` stops with "The Agent cannot connect to Infra". It sent nothing then, so you can run it again. Nobody can stop the web interface in this way. Permit the port 8443 in the firewall only for the networks of your Machines. With Docker, a published port goes past the rules of `ufw`: put the rule in the chain `DOCKER-USER`, or in a firewall before the host. A rule for the number of connections from one address helps too.
- **Open connections:** Infra holds the request of each Agent for 60 seconds, so each Agent keeps one connection open. One Agent can have at most 10. Each connection needs an open file: the Compose file permits 65,536. Without a container, set the limit of open files (`ulimit -n`) to at least 10 for each of your Machines, and 1,000 more for the rest of Infra.

### Vulnerability Data

Infra uses the database of [Grype](https://github.com/anchore/grype), unchanged. The Server looks for a new one at its start and then each hour, and 10 minutes after a source that did not answer. Settings, Vulnerability Data shows the source, when it published the data, and the last check with its result. Nobody has to start a check. Until the first data is there, the page Machines says "No Vulnerability Data yet. Nothing is assessed."

- **What the Server checks:** the time of the data, which must not be in the future or before the data that it has, and then the published checksum of the file. Only then Grype unpacks it. The new data must have the same time inside, and Grype must find a known vulnerability with it. After that, all parts of Infra use it from the same moment.
- **When a check fails,** the data before it stays, Settings has the reason, and the log of the Server has the cause. The next check tries it again.
- **The published checksum is no signature.** It finds a file that is damaged or not complete. HTTPS protects the way to the source, so whoever controls the source controls the data.
- **Old data** still works. After 7 days, counted from the publication, Settings says that newer vulnerabilities are missing.
- **Disk:** one version needs about 4 GB. While the Server changes to a new one, it needs about 9 GB, so give the folder 12 GB. In the Compose file, this is the volume `vulnerability-data`. It needs no backup: when it is lost, the Server gets the same or newer data again.
- **Network:** the Server connects to `grype.anchore.io` with HTTPS, about 250 MB for each new version. It uses no HTTP proxy, because it connects only to an address that it checked itself. It never connects to a link-local address or to the metadata service of a cloud, also not after a redirect. It cannot recognise such an address behind a NAT64 gateway with a prefix of its own, so a firewall must stop it there.
- **Your own copy:** set `INFRA_DATA_SOURCE` to the address of a listing on your web server. Copy `latest.json` and the file that it names from <https://grype.anchore.io/databases/v6/latest.json> into one folder there, the listing last. The Server must trust the certificate of the web server, from the certificate authorities of its system.
- **Grype gets no data from outside:** it runs without a network request, without the environment of the Server, and with limits for time, memory (4 GiB of address space), output and the size of a file (16 GiB). For [the description of a CVE](#one-cve), it gets the ID from the address of the page, which the Server checks first.
- **The History has no entry for new data,** because no person makes it.

### How packages are matched

After each report and after each new version of the Vulnerability Data, the Server compares the packages with it. Grype does this with the data of the Linux vendor, so a fix that the vendor put into an older version counts.

- **One match for all Machines:** the same package on many Machines is matched one time for each version of the data. A package is the same one when its release, name, version, architecture, source package with its version, and module stream are the same. An offered update is matched in the same way, so Infra knows which vulnerabilities it removes. With `dnf`, this needs the newest version in the repositories: when a repository with a higher priority offers an older one, Infra does not know where that update comes from and does not match it.
- **Only packages of the vendor** are matched. A snap, a package of somebody else and one from an unknown source are "not assessed". When nobody offers the installed version any more, a newer version of the vendor says that the package comes from there. An older one does not: somebody can have removed the package source of a foreign package.
- **No answer is not "no vulnerabilities".** A package has a list, or the reason why it has none: the vendor has no data for the release, or the match failed. A match fails for a package with unusual signs in its name or version, and for one from an Agent before this version, until that Agent has an update. A package of such an Agent that nobody offers any more is from an unknown source until then.
- **The kernel of Ubuntu:** a metapackage such as `linux-image-generic` is matched as the kernel that it brings, so its update counts as the fix. On 22.04, its version has another form, for example `5.15.0.217.182` for a kernel `5.15.0-217`. The last number of the kernel is not in it, so Infra matches it as the last build with the number 217, of which Ubuntu publishes only one.
- **Extended updates:** the fixes of Ubuntu Pro (ESM) and of RHEL EUS count only for a package that comes from there, which its version shows.
- **Limits of the data:** Oracle Linux and Amazon Linux publish only vulnerabilities with a fix. A CVE can have several versions with a fix, because several advisories repaired it, and the CVE has the highest severity of them.
- **Time:** the kernels need most of it. The first match of 1,000 test Machines with 4 Linux releases and 3,711 different packages needed between 6 and 12 minutes on a server with 12 CPUs. More releases and more kernels need more. After that, a report needs only the packages that are new, and a new version of the data, which comes each day, needs all of them again: with the evaluation of each Machine, about 10 minutes in this test, in which the new data changed no Finding.
- **Memory:** at most two runs of Grype for a match work at the same time, with about 500 MB each. One more can read a description, with about 75 MB. So give the Server 1 GB more than without them.
- **Space in the database:** about 4 MB for each version of the data in this test. Infra keeps the results of the active version and of the one before.
- **When Grype itself does not work,** Infra saves nothing, writes the cause to the log and tries again. After a stop or a crash, the matches go on with the next start.
- **Data of a Machine** goes to Grype only in a file that the Server wrote after a check of each text, and never in an argument.

### Home

Home says in one sentence how many vulnerabilities need attention and how many Machines need a check. Below it are the first 5 rows of both lists, and the open Findings for each severity.

- **Each number opens its list,** which has exactly these things. A Finding counts with the severity of its own vendor, and an exploited one counts in its severity too. The accepted ones are not in these numbers, and their own number is below them.
- **The detail** is the page of the selected CVE or Machine with its tabs. Without a choice, the first row is open in a wide window. The address has the choice.
- **"Nothing needs you today"** is there only when both lists are empty and at least one Machine is assessed. It says how many Machines it covers, for example "45 of 48 Machines". Without an assessed Machine, Home has no number of vulnerabilities.
- **Across all Machines:** how many report, how many do not, and how many are not assessed. This last number also has the Machines whose updates are unknown, as in [the list of the Machines](#the-list-of-the-machines). Up to three have their names and the reason.
- **How new this is:** the last line has the age of the Vulnerability Data, and each silent Machine. More than three silent ones are one number.
- **On a new install,** Home shows two steps until there is Vulnerability Data and a Machine.
- **Home asks again** each minute, and each 30 s for the Machines. New numbers come in place, and rows move only after "Update the list" or an own change.

### Findings and updates of a Machine

The page of a Machine has the tabs Overview, Findings and Updates. After each match, Infra evaluates the Machine and saves the result, so the pages never wait for Grype.

- **A Finding** is one vulnerability of one source package on one Machine, with the installed packages that have it. So `openssl` and `libssl3t64` with the same CVE are one Finding. Its date is the day on which Infra found it first, or found it again. It [stays after its end](#fixed-and-confirmed).
- **The groups:** first the actively exploited ones, then each severity in the word of the vendor. The CVSS score is beside it. A Finding without a severity is "Unknown". A package with more than 10 Findings in one group, for example the kernel, is one row that opens them in pages of 25. Each number still counts each Finding.
- **Where the fix is:** "Update available" when the offered version of each package of the Finding no longer has the vulnerability. "Blocked by a hold on the Machine" when somebody held one of them. Else the vendor decides: "Not in the Machine's package sources", "Not released yet" or "The vendor will not fix this". When Infra does not know the offered version now, or has no answer for it, an update that was available stays "Update available". For a kernel, one offered or installed version of a package that brings the kernel is sufficient, for example `linux-image-generic` or `kernel-core`, because a new kernel is often another package. Its headers and tools do not count. When Infra does not know the offered updates, the tab says so.
- **"Restart needed":** the fix is installed or the package is removed, but a process still uses an old version that has the vulnerability, or [the old kernel](#the-kernel) still runs. Infra matches this old version as an installed one. The Finding names what to restart, for example "Restart nginx", and the version that is still in use. It ends with the first report after the restart. When an installed package has the vulnerability too, the Finding is open.
- **What Infra cannot restart safely:** a process without a service, a service with a virtual machine in it, a login session, a display manager, `auditd`, `dbus` and `docker`. The words then name it: "Infra cannot restart qemu-kvm safely. Reboot, or restart it yourself". Every process uses the C library (`libc6` or `glibc`). So after its update, Infra says "Reboot" when at least one of these still uses the old one. When only other services use it, their restart is sufficient. `systemd` itself uses OpenSSL on new systems, and `sudo systemctl daemon-reexec` restarts it without a stop of a service.
- **When the old version is not known,** the Findings that the last update of the package closed stay "Restart needed" until no process uses an old version. So do the ones of a package that somebody removed. An Agent that does not look for old versions, or not for the ones of removed packages, cannot prove a fix, so after an update or a removal these Findings say "Infra does not know which processes still use the old version" until you upgrade the Agent, also after a reboot. For a kernel, see [below](#the-kernel).
- **Not assessed:** the page of a Machine without one assessed package says "Its vulnerabilities are unknown, not absent." The Overview counts the packages that are not assessed, with each reason.
- **Ended releases:** "This release gets no more security updates." comes from Grype and its data, for example for Debian 11. The list of the Machines says "Release ended". It is not there when a package of the Machine comes from a channel with extended updates, for example Ubuntu Pro. It is as old as the last match.
- **Updates:** each version that the package sources offer, with its hold and the Findings that it fixes. A Finding does not count when another package has it too and has no fix. The update for the most serious Finding is first. An update from somebody else than the vendor is not assessed.
- **What Infra keeps:** one change for each group of Findings that came, went, or got another state, fix, severity or exploited mark together, with its cause: a change on the Machine, new Vulnerability Data, or the end of the Machine. The database refuses to change or delete it. [The page of a CVE](#one-cve) shows them, and the page History has no entry for a Finding.
- **Space in the database:** about 80 MB for 1,000 test Machines with 11.6 million Findings, most of them of kernels. Machines with the same packages share one list. Infra also keeps a copy of the last evaluated Inventory of each Machine, about 30 MB for 1,000 Machines and as much as their reports. A record that continues without a report also keeps its copy, until the first evaluation of its next report. The end of a Machine removes it. The saved changes and the Findings that ended only grow.

### Fixed and Confirmed

A Finding stays after its end, and its state says what Infra knows. The tab Findings of a Machine shows the ones that ended when there are any, below "Fixed", "Confirmed" and "Closed". Each number of the interface without this choice counts only Findings that are open or need a restart, without [an accepted risk](#accepted-risks).

- **Fixed:** a report showed that each version that had the vulnerability is no longer installed and no longer in use. For a kernel, only the one that runs and the one of the next start count. The cause is always "Outside Infra", because this version changes nothing on a Machine. While Infra has no answer for a new version, an open Finding stays open.
- **"No longer applies: the Vulnerability Data changed":** the vulnerable version is still there, and new Vulnerability Data does not have the vulnerability for it any more. The Finding is Closed, and never Fixed. This stays its reason when somebody removes the Machine later. When newer data has the vulnerability again, the same Finding opens again.
- **New data and a new report together:** Infra evaluates the new data first, with the Inventory that it evaluated last, and then the report. So a vulnerability that the data withdrew is Closed, also when somebody updated its package at the same time. New data alone never makes a Finding Fixed, and neither does a start of the Server. The next report does, within an hour.
- **"No longer found"** is no fix either: a report gave the same version another answer, for example after an upgrade of the system. Such a Finding goes away, and the History of the CVE has the change.
- **Confirmed:** the Finding stayed fixed for 24 hours in which the Machine reported. Only a report confirms it: the first one after the 24 hours that has the packages, and for which Infra has an answer for each installed package of this source. A start of the Server or new data never does. A package from somebody else never has an answer. While one of this source is installed, the Finding stays Fixed. A time without the Server makes the wait longer.
- **The 24 hours begin again** with the first report after a gap in which the Machine was "Not reporting", and with the first report of a new installation. The page then names this day.
- **"Not confirmed"** is beside a fixed Finding with the reason: the Machine stopped reporting, somebody revoked its Agent, two Agents use its identity, or Infra does not assess an installed package of this source. While two Agents use it, no Finding becomes Fixed or Confirmed, and no report from before proves it later.
- **"It came back on 28 Dec":** the vulnerability is there again, for example because somebody installed the old version, or because new data says that the new version has it too. It is the same Finding with its earlier changes, and it is open again, or needs a restart.
- **"Closed: Machine removed":** somebody removed the Machine, or another record continues it. That proves no fix, so the Finding has this state also when it was Fixed before. The page of the CVE still has the Machine, without a link.
- **What this proves:** the states depend on what each Machine reports. Infra did not test a change before somebody made it.

### The kernel

A Machine can have several installed kernels. Only two of them count: the one that runs, and the one that the next start uses.

- **"Reboot: the old kernel still runs"** says that the next start uses another kernel than the one that runs, or that another installed kernel has the fix and nobody knows which one starts next. Infra compares the two itself and never reads a file of the system such as `/run/reboot-required`, so it says the same when this file is absent. Infra reboots nothing yet.
- **Findings:** when the kernel of the next start has a vulnerability, its Finding is open. When only the running one has it, the Finding is "Restart needed", and it is Fixed with the first report after the reboot, also while the old kernel is still installed. While Infra has no answer for the next kernel, the Finding stays open.
- **One kernel is many packages:** the image, its modules and its tools with the same version count together. A tool without a version in its name, for example `linux-tools-common` or `kernel-tools`, counts as each other package. A metapackage such as `linux-image-generic` has no Finding of its own, and only its update counts.
- **Other installed kernels** are on the Overview. They only lie on the disk, so they keep no Finding open. Infra removes none of them.
- **When nobody knows the next kernel,** for example because somebody chose another entry of the boot menu, only the running one counts. Its Finding is "Restart needed" when another installed kernel does not have the vulnerability, and else open.
- **When neither of the two is an installed package,** for example in a container or with a kernel that you built yourself, all installed kernels count.
- **Another build with the same name:** Debian can replace a kernel without a new name. The Agent also reports the version that the running kernel of Ubuntu or Debian says about itself, so Infra sees this. An Agent from before this version does not report it.
- **Live patches do not count:** Infra does not know what `kpatch`, Livepatch or Ksplice repaired in the running kernel, so its Findings stay until the reboot.

### The list of the Machines

The page Machines has five groups. A Machine is only in the first one that fits:

1. **To check:** it does not report, two Agents use its identity, or a person must say if it is an older Machine.
2. **Restart needed:** its old kernel still runs, or a process uses an old version of a package, also without a known vulnerability. The row says what to restart.
3. **Updates available:** its package sources offer at least one update, also for a package on hold.
4. **Up to date:** Infra assessed it, and its package sources offer no update. A Finding without a fix can still be there, and so can one whose fix is in an installed kernel that somebody did not choose for the next start. When the Agent does not know the old versions in use, the Overview says so, and not this list.
5. **Not assessed:** each other one. Its row says why: "Not matched yet", "No vulnerability data", "Packages unknown" or "Updates unknown".

The filter State finds each Machine with a condition, also one that is in an earlier group. "End of life" finds the ones whose release gets no more security updates. The search finds a part of a name or of a system, for example "Rocky Linux 9". A system that Infra does not support has no such name here, and neither has a Machine before its first match.

### Findings of all Machines

The page Findings shows all Findings that are open or need a restart in one list, the Main List, without [the accepted ones](#accepted-risks), by CVE or by Machine. The item in the sidebar has a badge with the number of CVEs that need attention: each one that is critical or actively exploited on at least one Machine.

- **By CVE:** each CVE is one row, also with several packages or vendors. It has the highest severity of its Machines, the next step for most of them, and the number of its Machines. The actively exploited ones are first, then the severity, then the number of Machines decides. A package with more than 10 CVEs in one group is one row that opens them.
- **By Machine:** the Machine with the most critical or actively exploited Findings is first, and then the number of all its Findings decides. A row opens its Findings.
- **The filters:** state, severity, actively exploited, system, and a search for a CVE or a package. They choose Findings before Infra joins them to rows, so each number and each severity counts only the Machines that fit. The search for a package takes the name of a source package or of an installed one, and shows each Finding of the source package. The whole ID of a CVE finds only this one. The address of the page has the filter. The states Fixed, Confirmed and Closed have [the Findings that ended](#fixed-and-confirmed), and only the list for Closed has Machines that somebody removed.
- **A row by CVE** opens [the page of the CVE](#one-cve) beside the list. A filter of the list does not change its numbers, and the address has the filter and the open tab.
- **What is missing:** the page says how many Machines are not assessed or wait for their first match, and it warns when the Vulnerability Data is older than 7 days. Oracle Linux and Amazon Linux publish a vulnerability only with its fix, and the page says this too.
- **An open list** asks again each minute. New numbers come in place, and rows move only after "Update the list".
- **Limits:** the Server calculates the list at each request and keeps a short copy of each list in memory, for an hour after its last use. With 1,000 test Machines and 11.6 million Findings, an answer needs about 0.1 s, and the first one after a start 0.5 s. If this first one needs more than 2 s, the page shows "Try again", and the next one is faster.

### Accepted risks

A person who decides to live with a CVE for some time opens it and presses "Accept the risk". The form asks on which Machines, until when and why, and it chooses nothing itself. It warns when an update is available.

- **What it covers:** each Finding of the CVE that is open or needs a restart on the chosen Machines at this moment. The same CVE on a Machine that gets it later, or in another source package of the same Machine, is a new Finding in the Main List.
- **What changes:** the Findings leave the Main List, "Needs attention", "Restart needed", the badge and the count of the Machine. They keep their state, and they have the chip "Risk accepted". A line below each of these lists always says how many it leaves out, and "Show them" opens exactly these, with the person, the reason and the end date. For a Machine, they are below "Accepted".
- **The end date** is a day in UTC, from tomorrow to the last day that the longest time permits. From the first moment of this day on, the Findings are in the Main List again.
- **The longest time** is 12 months at first. An Administrator changes it in Settings, Actions, to a whole number of months from 1 to 24. It applies to new acceptances, and the ones that are there keep their end date. In a month without this day, the last day of the month counts.
- **An earlier end:** an acceptance also ends when new data says that the CVE is actively exploited now, when its severity increases, and when the record of the Machine continues with a new Agent. Each Machine counts for itself, because the severity comes from its vendor. Infra compares with the evaluation before, so a severity or a mark that new data takes away and a later version brings back ends the acceptance too. A higher CVSS score alone ends nothing, and a CVE that stays exploited stays accepted.
- **End now:** the Overview of the CVE has each decision with its person, reason, end date and number of Machines. "End now" ends the decision on all these Machines at once.
- **"Back since 31 Jan: the accepted time ended."** A Finding that is back says since when, in UTC, and why: in the list, on the page of the CVE and on the page of the Machine. This stays until the Finding ends or somebody accepts it again. Of several reasons, a row has the newest one with its number of Machines.
- **The end with the Finding:** the acceptance of a Finding that is Fixed or Closed ends with it, also when somebody removes the Machine. When the Finding opens again, it is in the Main List and has no "Back since".
- **The History** has one entry for each Machine, with the person, the CVE, the reason and the end date, for each new acceptance and for each one that a person ended. The reason stays there, so write no secret in it. An end by Infra has no entry, because the Finding says why. A new longest time has an entry with its number.

### One CVE

The page of a CVE has three tabs, each with its own address.

- **Overview:** what the CVE is, its severity and score for each vendor, if somebody uses it, where its fix is, and its first Machines. When the Machines have different states, it says so: "Open on 1, Fixed on 19". For Rocky Linux and AlmaLinux, the severity and the score come from Red Hat, because Grype compares them with its data.
- **The description** comes from the active Vulnerability Data, and the Server asks no other address for it: the text of the NVD, or else of Red Hat, Debian, Oracle, Amazon or Ubuntu. The page names the source. The Server starts Grype for it when somebody opens the CVE, one at a time, and keeps up to 1,000 texts in memory. This needs about 0.6 s, and more on a busy disk. After 4 s, or after a failure, the page says "Infra cannot show the description." with "Try again", and all other facts are there. A text ends after 4,000 signs, and then the page says so.
- **Machines:** a table with one row for each Machine that has or had the CVE, also with several source packages. The row then has all vulnerable versions, the earliest date and the worst word for the fix. The open ones are first, then Restart needed, Fixed, Confirmed and Closed. An ended one has the last version that was vulnerable, after "Before:". The new version is the one of an offered update that closes a Finding. "None with the fix" means that no offered update closes one. "Not known" means that the Agent does not know the updates, or that the fix is there without an update, for example because somebody chose an older kernel for each start. A Machine whose fix is installed says "Restart needed" with what to restart, the version that is still in use, and "Already installed". When it is open in another source package, the row says Open. Each header sorts the table. The order of the versions is only for reading, and never decides about a vulnerability.
- **An open table** asks again each minute. New values come in place, and the rows change only after "Update the table".
- **History:** each change that Infra saved for the CVE, the newest first, in pages of 25. It also has the changes of a removed Machine, and of a CVE that no Machine has now. The cause is "Outside Infra", new Vulnerability Data with the day of its publication, or "Machine removed". Another severity, fix or exploited mark is a change too, with its old value: "Severity: High, before Medium". A change of the CVSS score alone is not there. Neither "Closed" nor "No longer found" says that the CVE is fixed.

### The History

The page History shows who changed what, the newest entry first. Each sign-in, sign-out and new password has an entry, each new and each withdrawn proof to join, each Machine that joined, each revoked Agent, each removed Machine, each identity that two Agents use, each accepted risk and each one that a person ended with one entry for each Machine, each new longest time for an accepted risk, each answer about a Machine that was possibly installed again, and the start of the Server that makes its certificate authority. So has each request to change something that Infra refused. Infra saves a change and its entry together, or neither of them. PostgreSQL refuses to change or delete an entry.

What the History does not show:

- **Reads:** a request that only reads has no entry, also when Infra refuses it.
- **All refusals of a flood:** without a session, and at the Agent port, Infra keeps ten refusals of each kind in ten minutes, so that nobody can fill the disk. The tenth entry says that more can follow. Each wrong password that Infra checked has its entry.
- **A session that ends without a sign-out:** it ends after 12 hours, at a new password, or at a new sign-in in the same browser. Only the new password and the new sign-in have an entry.
- **A sign-in that Infra could not finish:** when the database fails after the count of the attempt, the attempt counts, but it has no entry.
- **A question of the browser before a request:** when a page of another address wants to send a sign-out or a sign-in in JSON, the browser asks first. Infra refuses, and the request itself never comes.
- **A request that Infra cannot read:** for example one of more than 16 KiB. Infra checks no password then, and it counts no attempt.
- **A change that Infra can read and does not do:** a new proof to join with an end date that is not permitted, the withdrawal of a proof that does not exist, the end of a Machine that Infra does not have or that ended before, a Yes to a question that is closed, or an answer after an earlier one. The first No has an entry also when the question is closed.
- **Which proof to join an entry is for:** an entry says only that a person created or withdrew one, and when.
- **The old Agent and the extra record after Yes:** the one entry "Record of a Machine continued" stands for the revocation and the removal too.
- **Which Machine joined, was revoked, was removed, has a conflict or got an answer:** the entry says, for example, "Machine joined" and "Agent of a Machine". The database has the Machine of the entry, and a later version shows it.
- **The renewal of a certificate:** it gives no new right and changes no row. The log of the Server has a line with the ID of the Machine.
- **Reports:** no person makes them, so no report has an entry, also when Infra refuses it.
- **Requests to the Agent port that are no join,** also those of a revoked Agent or of one in a conflict, for which the log of the Server has a line with the ID of the Machine, and joins that Infra cannot read. Of the joins that Infra refuses, only one with a proof that ended, was withdrawn or is unknown has an entry.
- **A request to an address that Infra does not have, or with a method that the address does not permit:** it can change nothing, so its refusal has no entry.
- **A refusal that the database cannot save:** the log then has a warning with the action and the code.
- **A change directly in the database:** only Infra writes entries. The owner of the database can also remove the protection of the entries, so limit who can use this account.

This version removes no entry, also after one year.

### Other computers

Put a proxy with HTTPS before Infra, and set `INFRA_URL` to its address, for example `INFRA_URL=https://infra.example`. The Compose file passes this setting on. Agents do not use this proxy: when it is on another host than Infra, set `INFRA_AGENT_ADDRESS` to the host of Infra. See [The Agent port](#the-agent-port). Infra accepts a sign-in and each other change only from this address, and a browser keeps the session cookie only with HTTPS or on the same machine. The proxy must not change the header `Origin`.

### Without a container

To run the Server without a container, build the interface (`npm ci && npm run build` in `web/`), install Grype 0.124.0 (`mise install` does it) and start `cargo run --locked --package infra-server` with these settings. For the password, add `-- set-password` to the same command; it needs only the database settings, and no master key. The Server then loads [the Vulnerability Data](#vulnerability-data), which needs 12 GB of disk. To work without it, set `INFRA_DATA_SOURCE=http://127.0.0.1:1/latest.json`, where nobody answers.

| Setting | Meaning | Default |
| --- | --- | --- |
| `DATABASE_URL` | Address of PostgreSQL 18, for example `postgres://infra@localhost/infra`. A connection pooler must keep sessions, because the lock belongs to one | none, required |
| `PGPASSWORD` | Database password, when it is not in `DATABASE_URL` | none |
| `INFRA_MASTER_KEY` or `INFRA_MASTER_KEY_FILE` | See [The master key](#the-master-key) | none, one of them is required |
| `INFRA_LISTEN` | IP address and port of the Server. For another port, set `INFRA_URL` too | `127.0.0.1:8080` |
| `INFRA_URL` | Address that people open: `https`, or `http` only for this machine (`localhost` or a loopback address). Without a path | `http://127.0.0.1:8080` |
| `INFRA_AGENT_LISTEN` | IP address and port for Agents. For other Machines, for example `0.0.0.0:8443` | `127.0.0.1:8443` |
| `INFRA_AGENT_ADDRESS` | Host and port in the command that joins a Machine. See [The Agent port](#the-agent-port) | the host of `INFRA_URL` with the port 8443 |
| `INFRA_WEB_DIR` | Folder of the built interface | `web/build` |
| `INFRA_DATA_SOURCE` | Address of the listing of [the Vulnerability Data](#vulnerability-data): `https`, or `http` only for this machine. Without a user, a password or a query, because Settings shows it | `https://grype.anchore.io/databases/v6/latest.json` |
| `INFRA_DATA_DIR` | Folder for the data, with 12 GB of space. The Server removes each other thing in its folders `versions`, `work` and `matching` | `target/vulnerability-data` |
| `INFRA_GRYPE` | Path of Grype 0.124.0, or its name in `PATH`. Not a shim of mise, because Grype starts without an environment | `grype` |
| `RUST_LOG` | Log level. `debug` and `trace` also show the logs of the libraries, which can contain private data | `info` |
