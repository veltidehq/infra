# Infra

The machine counterpart to Armoury. Armoury shows which shipped software is vulnerable. Infra shows which system packages are vulnerable on the Linux machines below it, and helps a person fix them. A vulnerability counts as fixed only when the old version is no longer in use.

1. **Version 1, machines:** cloud VMs, physical hosts and Kubernetes nodes. An agent reports what is installed and running. A person presses a button to update packages or reboot, and Infra checks the machine after it. Talos machines are view-only.
2. **Version 2, upgrades (committed):** Terraform, Helm charts and Kubernetes clusters, including Talos. Infra opens a PR, and a person merges it.
3. **Later:** certificates, credentials, capacity and drift, and automatic updates.

Container images and application packages belong to Dependencies.

Status: early development. Infra starts and shows its interface with a Light and a Dark theme, one local account can sign in, and an Administrator can create a proof to join. But no Machine can use it yet.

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

- Without `INFRA_MASTER_KEY`, each Compose command stops with a message, also `down` and `logs`.
- The database password is `INFRA_DATABASE_PASSWORD`, with the default `infra`. Set it before the first start: PostgreSQL keeps the first password. The port of the database is not published.
- `GET /healthz` answers when the Server runs. `GET /readyz` answers 200 only when the database answers too and this Server has the database lock.
- When the database is not available at the start, the Server stops, its log names the cause, and the container engine starts it again.
- Only one Server can use a database. A second one stops, and its log says that another Server holds the database lock.

### The master key

Infra encrypts each secret that it must keep before it goes to the database. Now this is the private key of its certificate authority, which the Server makes at its first start with a master key. The master key is 32 random bytes in base64, and Infra never makes one itself. Give it to the Server in one of two ways, not in both:

- `INFRA_MASTER_KEY` has the key itself. The Compose file uses this one.
- `INFRA_MASTER_KEY_FILE` has the path of a file with the key, for example a secret of Kubernetes.

Without a key, with both settings, or with a key that is not usable, the Server stops, and its log names the setting.

- **Keep a copy of the key, apart from the database** and from its backups. A person who has both can pretend to be this Server.
- **Without this key,** Infra does not start with this database again, and nobody can repair that. With another key it also stops: "the master key does not fit this database". It never replaces its certificate authority, because each Machine trusts only that one.
- **An upgrade** from a version without this setting needs the key before the start.

### The local account

- `infra-server set-password` makes a random password and shows it one time. Nobody can choose a password. The Server can run during the command, and it must have started one time before.
- To replace a lost password, run the command again. It also ends all sessions.
- A session ends after 12 hours, or when you sign out.
- After three wrong passwords in a row, Infra refuses the next attempt for 1 second, and this time doubles after each further one. After ten, it is 15 minutes.
- **A blocked account:** the limit is for the account, not for each computer. So a person who can open the address can block new sign-ins for everybody. Open sessions continue. The command removes the block, but it ends the sessions too, and it does not help while the attempts continue. Then limit who can open the address, for example in the proxy or the firewall.

### Joining

A new Machine needs a proof to join. An Administrator creates one in Settings, Joining, with an end date of at most 365 days from now. In this version nothing can use a proof yet.

- **Infra shows a proof one time.** The database keeps only a hash of it, so nobody can show it again. When you lose it, withdraw it and create a new one.
- **A proof works for several Machines** until its end date. The list shows how many Machines used it.
- **Withdraw** ends a proof at once. Machines that joined with it stay.
- To create or withdraw a proof, you need a sign-in from the last 15 minutes. The page asks for the password again.
- The list shows an ended proof for 30 days. Its row stays in the database.

### The History

The page History shows who changed what, the newest entry first. Each sign-in, sign-out and new password has an entry, each new and each withdrawn proof to join, and the start of the Server that makes its certificate authority. So has each request to change something that Infra refused. Infra saves a change and its entry together, or neither of them. PostgreSQL refuses to change or delete an entry.

What the History does not show:

- **Reads:** a request that only reads has no entry, also when Infra refuses it.
- **All refusals of a flood:** without a session, Infra keeps ten refusals of each kind in ten minutes, so that nobody can fill the disk. The tenth entry says that more can follow. Each wrong password that Infra checked has its entry.
- **A session that ends without a sign-out:** it ends after 12 hours, at a new password, or at a new sign-in in the same browser. Only the new password and the new sign-in have an entry.
- **A sign-in that Infra could not finish:** when the database fails after the count of the attempt, the attempt counts, but it has no entry.
- **A question of the browser before a request:** when a page of another address wants to send a sign-out or a sign-in in JSON, the browser asks first. Infra refuses, and the request itself never comes.
- **A request that Infra cannot read:** for example one of more than 16 KiB. Infra checks no password then, and it counts no attempt.
- **A change that Infra can read and does not do:** a new proof to join with an end date that is not permitted, or the withdrawal of a proof that does not exist.
- **Which proof to join an entry is for:** an entry says only that a person created or withdrew one, and when.
- **A request to an address that Infra does not have, or with a method that the address does not permit:** it can change nothing, so its refusal has no entry.
- **A refusal that the database cannot save:** the log then has a warning with the action and the code.
- **A change directly in the database:** only Infra writes entries. The owner of the database can also remove the protection of the entries, so limit who can use this account.

This version removes no entry, also after one year.

### Other computers

Put a proxy with HTTPS before Infra, and set `INFRA_URL` to its address, for example `INFRA_URL=https://infra.example`. The Compose file passes this setting on. Infra accepts a sign-in and each other change only from this address, and a browser keeps the session cookie only with HTTPS or on the same machine. The proxy must not change the header `Origin`.

### Without a container

To run the Server without a container, build the interface (`npm ci && npm run build` in `web/`) and start `cargo run --locked --package infra-server` with these settings. For the password, add `-- set-password` to the same command; it needs only the database settings, and no master key.

| Setting | Meaning | Default |
| --- | --- | --- |
| `DATABASE_URL` | Address of PostgreSQL 18, for example `postgres://infra@localhost/infra`. A connection pooler must keep sessions, because the lock belongs to one | none, required |
| `PGPASSWORD` | Database password, when it is not in `DATABASE_URL` | none |
| `INFRA_MASTER_KEY` or `INFRA_MASTER_KEY_FILE` | See [The master key](#the-master-key) | none, one of them is required |
| `INFRA_LISTEN` | IP address and port of the Server. For another port, set `INFRA_URL` too | `127.0.0.1:8080` |
| `INFRA_URL` | Address that people open: `https`, or `http` only for this machine (`localhost` or a loopback address). Without a path | `http://127.0.0.1:8080` |
| `INFRA_WEB_DIR` | Folder of the built interface | `web/build` |
| `RUST_LOG` | Log level. `debug` and `trace` also show the logs of the libraries, which can contain private data | `info` |
