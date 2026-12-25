# Infra

The machine counterpart to Armoury. Armoury shows which shipped software is vulnerable. Infra shows which system packages are vulnerable on the Linux machines below it, and helps a person fix them. A vulnerability counts as fixed only when the old version is no longer in use.

1. **Version 1, machines:** cloud VMs, physical hosts and Kubernetes nodes. An agent reports what is installed and running. A person presses a button to update packages or reboot, and Infra checks the machine after it. Talos machines are view-only.
2. **Version 2, upgrades (committed):** Terraform, Helm charts and Kubernetes clusters, including Talos. Infra opens a PR, and a person merges it.
3. **Later:** certificates, credentials, capacity and drift, and automatic updates.

Container images and application packages belong to Dependencies.

Status: early development. Infra starts and shows its interface with a Light and a Dark theme, but it has no sign-in, and no Machine can join yet.

## Start Infra

You need a container engine with Compose, for example Docker. From a checkout of this repository:

```sh
docker compose -f deploy/compose.yaml up --build
```

The first build takes several minutes. Then open <http://127.0.0.1:8080>. Only your own machine can open this address, because there is no sign-in yet.

- The database password is `INFRA_DATABASE_PASSWORD`, with the default `infra`. Set it before the first start: PostgreSQL keeps the first password. The port of the database is not published.
- `GET /healthz` answers when the Server runs. `GET /readyz` answers 200 only when the database answers too and this Server has the database lock.
- When the database is not available at the start, the Server stops, its log names the cause, and the container engine starts it again.
- Only one Server can use a database. A second one stops, and its log says that another Server holds the database lock.

To run the Server without a container, build the interface (`npm ci && npm run build` in `web/`) and start `cargo run --locked --package infra-server` with these settings:

| Setting | Meaning | Default |
| --- | --- | --- |
| `DATABASE_URL` | Address of PostgreSQL 18, for example `postgres://infra@localhost/infra`. A connection pooler must keep sessions, because the lock belongs to one | none, required |
| `PGPASSWORD` | Database password, when it is not in `DATABASE_URL` | none |
| `INFRA_LISTEN` | IP address and port of the Server | `127.0.0.1:8080` |
| `INFRA_WEB_DIR` | Folder of the built interface | `web/build` |
| `RUST_LOG` | Log level. `debug` and `trace` also show the logs of the libraries, which can contain private data | `info` |
