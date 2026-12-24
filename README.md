# Infra

The machine counterpart to Armoury. Armoury shows which shipped software is vulnerable. Infra shows which system packages are vulnerable on the Linux machines below it, and helps a person fix them. A vulnerability counts as fixed only when the old version is no longer in use.

1. **Version 1, machines:** cloud VMs, physical hosts and Kubernetes nodes. An agent reports what is installed and running. A person presses a button to update packages or reboot, and Infra checks the machine after it. Talos machines are view-only.
2. **Version 2, upgrades (committed):** Terraform, Helm charts and Kubernetes clusters, including Talos. Infra opens a PR, and a person merges it.
3. **Later:** certificates, credentials, capacity and drift, and automatic updates.

Container images and application packages belong to Dependencies.

Status: PRD in draft. No code yet.
