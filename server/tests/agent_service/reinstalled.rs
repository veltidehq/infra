//! A Machine that somebody installed again: the new Agent sends the ID of the hardware, and after Yes it goes on with the old record.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use serde_json::Value;
use tokio::time::sleep;
use uuid::Uuid;

use super::Identity;
use super::process::Running;
use crate::TestResult;
use crate::machine_container::{DEBIAN, Machine, UBUNTU, new_proof};
use crate::running_infra::{Browser, Infra};

const PRODUCT_UUID: &str = "/sys/class/dmi/id/product_uuid";
/// systemd and the images of Ubuntu have this file in a container. The images of Debian do not.
const IN_A_CONTAINER: &str = "/run/systemd/container";
/// Docker writes it in each container.
const IN_DOCKER: &str = "/.dockerenv";
const SYSTEMD_RUNS: &str = "/run/systemd/system";
const SYSTEMCTL: &str = "/usr/bin/systemctl";
const SAID: &str = "Somebody revoked this Agent in Infra.";
const OLDER: &str = "UPDATE inventory.inventories SET reported_at = now() - interval '1 hour'";
const IS_NEW: &str =
    "SELECT count(*) FROM inventory.inventories WHERE reported_at > now() - interval '30 minutes'";
/// The held request of the Agent ends first.
const NEXT_REPORT: Duration = Duration::from_secs(100);
const HARDWARE: &str = "SELECT coalesce(hardware_id::text, 'none') FROM machines.machines
    ORDER BY joined_at DESC, id DESC LIMIT 1";

/// A file on this computer that a container sees as the ID in its firmware.
struct Firmware(PathBuf);

impl Firmware {
    fn new(content: &str) -> TestResult<Self> {
        let name = format!("product_uuid-{}", Uuid::now_v7());
        let file = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
        std::fs::write(&file, content)?;
        Ok(Self(file))
    }

    /// A Machine with this firmware and the package of the Agent. It looks as if systemd runs on it.
    fn machine(&self) -> TestResult<Machine> {
        let machine = self.container(UBUNTU)?;
        machine.say(&["rm", "-f", IN_A_CONTAINER, IN_DOCKER])?;
        machine.say(&["mkdir", "-p", SYSTEMD_RUNS])?;
        machine.write(SYSTEMCTL, "#!/bin/sh\n")?;
        machine.say(&["chmod", "755", SYSTEMCTL])?;
        Ok(machine)
    }

    /// As the container engine and the image make it.
    fn container(&self, image: &str) -> TestResult<Machine> {
        let file = self.0.to_str().ok_or("the path is no text")?;
        let volume = format!("--volume={file}:{PRODUCT_UUID}:ro");
        let machine = Machine::with_options(image, "web-09", &[&volume])?;
        machine.install("deb", &["dpkg", "--install"])?;
        Ok(machine)
    }
}

impl Drop for Firmware {
    fn drop(&mut self) {
        if let Err(error) = std::fs::remove_file(&self.0) {
            println!("the file is still there: {error}");
        }
    }
}

fn join(infra: &Infra, proof: &str, machine: &Machine) -> TestResult<Identity> {
    let (code, said) = machine.join("root", &infra.agent_port, proof)?;
    assert_eq!(code, Some(0), "{said}");
    Identity::read(machine)
}

async fn listed(browser: &mut Browser) -> TestResult<Vec<Value>> {
    let list = browser.get("/api/v1/machines").await?.json()?;
    Ok(list["machines"].as_array().ok_or("no list")?.clone())
}

/// With more than one thread, because the commands in a container block one.
#[tokio::test(flavor = "multi_thread")]
async fn container_a_reinstalled_machine_continues_its_record() -> TestResult {
    let infra = Infra::start("reinstalled").await?;
    let (mut browser, proof) = new_proof(&infra).await?;
    let (_, port) = infra.agent_port.rsplit_once(':').ok_or("no port")?;
    let port = port.parse()?;
    let hardware = Uuid::now_v7().to_string();
    // As the kernel writes it, and some firmware has capital letters.
    let firmware = Firmware::new(&format!("{}\n", hardware.to_ascii_uppercase()))?;
    let before = firmware.machine()?;
    let old = join(&infra, &proof, &before)?;
    assert_eq!(infra.database.text(HARDWARE).await?, hardware);
    let agent = Running::start(&before)?;
    agent.wait_for_held_request(port)?;
    agent.stop()?;

    // The new installation has nothing of the old one but the hardware and the name.
    let machine = firmware.machine()?;
    let new = join(&infra, &proof, &machine)?;
    let machines = listed(&mut browser).await?;
    assert_eq!(machines.len(), 2, "{machines:?}");
    assert_eq!(machines[1]["id"], new.text("machine_id")?);
    let question = &machines[1]["possible_replacement_of"];
    assert_eq!(question, old.text("machine_id")?);
    let agent = Running::start(&machine)?;
    agent.wait_for_held_request(port)?;

    let path = format!("/api/v1/machines/{}/replacement", new.text("machine_id")?);
    let body = format!(r#"{{"machine_id": "{}"}}"#, old.text("machine_id")?);
    let answer = browser.send_json("POST", &path, &body).await?;
    assert_eq!(answer.status, 204, "{answer:?}");
    // The Agent does not know of it: no new start, and the same file. Its next report is for the old record.
    infra.database.change(OLDER).await?;
    let begin = Instant::now();
    while infra.database.number(IS_NEW).await? == 0 {
        let time = begin.elapsed();
        assert!(time < NEXT_REPORT, "after {time:?}: {}", agent.log()?);
        sleep(Duration::from_millis(500)).await;
    }
    agent.assert_is_there()?;
    let is_same = Identity::read(&machine)? == new;
    assert!(is_same, "the identity changed");
    let log = agent.log()?;
    assert!(!log.contains(SAID), "{log}");
    let machines = listed(&mut browser).await?;
    let [record] = &machines[..] else {
        return Err(format!("not one record: {machines:?}").into());
    };
    assert_eq!(record["id"], old.text("machine_id")?);
    assert_eq!(record["is_reporting"], true);
    agent.stop()?;

    // Somebody starts the old installation again, for example from its disk.
    let agent = Running::start(&before)?;
    let begin = Instant::now();
    while !agent.log()?.contains(SAID) {
        let time = begin.elapsed();
        assert!(time < Duration::from_secs(20), "after {time:?}");
        sleep(Duration::from_millis(200)).await;
    }
    agent.stop()?;
    infra
        .stop_without_a_secret_in_the_log(&[proof, hardware])
        .await
}

/// A container sees the firmware of its host, and each one there would cause a question.
#[tokio::test(flavor = "multi_thread")]
async fn container_a_machine_without_an_id_of_its_own_joins_as_before() -> TestResult {
    let infra = Infra::start("no_hardware_id").await?;
    let (mut browser, proof) = new_proof(&infra).await?;
    let good = format!("{}\n", Uuid::now_v7());
    let firmware = Firmware::new(&good)?;
    let with_systemd = firmware.machine()?;
    with_systemd.write(IN_A_CONTAINER, "lxc\n")?;
    let of_docker = firmware.machine()?;
    of_docker.write(IN_DOCKER, "")?;
    let empty = Firmware::new("")?;
    let no_uuid = Firmware::new("Not Settable\n")?;
    for (name, machine) in [
        ("a container of Debian", firmware.container(DEBIAN)?),
        ("a container of Ubuntu", firmware.container(UBUNTU)?),
        ("a container with systemd", with_systemd),
        ("a container of Docker with systemd", of_docker),
        ("an empty file", empty.machine()?),
        ("no UUID", no_uuid.machine()?),
    ] {
        join(&infra, &proof, &machine)?;
        let hardware = infra.database.text(HARDWARE).await?;
        assert_eq!(hardware, "none", "{name}");
    }
    // The control: the same file on a real Machine gives an ID.
    join(&infra, &proof, &firmware.machine()?)?;
    let hardware = infra.database.text(HARDWARE).await?;
    assert_eq!(hardware, good.trim_end());
    for machine in listed(&mut browser).await? {
        let question = machine.get("possible_replacement_of");
        assert_eq!(question, Some(&Value::Null), "{machine}");
    }
    infra.stop_without_a_secret_in_the_log(&[proof]).await
}
