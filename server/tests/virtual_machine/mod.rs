//! A virtual machine that the test makes from a pinned image and throws away. It runs with QEMU in a container, so this
//! computer needs only Docker or Podman.

use std::fs::File;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

use aws_lc_rs::digest;

use crate::TestResult;
use crate::machine_container::docker;

/// The virtual machine finds this computer with this address.
pub const ADDRESS_OF_INFRA: &str = "10.0.2.2";
const KVM: &str = "/dev/kvm";
/// Without KVM, a start needs about 1 minute, and more when the computer has other work.
const START_LIMIT: Duration = Duration::from_secs(600);
const BOOT_ID: &str = "cat /proc/sys/kernel/random/boot_id";
/// `ssh` ends with this code when it has no connection.
const NO_CONNECTION: i32 = 255;

/// An image of a vendor, and the address from which this computer loads it one time.
pub struct Image {
    pub url: &'static str,
    pub sha256: &'static str,
}

impl Image {
    /// The file on this computer, with the expected content.
    pub fn file(&self) -> TestResult<PathBuf> {
        let folder = std::env::home_dir().ok_or("no home folder")?;
        let folder = folder.join(".cache/infra-machines");
        std::fs::create_dir_all(&folder)?;
        let name = self.url.rsplit('/').next().ok_or("no name")?;
        let file = folder.join(name);
        if !file.exists() {
            println!("load {}", self.url);
            // A download that ends too early never gets the name of the image.
            let part = folder.join(format!("{name}.part"));
            let load = Command::new("curl")
                .args(["--fail", "--silent", "--show-error", "--location"])
                .arg("--output")
                .args([part.as_os_str(), self.url.as_ref()])
                .status()?;
            assert!(load.success(), "cannot load {}", self.url);
            std::fs::rename(part, &file)?;
        }
        let found = sha256(&file)?;
        let is_same = found == self.sha256;
        assert!(
            is_same,
            "{} has the SHA-256 {found}: delete it",
            file.display()
        );
        Ok(file)
    }
}

fn sha256(file: &Path) -> TestResult<String> {
    let mut file = File::open(file)?;
    let mut hash = digest::Context::new(&digest::SHA256);
    let mut part = vec![0; 1024 * 1024];
    loop {
        let length = file.read(&mut part)?;
        if length == 0 {
            break;
        }
        hash.update(&part[..length]);
    }
    let hash = hash.finish();
    Ok(hash
        .as_ref()
        .iter()
        .map(|one| format!("{one:02x}"))
        .collect())
}

/// A running virtual machine. Its container and its disk go away with the test.
pub struct VirtualMachine {
    container: String,
    port: String,
}

impl Drop for VirtualMachine {
    fn drop(&mut self) {
        if std::thread::panicking() {
            // The last lines of the console say why a system does not start.
            let console = docker(&["exec", &self.container, "tail", "-n", "30", "console.log"]);
            println!("{}", console.unwrap_or_default());
        }
        if let Err(error) = docker(&["rm", "--force", "--volumes", &self.container]) {
            println!("the virtual machine is still there: {error}");
        }
    }
}

impl VirtualMachine {
    /// Starts the image, and waits until its first start is complete.
    pub fn start(image: &Path, name: &str) -> TestResult<Self> {
        if std::env::consts::ARCH != "x86_64" {
            return Err("the images are for x86-64, so these tests need such a computer".into());
        }
        let folder = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/virtual_machine");
        let qemu = docker(&["build", "--quiet", folder])?;
        let port = TcpListener::bind("127.0.0.1:0")?.local_addr()?.port();
        let port = port.to_string();
        let image = image.to_str().ok_or("the path is no text")?;
        let volume = format!("--volume={image}:/image.qcow2:ro");
        let mut run = vec!["run", "--detach", "--network=host", &volume];
        if Path::new(KVM).exists() {
            run.extend(["--device", KVM]);
        }
        run.extend([&qemu, name, &port]);
        let machine = Self {
            container: docker(&run)?,
            port,
        };
        machine.wait_for_start("")?;
        // Some images end this with a warning, for example about a setting with an old name.
        machine.attempt("cloud-init status --wait")?;
        Ok(machine)
    }

    /// Waits for a start with another boot ID than the one `before`.
    fn wait_for_start(&self, before: &str) -> TestResult<String> {
        let begin = Instant::now();
        loop {
            let (code, id) = self.attempt(BOOT_ID)?;
            if code == Some(0) && id != before {
                return Ok(id);
            }
            let state = docker(&["inspect", "--format={{.State.Running}}", &self.container])?;
            assert_eq!(state, "true", "QEMU ended");
            assert!(begin.elapsed() < START_LIMIT, "no start in time: {id}");
            sleep(Duration::from_secs(3));
        }
    }

    /// Starts the system again, and gives the new boot ID.
    pub fn reboot(&self) -> TestResult<String> {
        let before = self.say(BOOT_ID)?;
        // The connection can end before the command does.
        self.attempt("systemctl reboot")?;
        self.wait_for_start(&before)
    }

    /// Runs a script as root. NOTE: no message has `input`, which can be a proof.
    fn run(&self, script: &str, input: &[u8]) -> TestResult<Output> {
        println!("in the virtual machine: {script}");
        let mut ssh = Command::new("docker")
            .args(["exec", "--interactive", &self.container])
            .args(["ssh", "-i", "key", "-p", &self.port])
            .args(["-o", "StrictHostKeyChecking=no"])
            .args(["-o", "UserKnownHostsFile=/dev/null"])
            .args(["-o", "LogLevel=ERROR"])
            .args(["-o", "ConnectTimeout=10"])
            .args(["-o", "ServerAliveInterval=15"])
            .args(["root@127.0.0.1", script])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let mut stdin = ssh.stdin.take().ok_or("no standard input")?;
        // A script that does not read leaves a closed input, which is no failure here.
        let _ = stdin.write_all(input);
        drop(stdin);
        Ok(ssh.wait_with_output()?)
    }

    /// What a script says that must succeed.
    pub fn say(&self, script: &str) -> TestResult<String> {
        let output = self.run(script, &[])?;
        let errors = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{script}: {errors}");
        Ok(String::from_utf8(output.stdout)?.trim().to_owned())
    }

    /// The exit code of a script that can fail, and all that it said.
    pub fn attempt(&self, script: &str) -> TestResult<(Option<i32>, String)> {
        self.attempt_with(script, "")
    }

    /// The same with a standard input.
    pub fn attempt_with(&self, script: &str, input: &str) -> TestResult<(Option<i32>, String)> {
        let output = self.run(script, input.as_bytes())?;
        let said = [output.stdout, output.stderr].concat();
        let said = String::from_utf8_lossy(&said).trim().to_owned();
        Ok((output.status.code(), said))
    }

    pub fn copy_in(&self, file: &Path, inside: &str) -> TestResult {
        let content = std::fs::read(file)?;
        // NOTE: not `cat`, because Docker sometimes loses the end of an input.
        let output = self.run(&format!("head -c {} > {inside}", content.len()), &content)?;
        assert_ne!(output.status.code(), Some(NO_CONNECTION), "no connection");
        assert!(output.status.success(), "cannot write {inside}");
        Ok(())
    }
}
