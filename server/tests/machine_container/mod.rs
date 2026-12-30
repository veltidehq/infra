//! A container that stands for a Machine, with the package of the Agent in it. The test throws it away.

use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use serde_json::json;
use uuid::Uuid;

use crate::TestResult;
use crate::running_infra::{Browser, Infra};

pub const ROOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/..");
pub const FOLDER: &str = "/var/lib/infra-agent";
pub const IDENTITY: &str = "/var/lib/infra-agent/identity.json";
pub const PROGRAM: &str = "/usr/bin/infra-agent";
pub const SERVICE: &str = "/usr/lib/systemd/system/infra-agent.service";
pub const UBUNTU: &str = "docker.io/library/ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09";
/// Debian 13.
pub const DEBIAN: &str = "docker.io/library/debian:13@sha256:db311a288aef4e4e0a3c2c1de9a948150774c7a16ac449fc117c899faff8902c";
pub const ROCKY_LINUX: &str = "docker.io/rockylinux/rockylinux:9.9@sha256:bb5755f96bec05ff26165e779ec843d7167544be9e50770508f307019a6d05c4";
pub const ALMALINUX: &str = "docker.io/library/almalinux:10@sha256:ccf217024b3d5e268cc208d1edb384a1edee6359370cf6ea1ecbc42254e57375";
pub const ORACLE_LINUX: &str = "docker.io/library/oraclelinux:8@sha256:e1eb1a2b3d28f3ea5e76551de7cf6da93153a52c0a4a9271c957ceea7afdc5cb";
pub const AMAZON_LINUX: &str = "docker.io/library/amazonlinux:2023@sha256:e07470f44106801bb05869f234fb902712e1aaf5dc6c55d57bfe0c098caab92c";
/// Its `rpm` is as old as the one of RHEL 7, and it has no `dnf`.
pub const AMAZON_LINUX_2: &str = "docker.io/library/amazonlinux:2@sha256:9268e3d161a1ee7bf35cb2f0b28d4c45274032b85ba3df3791635580050dda07";
/// RHEL 9 with the public part of its repositories.
pub const RHEL: &str = "registry.access.redhat.com/ubi9/ubi:9.9@sha256:2d21cd0f4df65ece0483d3c4469887d09070077ebef20efb9f3da67016718096";
pub const FEDORA: &str = "docker.io/library/fedora:43@sha256:f01112b9a1f1d0504ad962d9adfa401425033f8ab067e0a821904ebdde5b8ca5";
/// Each Machine finds this computer with this name.
pub const NAME_OF_INFRA: &str = "infra.test";
const FULL_DISK: &str = "/full";

/// NOTE: each step prints its name before it waits, so the output of a test that hangs ends with the cause.
pub fn docker(arguments: &[&str]) -> TestResult<String> {
    println!("docker {arguments:?}");
    let output = Command::new("docker").args(arguments).output()?;
    let text = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    if !output.status.success() {
        let errors = String::from_utf8_lossy(&output.stderr);
        return Err(format!("docker {arguments:?} failed:\n{text}{errors}").into());
    }
    Ok(text)
}

/// The one file with this ending in `folder`.
fn only_file(folder: &Path, ending: &str) -> TestResult<PathBuf> {
    let files: Result<Vec<_>, _> = std::fs::read_dir(folder)?.collect();
    let mut files: Vec<_> = files?.iter().map(std::fs::DirEntry::path).collect();
    files.retain(|file| file.extension().is_some_and(|one| one == ending));
    let [file] = &files[..] else {
        return Err(format!("{} files with .{ending}: {files:?}", files.len()).into());
    };
    Ok(file.clone())
}

/// Builds the packages as a person does, and gives a copy of the one with this ending.
pub fn package(ending: &str) -> TestResult<PathBuf> {
    // Each test is a process of its own, and two builds would write the same files.
    let folder = Path::new(env!("CARGO_TARGET_TMPDIR"));
    let lock = File::create(folder.join("package-agent.lock"))?;
    println!("wait for the lock of package:agent");
    lock.lock()?;
    println!("mise run package:agent");
    let built = Command::new("mise")
        .args(["run", "package:agent"])
        .current_dir(ROOT)
        .output()?;
    let errors = String::from_utf8_lossy(&built.stderr);
    assert!(built.status.success(), "package:agent failed:\n{errors}");
    let package = only_file(&Path::new(ROOT).join("target/packages"), ending)?;
    let copy = folder.join(format!("infra-agent-{}.{ending}", Uuid::now_v7()));
    std::fs::copy(package, &copy)?;
    Ok(copy)
}

/// Signs in and creates a proof, as the page does. Gives the browser and the proof.
pub async fn new_proof(infra: &Infra) -> TestResult<(Browser, String)> {
    let password = infra.set_password()?;
    let mut browser = infra.browser();
    let signed_in = browser.sign_in(&password).await?;
    assert_eq!(signed_in.status, 201, "{signed_in:?}");
    let end = "SELECT to_char(now() AT TIME ZONE 'UTC' + interval '1 day', \
        'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"')";
    let end = json!({"expires_at": infra.database.text(end).await?}).to_string();
    let answer = browser
        .send_json("POST", "/api/v1/join-proofs", &end)
        .await?;
    // NOTE: no message shows this answer, because its body has the proof.
    assert_eq!(answer.status, 201, "Create");
    let proof = answer.json()?["token"].as_str().map(str::to_owned);
    Ok((browser, proof.ok_or("no proof")?))
}

/// The exit code of the Agent and all that it said.
type Said = (Option<i32>, String);

/// A container that stands for a Machine. It goes away with the test, and with it all that the Agent wrote.
pub struct Machine(String);

impl Drop for Machine {
    fn drop(&mut self) {
        if let Err(error) = docker(&["rm", "--force", "--volumes", &self.0]) {
            println!("the container is still there: {error}");
        }
    }
}

impl Machine {
    /// Only the files of the image. Nothing runs.
    pub fn create(image: &str) -> TestResult<Self> {
        Ok(Self(docker(&["create", image])?))
    }

    pub fn id(&self) -> &str {
        &self.0
    }

    /// A Machine with the package. The network is the one of this computer, where the Server listens.
    pub fn start(image: &str, name: &str, ending: &str, install: &[&str]) -> TestResult<Self> {
        let machine = Self::without_package(image, name)?;
        machine.install(ending, install)?;
        Ok(machine)
    }

    pub fn without_package(image: &str, name: &str) -> TestResult<Self> {
        Self::with_options(image, name, &[])
    }

    /// The same with more options of `docker run`, for example `--volume`.
    pub fn with_options(image: &str, name: &str, more: &[&str]) -> TestResult<Self> {
        let named = format!("--add-host={NAME_OF_INFRA}:127.0.0.1");
        let full = format!("--tmpfs={FULL_DISK}:size=4k");
        let options = [
            "run",
            "--detach",
            "--network=host",
            "--hostname",
            name,
            &named,
            &full,
        ];
        let run = [&options[..], more, &[image, "sleep", "1800"]].concat();
        Ok(Self(docker(&run)?))
    }

    /// Builds the package and runs `install` with it. The file stays in the Machine as `/package.<ending>`.
    pub fn install(&self, ending: &str, install: &[&str]) -> TestResult {
        let package = package(ending)?;
        let inside = format!("/package.{ending}");
        self.copy_in(&package, &inside)?;
        std::fs::remove_file(&package)?;
        self.say(&[install, &[&inside]].concat())?;
        Ok(())
    }

    /// Copies a file or a folder of this computer into the Machine.
    pub fn copy_in(&self, source: &Path, inside: &str) -> TestResult {
        let source = source.to_str().ok_or("the path is no text")?;
        docker(&["cp", source, &format!("{}:{inside}", self.0)])?;
        Ok(())
    }

    /// Copies a file or a folder of the Machine to this computer.
    pub fn copy_out(&self, inside: &str, target: &Path) -> TestResult {
        let target = target.to_str().ok_or("the path is no text")?;
        docker(&["cp", &format!("{}:{inside}", self.0), target])?;
        Ok(())
    }

    /// NOTE: the environment names a proxy that is not there, because the Agent must never use one. Podman copies the
    /// exceptions of this computer into a container, and with them the proxy would prove nothing.
    fn run(&self, user: &str, command: &[&str], input: &str) -> TestResult<Output> {
        let proxy = ["HTTPS_PROXY=http://127.0.0.1:1", "NO_PROXY=", "no_proxy="];
        // NOTE: never with `input`, which can be a proof.
        println!("in the container: {command:?}");
        // Without an input, a lost output is not possible either: Podman loses the one of a command that does not read.
        let (mode, stdin) = if input.is_empty() {
            (&["exec"][..], Stdio::null())
        } else {
            (&["exec", "--interactive"][..], Stdio::piped())
        };
        let mut run = Command::new("docker")
            .args(mode)
            .args(["--user", user])
            .args(proxy.iter().flat_map(|one| ["--env", one]))
            .arg(&self.0)
            .args(command)
            .stdin(stdin)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        if let Some(mut stdin) = run.stdin.take() {
            // A command that stops before it reads leaves a closed input, which is no failure here.
            let _ = stdin.write_all(input.as_bytes());
        }
        Ok(run.wait_with_output()?)
    }

    /// What a command says that must succeed.
    pub fn say(&self, command: &[&str]) -> TestResult<String> {
        let output = self.run("root", command, "")?;
        let errors = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{command:?}: {errors}");
        Ok(String::from_utf8(output.stdout)?.trim().to_owned())
    }

    /// What a command says that can fail.
    pub fn attempt(&self, user: &str, command: &[&str]) -> TestResult<Said> {
        let output = self.run(user, command, "")?;
        let said = [output.stdout, output.stderr].concat();
        Ok((output.status.code(), String::from_utf8(said)?))
    }

    /// Replaces the content of a file and keeps its mode.
    /// NOTE: the command counts, because Docker sometimes loses the end of an input, and `cat` then waits for it without an end.
    pub fn write(&self, path: &str, content: &str) -> TestResult {
        let command = format!("head -c {} > {path}", content.len());
        let output = self.run("root", &["sh", "-c", &command], content)?;
        assert!(output.status.success(), "cannot write {path}");
        Ok(())
    }

    /// The package brings only the program and its service, and the program needs no library of the Machine.
    /// `list` gives the files of the package, and `scripts` the names of the scripts that run as root with it.
    pub fn assert_has_only_a_static_program_and_its_service(
        &self,
        list: &str,
        [scripts, expected]: [&str; 2],
    ) -> TestResult {
        // The packages also name the folders of the system.
        let files = format!("for one in $({list}); do test -d $one || echo $one; done | sort");
        let expected_files = format!("{PROGRAM}\n{SERVICE}");
        assert_eq!(self.say(&["sh", "-c", &files])?, expected_files, "{list}");
        assert_eq!(self.say(&["sh", "-c", scripts])?, expected, "{scripts}");
        let mode = self.say(&["stat", "--format=%a %U %G", SERVICE])?;
        assert_eq!(mode, "644 root root", "{list}");
        let mode = self.say(&["stat", "--format=%a %U %G", PROGRAM])?;
        assert_eq!(mode, "755 root root", "{list}");
        // `ldd` fails for some static programs, so only its words count.
        let read = self.run("root", &["ldd", PROGRAM], "")?;
        let words = String::from_utf8([read.stdout, read.stderr].concat())?;
        let is_static = ["statically linked", "not a dynamic executable"]
            .iter()
            .any(|one| words.contains(one));
        assert!(is_static, "{list}: {words}");
        Ok(())
    }

    pub fn has_identity(&self) -> TestResult<bool> {
        let test = self.run("root", &["test", "-e", IDENTITY], "")?;
        Ok(test.status.success())
    }

    /// Joins as `echo '<proof>' | infra-agent join <address>` does.
    pub fn join(&self, user: &str, address: &str, proof: &str) -> TestResult<Said> {
        let command = ["infra-agent", "join", address];
        let output = self.run(user, &command, &format!("{proof}\n"))?;
        let said = [output.stdout, output.stderr].concat();
        let said = String::from_utf8(said)?;
        let secret = proof.rsplit('.').next().unwrap_or(proof);
        // No output in this message, because CodeQL refuses a secret in the output of a test too.
        assert!(!said.contains(secret), "the Agent showed the proof");
        Ok((output.status.code(), said))
    }

    /// Joins while the folder of the Agent is on a disk with less room than an identity needs.
    pub fn join_with_a_full_disk(&self, address: &str, proof: &str) -> TestResult<Said> {
        self.say(&["ln", "-s", FULL_DISK, FOLDER])?;
        let said = self.join("root", address, proof)?;
        self.say(&["rm", FOLDER])?;
        Ok(said)
    }
}
