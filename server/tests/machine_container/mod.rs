//! A container that stands for a Machine, with the package of the Agent in it. The test throws it away.

use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use uuid::Uuid;

use crate::TestResult;

pub const ROOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/..");
pub const FOLDER: &str = "/var/lib/infra-agent";
pub const IDENTITY: &str = "/var/lib/infra-agent/identity.json";
const PROGRAM: &str = "/usr/bin/infra-agent";
/// Each Machine finds this computer with this name.
pub const NAME_OF_INFRA: &str = "infra.test";
const FULL_DISK: &str = "/full";

pub fn docker(arguments: &[&str]) -> TestResult<String> {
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
fn package(ending: &str) -> TestResult<PathBuf> {
    // Each test is a process of its own, and two builds would write the same files.
    let folder = Path::new(env!("CARGO_TARGET_TMPDIR"));
    let lock = File::create(folder.join("package-agent.lock"))?;
    lock.lock()?;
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

    /// Installs the package. The network is the one of this computer, where the Server listens.
    pub fn start(image: &str, name: &str, ending: &str, install: &[&str]) -> TestResult<Self> {
        let package = package(ending)?;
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
        let machine = Self(docker(&[&options[..], &[image, "sleep", "1800"]].concat())?);
        let inside = format!("/package.{ending}");
        let source = package.to_str().ok_or("the path is no text")?;
        docker(&["cp", source, &format!("{}:{inside}", machine.0)])?;
        std::fs::remove_file(&package)?;
        machine.say(&[install, &[&inside]].concat())?;
        Ok(machine)
    }

    /// NOTE: the environment names a proxy that is not there, because the Agent must never use one. Podman copies the
    /// exceptions of this computer into a container, and with them the proxy would prove nothing.
    fn run(&self, user: &str, command: &[&str], input: &str) -> TestResult<Output> {
        let proxy = ["HTTPS_PROXY=http://127.0.0.1:1", "NO_PROXY=", "no_proxy="];
        let mut run = Command::new("docker")
            .args(["exec", "--interactive", "--user", user])
            .args(proxy.iter().flat_map(|one| ["--env", one]))
            .arg(&self.0)
            .args(command)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let mut stdin = run.stdin.take().ok_or("no standard input")?;
        // A command that stops before it reads leaves a closed input, which is no failure here.
        let _ = stdin.write_all(input.as_bytes());
        drop(stdin);
        Ok(run.wait_with_output()?)
    }

    /// What a command says that must succeed.
    pub fn say(&self, command: &[&str]) -> TestResult<String> {
        let output = self.run("root", command, "")?;
        let errors = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{command:?}: {errors}");
        Ok(String::from_utf8(output.stdout)?.trim().to_owned())
    }

    /// The package brings only the program, and the program needs no library of the Machine.
    /// `list` gives the files of the package, and `scripts` what runs as root with an installation or a removal.
    pub fn assert_has_only_a_static_program(&self, list: &str, scripts: &str) -> TestResult {
        // The packages also name the folders of the system.
        let files = format!("for one in $({list}); do test -d $one || echo $one; done");
        assert_eq!(self.say(&["sh", "-c", &files])?, PROGRAM, "{list}");
        assert_eq!(self.say(&["sh", "-c", scripts])?, "", "{scripts}");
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
