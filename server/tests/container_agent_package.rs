//! The packages of the Agent, in containers that the test throws away: the real programs join. It runs only in CI.

#[expect(dead_code, reason = "the guard reads only a part of the contract")]
mod contract;
mod other_server;
#[expect(dead_code, reason = "the other test program uses the rest")]
mod pretend_agent;
#[expect(
    dead_code,
    unused_imports,
    reason = "the other test program uses the rest"
)]
mod running_infra;

use std::error::Error;
use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use aws_lc_rs::digest;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use other_server::{Identity, OtherServer};
use pretend_agent::{JOIN, Joined, PretendAgent, ask, chain, connect};
use rcgen::KeyPair;
use running_infra::{Browser, Infra};
use rustls::pki_types::CertificateDer;
use serde_json::json;
use uuid::Uuid;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const ROOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/..");
const UBUNTU: &str = "docker.io/library/ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09";
const ROCKY_LINUX: &str = "docker.io/rockylinux/rockylinux:9.9@sha256:bb5755f96bec05ff26165e779ec843d7167544be9e50770508f307019a6d05c4";
const IDENTITY: &str = "/var/lib/infra-agent/identity.json";
const AUTHORITY: &str = "SELECT certificate FROM machines.certificate_authorities";
const COUNTED: &str = "SELECT coalesce(sum(machine_count), 0)::bigint FROM machines.join_proofs";
const MACHINE: &str = "SELECT id FROM machines.machines WHERE name = $1";
const NOT_THE_SERVER: &str = "This is not the Server that made the proof.";

fn docker(arguments: &[&str]) -> TestResult<String> {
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

/// A container that stands for a Machine. It goes away with the test, and with it all that the Agent wrote.
struct Machine(String);

impl Drop for Machine {
    fn drop(&mut self) {
        if let Err(error) = docker(&["rm", "--force", "--volumes", &self.0]) {
            println!("the container is still there: {error}");
        }
    }
}

impl Machine {
    /// Installs the package. The network is the one of this computer, where the Server listens.
    fn start(image: &str, name: &str, ending: &str, install: &[&str]) -> TestResult<Self> {
        let package = package(ending)?;
        let options = ["run", "--detach", "--network", "host", "--hostname", name];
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
    fn say(&self, command: &[&str]) -> TestResult<String> {
        let output = self.run("root", command, "")?;
        let errors = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{command:?}: {errors}");
        Ok(String::from_utf8(output.stdout)?.trim().to_owned())
    }

    fn has_identity(&self) -> TestResult<bool> {
        let test = self.run("root", &["test", "-e", IDENTITY], "")?;
        Ok(test.status.success())
    }

    /// Joins as `echo '<proof>' | infra-agent join <address>` does. Gives the exit code and both outputs.
    fn join(&self, user: &str, address: &str, proof: &str) -> TestResult<(Option<i32>, String)> {
        let command = ["infra-agent", "join", address];
        let output = self.run(user, &command, &format!("{proof}\n"))?;
        let said = [output.stdout, output.stderr].concat();
        let said = String::from_utf8(said)?;
        let secret = proof.rsplit('.').next().unwrap_or(proof);
        // No output in this message, because CodeQL refuses a secret in the output of a test too.
        assert!(!said.contains(secret), "the Agent showed the proof");
        Ok((output.status.code(), said))
    }
}

/// Signs in and creates a proof, as the page does. Gives the browser and the proof.
async fn new_proof(infra: &Infra) -> TestResult<(Browser, String)> {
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

#[tokio::test]
async fn container_a_package_joins_a_machine() -> TestResult {
    let infra = Infra::start("package").await?;
    let (mut browser, proof) = new_proof(&infra).await?;
    let address = infra.agent_port.as_str();
    let deb_version = ["dpkg-query", "--show", "--showformat=${Version}"];
    let rpm_version = ["rpm", "--query", "--queryformat=%{VERSION}"];
    for (number, image, name, ending, install, version) in [
        (
            1,
            UBUNTU,
            "web-01",
            "deb",
            ["dpkg", "--install"],
            deb_version,
        ),
        (
            2,
            ROCKY_LINUX,
            "db-01",
            "rpm",
            ["rpm", "--install"],
            rpm_version,
        ),
    ] {
        let machine = Machine::start(image, name, ending, &install)?;
        // An upgrade compares the version of the package, and the program says its own.
        let version = machine.say(&[&version[..], &["infra-agent"]].concat())?;
        let program_version = machine.say(&["infra-agent", "--version"])?;
        assert_eq!(
            program_version,
            format!("infra-agent {version}"),
            "{ending}"
        );
        let program = machine.say(&["stat", "--format=%a %U %G", "/usr/bin/infra-agent"])?;
        assert_eq!(program, "755 root root", "{ending}");
        assert!(!machine.has_identity()?, "the package has an identity");

        // Without root, the Agent stops before it connects, so the proof is not used.
        let (code, said) = machine.join("1000:1000", address, &proof)?;
        assert_eq!(code, Some(1), "without root: {said}");
        let (code, said) = machine.join("root", address, "not-a-proof-of-infra")?;
        assert_eq!(code, Some(1), "no proof: {said}");
        assert!(!machine.has_identity()?, "a failed join left an identity");
        assert_eq!(infra.database.number(COUNTED).await?, number - 1);

        let (code, said) = machine.join("root", address, &proof)?;
        let expected = format!("This Machine joined Infra as {name}.");
        assert_eq!((code, said.trim()), (Some(0), expected.as_str()));
        assert_eq!(infra.database.number(COUNTED).await?, number);
        let modes = [
            "stat",
            "--format=%a %U %G",
            "/var/lib/infra-agent",
            IDENTITY,
        ];
        assert_eq!(machine.say(&modes)?, "700 root root\n600 root root");
        let id: Uuid = sqlx::query_scalar(MACHINE)
            .bind(name)
            .fetch_one(&infra.database.pool)
            .await?;
        let identity = machine.say(&["cat", IDENTITY])?;
        // No message has the file, because it has the private key.
        let has_both = identity.contains(address) && identity.contains(&id.to_string());
        assert!(has_both, "the file has another address or Machine");
        assert!(!identity.contains(&proof), "the file has the proof");

        // A second join on the same Machine changes nothing, here and at the Server.
        let (code, said) = machine.join("root", address, &proof)?;
        assert_eq!(code, Some(1), "{said}");
        assert!(said.contains(IDENTITY), "{said}");
        let is_same = machine.say(&["cat", IDENTITY])? == identity;
        assert!(is_same, "the second join changed the identity");
        assert_eq!(infra.database.number(COUNTED).await?, number);
    }
    let listed = browser.get("/api/v1/machines").await?.json()?;
    let names: Vec<_> = listed["machines"]
        .as_array()
        .into_iter()
        .flatten()
        .collect();
    let names: Vec<_> = names.iter().map(|one| &one["name"]).collect();
    assert_eq!(names, ["web-01", "db-01"]);
    infra.stop_without_a_secret_in_the_log(&[proof]).await
}

/// With more than one thread, because the pretend Server answers while the test waits for the Agent.
#[tokio::test(flavor = "multi_thread")]
async fn container_the_proof_of_another_server_sends_nothing() -> TestResult {
    let infra = Infra::start("other_server").await?;
    let (_, proof) = new_proof(&infra).await?;
    let authority: Vec<u8> = sqlx::query_scalar(AUTHORITY)
        .fetch_one(&infra.database.pool)
        .await?;
    let install = ["dpkg", "--install"];
    let machine = Machine::start(UBUNTU, "web-01", "deb", &install)?;

    // The control: the Agent sends its request to a pretend Server that made the proof, so the counts below can fail.
    let trusted = Identity::of_another_authority()?;
    let its_authority = trusted.chain.last().ok_or("no authority")?;
    let hash = digest::digest(&digest::SHA256, its_authority);
    let secret = proof.rsplit('.').next().ok_or("no secret")?;
    let its_proof = format!("infra-agent.{}.{secret}", URL_SAFE_NO_PAD.encode(hash));
    let server = OtherServer::start(&trusted).await?;
    let (code, said) = machine.join("root", &server.address, &its_proof)?;
    assert_eq!(code, Some(1), "no answer: {said}");
    assert!(!said.contains(NOT_THE_SERVER), "{said}");
    assert!(said.contains("possibly added this Machine"), "{said}");
    let received = server.received().await?.ok_or("nobody connected")?;
    let is_a_join = received.starts_with(format!("POST {JOIN} HTTP/1.1\r\n").as_bytes());
    assert!(is_a_join, "the Agent sent {} bytes", received.len());

    // An Agent of this Server, whose certificate and key somebody took from its Machine.
    let agent = PretendAgent::new()?;
    let body = agent.body(&proof, "db-01").to_string();
    let answer = ask(&infra.agent_port, &authority, "POST", JOIN, &body).await?;
    let joined = Joined::read(&answer)?;
    let of_an_agent = [joined.certificate, joined.authority].map(CertificateDer::from);
    // Everybody who connects sees the true certificates, but nobody else has their key.
    let seen = chain(&connect(&infra.agent_port, &authority).await?)?;
    for (name, identity) in [
        ("another authority", Identity::of_another_authority()?),
        (
            "the true certificates with another key",
            Identity {
                chain: seen,
                key: KeyPair::generate()?,
            },
        ),
        (
            "the certificate of an Agent",
            Identity {
                chain: of_an_agent.to_vec(),
                key: agent.key,
            },
        ),
    ] {
        let server = OtherServer::start(&identity).await?;
        let (code, said) = machine.join("root", &server.address, &proof)?;
        assert_eq!(code, Some(1), "{name}: {said}");
        assert!(said.contains(NOT_THE_SERVER), "{name}: {said}");
        let received = server.received().await?.ok_or("nobody connected")?;
        assert_eq!(received.len(), 0, "{name}: bytes of the request");
        assert!(!machine.has_identity()?, "{name}");
        assert_eq!(infra.database.number(COUNTED).await?, 1, "{name}");
    }

    // The same proof and the same Machine join the true Server, so each refusal above had the cause that its name says.
    let (code, said) = machine.join("root", &infra.agent_port, &proof)?;
    assert_eq!(code, Some(0), "{said}");
    assert_eq!(infra.database.number(COUNTED).await?, 2);
    infra.stop_without_a_secret_in_the_log(&[proof]).await
}

/// The Server keeps no Agent file, so nobody can change what a Machine installs through it.
#[test]
fn container_the_image_has_no_agent_file() -> TestResult {
    let dockerfile = format!("{ROOT}/deploy/Dockerfile");
    let image = docker(&["build", "--quiet", "--file", &dockerfile, ROOT])?;
    let container = Machine(docker(&["create", &image])?);
    let archive = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("{}.tar", Uuid::now_v7()));
    let to = archive.to_str().ok_or("the path is no text")?;
    docker(&["export", "--output", to, &container.0])?;
    let listed = Command::new("tar")
        .args(["--list", "--file", to])
        .output()?;
    std::fs::remove_file(&archive)?;
    assert!(listed.status.success(), "tar cannot read the image");
    let files = String::from_utf8(listed.stdout)?;
    // Without the Server and its interface in it, this is not the image and proves nothing.
    for known in ["infra-server", "web/index.html"] {
        assert!(files.lines().any(|file| file == known), "no {known}");
    }
    let is_agent_file = |file: &&str| {
        file.contains("infra-agent") || file.ends_with(".deb") || file.ends_with(".rpm")
    };
    let found: Vec<_> = files.lines().filter(is_agent_file).collect();
    assert_eq!(found, [""; 0]);
    Ok(())
}
