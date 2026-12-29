//! The Agent on a real virtual machine of each distribution: SELinux, the real systemd, the boot menu and a reboot.
//! NOTE: `mise run check:machines` starts these tests. Neither the gate nor CI does.

#[expect(dead_code, reason = "the guard reads only a part of the contract")]
mod contract;
#[expect(dead_code, reason = "the tests in containers use the rest")]
mod machine_container;
mod on_a_system;
mod rpm_packages;
#[expect(
    dead_code,
    unused_imports,
    reason = "the tests in containers use the rest"
)]
mod running_infra;
mod virtual_machine;

use std::error::Error;
use std::path::PathBuf;

use on_a_system::{Family, works_on};
use virtual_machine::Image;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

/// The address of an image of RHEL on this computer, because Red Hat gives it only to people with an account.
const RHEL_IMAGE: &str = "INFRA_RHEL_IMAGE";

#[tokio::test(flavor = "multi_thread")]
async fn machine_rocky_linux() -> TestResult {
    let image = Image {
        url: "https://dl.rockylinux.org/pub/rocky/9/images/x86_64/Rocky-9-GenericCloud-Base-9.9-20261112.0.x86_64.qcow2",
        sha256: "4f88f4209de50813d8054ab97309e7169a580206a0c4ea04f375d36c4846d50e",
    };
    works_on("rocky", Family::Rpm, &image.file()?).await
}

#[tokio::test(flavor = "multi_thread")]
async fn machine_almalinux() -> TestResult {
    let image = Image {
        url: "https://repo.almalinux.org/almalinux/10/cloud/x86_64/images/AlmaLinux-10-GenericCloud-10.3-20261207.0.x86_64.qcow2",
        sha256: "b8efabfc602bc911b9345a004906b4bcc42e8ef164f9f207076ccd3305020c78",
    };
    works_on("almalinux", Family::Rpm, &image.file()?).await
}

#[tokio::test(flavor = "multi_thread")]
async fn machine_oracle_linux() -> TestResult {
    let image = Image {
        url: "https://yum.oracle.com/templates/OracleLinux/OL8/u10/x86_64/OL8U10_x86_64-kvm-b287.qcow2",
        sha256: "cf9eb243b7390311f1e2896e3e6849241e521e6592c8be9907956e3a6cee1f0c",
    };
    works_on("ol", Family::Rpm, &image.file()?).await
}

#[tokio::test(flavor = "multi_thread")]
async fn machine_amazon_linux() -> TestResult {
    let image = Image {
        url: "https://cdn.amazonlinux.com/al2023/os-images/2023.12.20261219.0/kvm/al2023-kvm-2023.12.20261219.0-kernel-6.1-x86_64.xfs.gpt.qcow2",
        sha256: "b6cecd47f1f5c4012c490d6a975fa6135e71eb603b73793d8be6c7163ebd02ff",
    };
    works_on("amzn", Family::Rpm, &image.file()?).await
}

#[tokio::test(flavor = "multi_thread")]
async fn machine_rhel() -> TestResult {
    let image = std::env::var_os(RHEL_IMAGE).ok_or(format!("{RHEL_IMAGE} is not set"))?;
    works_on("rhel", Family::Rpm, &PathBuf::from(image)).await
}

#[tokio::test(flavor = "multi_thread")]
async fn machine_ubuntu() -> TestResult {
    let image = Image {
        url: "https://cloud-images.ubuntu.com/releases/noble/release-20261213/ubuntu-24.04-server-cloudimg-amd64.img",
        sha256: "ce8aacfc51dca2628edf87901336f21d0443bb9961d8523e727f33d76c2c77e2",
    };
    works_on("ubuntu", Family::Deb, &image.file()?).await
}

#[tokio::test(flavor = "multi_thread")]
async fn machine_debian() -> TestResult {
    let image = Image {
        url: "https://cloud.debian.org/images/cloud/trixie/20261217-2695/debian-13-genericcloud-amd64-20261217-2695.qcow2",
        sha256: "439392024a2d372cd83d32f115196f3eec70436ae98a5d3adbf3f9232b1b4369",
    };
    works_on("debian", Family::Deb, &image.file()?).await
}
