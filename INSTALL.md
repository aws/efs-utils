# Install from a Package Repository or Manager

## Install Pre-built efs-utils

For supported distributions (see [README](README.md)), you can install a pre-built efs-utils

```bash
curl https://amazon-efs-utils.aws.com/efs-utils-installer.sh | sudo sh -s -- --install
```

## For Amazon Linux distributions

For Amazon Linux users, the simplest way to install `efs-utils` is from Amazon's repositories:

```bash
sudo yum -y install amazon-efs-utils
```

## Install via AWS Systems Manager Distributor
You can use AWS Systems Manager Distributor to automatically install or update `amazon-efs-utils`. For more information, see [Using AWS Systems Manager to automatically install or update Amazon EFS clients](https://docs.aws.amazon.com/efs/latest/ug/manage-efs-utils-with-aws-sys-manager.html). Prerequisites for using AWS Systems Manager Distributor to install or update amazon-efs-utils include:

1.	AWS Systems Manager agent is installed on the distribution (pre-installed on `Amazon Linux` and `Ubuntu`; for other distributions, see [install AWS Systems Manager agent on Linux EC2 instance](https://docs.aws.amazon.com/systems-manager/latest/userguide/sysman-install-ssm-agent.html)).

2. Instance is attached with IAM role with AWS managed policy `AmazonElasticFileSystemsUtils`, this policy will enable your instance to be managed by
 AWS Systems Manager agent, also it contains permissions to support specific features.

## For macOS Tahoe, Sequoia, Sonoma, and Ventura distributions

For EC2 Mac instances running macOS Tahoe, Sonoma, or Ventura, you can install amazon-efs-utils from the [homebrew-aws](https://github.com/aws/homebrew-aws) repository. This is supported on only EC2 instances, not for local Mac computers. macOS is unsupported for S3 file systems.
```bash
brew install amazon-efs-utils
```

This installs amazon-efs-utils in:
- Intel Macs: `/usr/local/Cellar/amazon-efs-utils`
- Apple Silicon Macs: `/opt/homebrew/Cellar/amazon-efs-utils`

Follow the instructions in caveats when using efs-utils on EC2 Mac instance for the first time. To check the package caveats run the command below:
```bash
brew info amazon-efs-utils
```

# Building efs-utils from Source

This guide provides detailed instructions for building `efs-utils` from source on various Linux distributions.

Building from source requires Rust 1.94.1+, Cargo, Go 1.17.13+, CMake 3.5+, GCC/G++, and Perl. See [Building efs-utils from Source](#building-efs-utils-from-source) below for detailed build instructions for your distribution.

## Build Prerequisites

Building efs-utils v3.0+ requires the following dependencies:

* `rust` 1.94.1+
* `cargo`
* `go` 1.17.13+
* `perl`
* `cmake` 3.5+
* `gcc` and `g++` (or `gcc-c++`)
* `make`
* `git`

**Recommended Resource Size:** minimum 2 vCPUs, 4GB RAM to ensure sufficient resources for compilation. In AWS EC2, use t3.medium or larger.

## Installing Rust and Cargo

Update to the latest version of cargo and rust, which can be done through rustup:

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
. "$HOME/.cargo/env"
```

## Installing Go

Ensure you have Go 1.17.13 or later is installed and configured on your system.
Some distributions provide Go packages through package manager, but they may have outdated versions.
```bash
# Try installing from package manager (may not be available or have outdated go version)
# RPM-based
sudo yum update -y
sudo yum -y install golang

# OpenSUSE/SLES
sudo zypper refresh
sudo zypper install -y go

# DEB-based
sudo apt-get update
sudo apt-get -y install golang

# Verify Go 1.17.13 or later is installed
go version
```

Refer to the official [Go documentation](https://go.dev/doc/install) for detailed installation instructions of latest Go version.

## GCC Version Requirements

efs-utils builds with the distribution's default GCC when its `src/Cargo.lock` pins `aws-lc-fips-sys` 0.14 or later. To check the version a source tree pins:

```bash
grep -A1 'name = "aws-lc-fips-sys"' src/Cargo.lock
```

**For a tree that pins `aws-lc-fips-sys` 0.13, on distributions with GCC 14 or later (Debian 13, Fedora 41/42, RHEL 10, openSUSE Tumbleweed, openSUSE Leap 16):**

The AWS-LC FIPS module in `aws-lc-fips-sys` 0.13 requires GCC version 13 or earlier. If your distribution uses GCC 14 or later by default, you'll need to use GCC 13 instead. If package manager does not provide GCC version 13 or earlier, follow [instruction](https://gcc.gnu.org/install/) to install desired version of GCC.

```bash
# Install GCC 13 (if not already installed)
# For Debian 13
sudo apt-get install -y gcc-13 g++-13

# For Fedora 41
sudo yum -y install gcc13 gcc13-c++

# For openSUSE Tumbleweed
sudo zypper install -y gcc13 gcc13-c++

# For Fedora 42, package manager does not provide GCC 13 or earlier
# Follow offical GCC instruction to install desired version of GCC
# https://gcc.gnu.org/install/

# Set GCC 13 as the compiler for the build
export CC=gcc-13
export CXX=g++-13
# Then proceed with the normal build steps
```

**RHEL 10, for a tree that pins `aws-lc-fips-sys` 0.13, use clang**

```bash
# Install clang
sudo dnf install -y clang

# Set clang as the compiler for the build
export CC=clang
export CXX=clang++
export CFLAGS="-Wno-unused-command-line-argument"
export CXXFLAGS="-Wno-unused-command-line-argument"
```

**Ubuntu 20.04, upgrade to use gcc-10 and g++-10**

```bash
# Install GCC 10
sudo apt-get -y install gcc-10 g++-10

# Set GCC 10 as the compiler for the build
export CC=gcc-10
export CXX=g++-10
```

**Note:** Alternatively, you can set the system default compiler using `update-alternatives` (requires sudo and affects all applications)

## CMake version requirement ##

Building AWS-LC requires CMake 3.5 or later. CMake is typically available through the standard package manager.

**Amazon Linux 2 specific:**

Install `cmake3` instead of `cmake`:

```bash
sudo yum -y install cmake3
```

## RPM-based Distributions

`make rpm` builds with the distribution's `rust` and `cargo` packages. Where those are older than the Rust version in [Build Prerequisites](#build-prerequisites) (check with `rustc --version` after installing them), leave `rust cargo` out of the install command below, install Rust with rustup as in [Installing Rust and Cargo](#installing-rust-and-cargo), and run `make rpm-without-system-rust` instead of `make rpm`.

### RHEL/CentOS/Amazon Linux/Fedora

```bash
sudo yum -y install git rpm-build make rust cargo openssl-devel gcc gcc-c++ cmake3 wget perl # remove gcc gcc-c++ here if you already installed a compatible version following GCC Version Requirements instruction
git clone https://github.com/aws/efs-utils
cd efs-utils
make rpm
sudo yum -y install build/amazon-efs-utils*rpm
```

### OpenSUSE/SLES

```bash
sudo zypper refresh
sudo zypper install -y git binutils rpm-build make rust cargo libopenssl-devel gcc gcc-c++ cmake3 wget perl # remove gcc gcc-c++ here if you already installed a compatible version following GCC Version Requirements instruction, if you encounter "Choose from above solutions.." in this step, remove -y flag and choose manually.
git clone https://github.com/aws/efs-utils
cd efs-utils
make rpm
sudo zypper --no-gpg-checks install -y build/amazon-efs-utils*rpm
```

## DEB-based Distributions

### Debian/Ubuntu

The `rustc` packages of Debian and Ubuntu are older than the Rust version in [Build Prerequisites](#build-prerequisites), so install Rust with rustup first, as in [Installing Rust and Cargo](#installing-rust-and-cargo). `build-deb.sh` builds with the `cargo` on your `PATH`.

```bash
sudo apt-get update
sudo apt-get -y install git binutils libssl-dev pkg-config gettext make gcc g++ cmake wget perl # remove gcc g++ here if you already installed a compatible version following GCC Version Requirements instruction
git clone https://github.com/aws/efs-utils
cd efs-utils
./build-deb.sh
sudo apt-get -y install ./build/amazon-efs-utils*deb
```

## Common Build Issues

### OpenSUSE repository errors ###

If you encounter repository errors like `File './suse/noarch/bash-completion-2.11-2.1.noarch.rpm' not found on medium 'http://download.opensuse.org/tumbleweed/repo/oss/'` during installation of `git`, run the following commands to re-add repo OSS and NON-OSS, then run the install script above again.

```bash
sudo zypper ar -f -n OSS http://download.opensuse.org/tumbleweed/repo/oss/ OSS
sudo zypper ar -f -n NON-OSS http://download.opensuse.org/tumbleweed/repo/non-oss/ NON-OSS
sudo zypper refresh
```

### `make rpm` fails due to "feature `edition2021` is required" ###

Update rust and cargo. To install a new version of rust and cargo, run
```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
. "$HOME/.cargo/env"
```

### `make rpm` fails due to "rustc X.X.X is not supported by the following packages" ###

Your system Rust is older than 1.94.1. Remove the system Rust, install via rustup, and build with `make rpm-without-system-rust`:
```bash
sudo yum remove -y cargo rust
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
. "$HOME/.cargo/env"
make rpm-without-system-rust
```

### You installed a new version of rust with the above command, but your system is still using the rust installed by the package manager ###

When installing rust with the rustup script above, the script will fail if it detects a rust already exists on the system.
Un-install the package manager's rust, and re-install rust through rustup. Once done, you will need to install rust through the package manager again to satisfy
the RPM's dependencies.
```bash
yum remove cargo rust
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
yum install cargo rust
. "$HOME/.cargo/env"
```

### When you run `make rpm`, compilation of efs-proxy fails due to `error: linker cc not found` ###

Make sure that you have a linker installed on your system. For example, on Amazon Linux or RHEL, install gcc with
```bash
yum install gcc
```

**When you run `make rpm`, compilation of efs-proxy fails due to `Missing dependency: Go is required for FIPS. Missing dependency: cmake` or `CMake 3.5...3.31 or higher is required.  You are running version 2.8.12.2`**:

Make sure you have installed go and cmake3. On Amazon Linux or RHEL, install the necessary dependencies with
```bash
yum install go cmake3 gcc gcc-c++
```

### Installation Issue - Failed Build Dependencies ###

If rust dependencies was installed using rustup and the package manager does not have a rust and/or cargo package installed, you may see an error like this.

```
error: Failed build dependencies:
    cargo is needed by amazon-efs-utils-3.1.0-1.el8.x86_64
    rust is needed by amazon-efs-utils-3.1.0-1.el8.x86_64
```

In this case, the 'make rpm' command in the installation script above should be replaced by 'make rpm-without-system-rust' to remove the rpmbuild dependency check.

### AWS-LC FIPS module build issue: WARNING: FIPS build is known to fail on GCC >= 14 ###

This applies to a tree that pins `aws-lc-fips-sys` 0.13. On Debian 13, Fedora 41/42, RHEL 10, and openSUSE Tumbleweed, the default GCC version is 14 or later; follow the instructions in GCC Version Requirements to install a compatible GCC version.

### AWS-LC FIPS module build issue: Your compiler (cc) is not supported due to a memcmp related bug reported ###

For Ubuntu 20.04, GCC installed from package manager on Ubuntu 20.04 show this error during build, follow instructions in GCC Version Requirements to install a compatiable GCC version.

### efs-proxy aborts at startup with `<jemalloc>: Unsupported system page size` ###

efs-proxy allocates through jemalloc, which fixes its page size at compile time and compares it
against the kernel's page size at startup. A binary compiled where pages are 4 KiB aborts on a
kernel with larger pages. This affects 64-bit ARM, because x86_64 has a single 4 KiB page size.

Check the kernel that will run efs-utils:

```bash
getconf PAGESIZE
```

RHEL 8 on arm64 reports 65536, and SUSE ships a `kernel-64kb` package alongside its 4 KiB default.
Amazon Linux 2, Amazon Linux 2023, RHEL 9, RHEL 10, Debian 12, Ubuntu 22.04, Ubuntu 24.04, Ubuntu 26.04 and the
SLES 15 SP6 default kernel report 4096.

4096 needs no extra step. For 16384 or 65536, build from source and set the page size explicitly:

```bash
JEMALLOC_SYS_WITH_LG_PAGE=16 make rpm
```

Use the same variable with `./build-deb.sh` on DEB-based distributions. One binary built this way
covers 4 KiB, 16 KiB and 64 KiB kernels.


## Running Tests

After building from source, you can run the test suite:

1. Set up a virtualenv:

```bash
virtualenv ~/.envs/efs-utils
source ~/.envs/efs-utils/bin/activate
pip install -r requirements.txt
```

2. Run tests:

```bash
make test
```

## Verifying Installation

After installation, verify efs-utils is working:

```bash
mount.efs --version
```

## Next Steps

See the main [README](README.md) for usage instructions and configuration options.
