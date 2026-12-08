# snphost

`snphost` is a Command Line Interface (CLI) utility designed for administrators managing AMD SEV-SNP enabled host systems. This tool facilitates interaction with the AMD SEV-SNP firmware device, enabling various operations such as certificate management and attestation processes.

- [Usage](#usage)
  - [1. help](#1-help)
  - [2. export](#2-export)
  - [3. import](#3-import)
  - [4. ok](#4-ok)
  - [5. fetch](#5-fetch)
  - [6. show](#6-show)
  - [7. commit](#7-commit)
  - [8. config](#8-config)
  - [9. verify](#9-verify)
  - [10. vlek-load](#10-vlek-load)
- [Building](#building)
  - [Ubuntu Dependencies](#ubuntu-dependencies)
  - [RHEL and its compatible distributions Dependencies](#rhel-and-its-compatible-distributions-dependencies)
  - [openSUSE and its compatible distributions Dependencies](#opensuse-and-its-compatible-distributions-dependencies)
- [Common Workflows](#common-workflows)
- [Reporting Bugs](#reporting-bugs)

## Usage

### 1. `help`

Every `snphost` command and subcommand comes with a `--help` option that provides a description of its usage.

**Usage:**

```bash
snphost --help
```

or for a specific subcommand:

```bash
snphost <subcommand> --help
```

### 2. `export`

Deserializes a GHCB formatted cert chain file into individual certificates. The user must specify the desired encoding format (`der` or `pem`) for the certificates, the file where the `GHCB` cert chain is stored in, and the target directory path where to store the deserialized certs. This command is useful for looking at the individual certs that will be used for an extended attestation.

**Usage:**

```bash
snphost export [der|pem] CERT-FILE DIR-PATH
```

**Example:**

```bash
snphost export pem ghcb-certs.bin ./certs
```

### 3. `import`

Converts a certificate chain into a GHCB formatted file for extended attestation. This formatted file can then be provided to QEMU to perform extended attestation on guests. Currently, only the `ASK`, `ASVK`, `ARK`, `VCEK`, and `VLEK` certificates are supported for serialization.

**Usage:**

```bash
snphost import DIR-PATH CERT-FILE
```

**Example:**

```bash
snphost import ./certs ghcb-certs.bin
```
### 4. `ok`

Probes host system to confirm SEV-SNP support.

**Usage:**

```sh
snphost ok
```

### 5. `fetch`

Command to request certificates from the KDS.

**Usage:**

```bash
snphost fetch <subcommand>
```

**Subcommands:**

#### 1. `ca` 

Fetches the Certificate Authority (CA) chain corresponding to the host CPU generation and writes the encoded certificates to the specified directory. Users must specify the desired encoding format (`der` or `pem`). The `--endorser` argument specifies the type of endorsement certificate chain to pull, either VCEK or VLEK (Defaults to VCEK)

**Usage:**

```bash
snphost fetch ca [der|pem] DIR-PATH [--endorser vcek|vlek]
```

**Example:**

```bash
snphost fetch ca pem ./certs -e vcek
```

#### 2. `vek`

Fetches the Versioned Endorsement Key (VEK) corresponding to the host CPU generation and writes the encoded certificate to the specified directory. Users must specify the desired encoding format (`der` or `pem`). The URL of the VEK can be explicitly set. If not explicitly set, the URL will be generated based on firmware data.

**Usage:**

```bash
snphost fetch vek [der|pem] DIR-PATH [url] [--endorser vcek|vlek] [--client-cert <CERT-PATH>] [--private-key <KEY-PATH>]
```

**Example:**

```bash
snphost fetch vek pem ./certs --endorser vcek
```

#### 3. `crl`
Fetches the latest Certificate Revocation List (CRL) for the host CPU generation. The `--endorser` argument specifies the type of attestation signing key (defaults to VCEK).

```sh
snphost fetch crl DIR-PATH [--endorser vcek|vlek]
```

**Example:**

```bash
snphost fetch crl ./crl-dir -e vcek
```

#### 4. `hashsticks`
Fetches the VLEK hashsticks for the machines with identical host CPU generation and the reported TCB version as the host, then saves them to a file called "hashsticks". Users must specify the path to client certificate and the client private key. If there is no `--hwid ${hwid}` or `--json /path/to/json` option specified, the command downloads and prepares the binary VLEK hashstick for the machine running this command unless option `--result ${filename}` is used, which saves the unprocessed KDS response to as `${filename}` under directory `${CERT-PATH}` instead. If option `--hwid ${hwid}` is specified, the command downloads and prepares the VLEK hashstick for the specified hwid. Unprocessed KDS response are also available through option `--result ${filename}`, no binary hashstick will be saved. If option `--json /path/to/json` is specified, the command uses the provided file, which contains a list of hwid whose hashsticks will be fetched, as the request body to query KDS. Unlike no option or `--hwid ${hwid}` option, the whole response from the server will be saved. Users will need to process the response themselves. Users may still use option `--result <filename>` to change the name of the output file. Option `--hwid` and `--json` are mutually exclusive. 

```sh
snphost fetch hashsticks DIR-PATH CERT-PATH KEY-PATH [--hwid <hwid>] [--json <hwid-json>] [--result <filename>]
```
A hwID JSON is needed for option `--json` should contain a JSON structure with an array of hwIDs, an example can be found below
```console
"hwids": [
    "29ea45c..b9a451",
    "46e2c6e..11364f",
]

```

**Example:**

```bash
snphost fetch hashsticks ./hashsticks-dir ./client-cert.pem ./client.key
```

### 6. `show`
Display information about the SEV-SNP platform.

**Usage:**
```sh
snphost show <subcommands>
```

**Subcommands:**

#### 1. `guests`
Lists all active guests.

**Usage:**
```sh
snphost show guests
```

#### 2. `identifier`
Displays the unique CPU identifier.

**Usage:**
```sh
snphost show identifier
```

#### 3. `tcb`
Shows the current platform and reported Trusted Computing Base (TCB) version.

**Usage:**
```sh
snphost show tcb [--output <default|json>]
```

Use `--output json` (or `-o json`) to print the TCB versions as JSON:
```sh
snphost show tcb -o json
```
```json
{
  "platform_tcb": {
    "bootloader": 10,
    "fmc": null,
    "microcode": 88,
    "snp_fw": 23,
    "tee": 0
  },
  "reported_tcb": {
    "bootloader": 9,
    "fmc": null,
    "microcode": 88,
    "snp_fw": 23,
    "tee": 0
  }
}
```

#### 4. `vcek-url`
Displays the URL for fetching VCEK.

**Usage:**
```sh
snphost show vcek-url
```

#### 5. `vlek-url`
Displays the URL for fetching VLEK.

**Usage:**
```sh
snphost show vlek-url
```

#### 6. `hashsticks-url`
Displays the URL for fetching VLEK hashsticks.

**Usage:**
```sh
snphost show hashsticks-url
```

#### 7. `version`

Prints the platform's SEV-SNP firmware version`.

**Usage:**
```sh
snphost show version
```

#### 8. `processor`
Prints the host processor brand string, detected generation, CPUID family, model and stepping, and PkgType (socket). This only reads CPUID, so it works on hosts without a SEV device. If the processor is not recognized, the generation is shown as `unknown` along with the reason, and the raw values are still printed.

**Usage:**
```sh
snphost show processor
```

**Example output:**
```
Processor:  AMD EPYC 9996 256-Core Processor
Generation: Venice
Family:     0x1A
Model:      0x51
Stepping:   0x0
PkgType:    0x2
```

### 7. `commit`
This command commits the current firmware and SNP platform config versions to the PSP.

**Note: This can't be undone and will not allow rollbacks to older versions.**

**Usage:**
```sh
snphost commit
```

### 8. `config`
Subcommands to manage the host machine's configuration.

**Usage:**
```sh
snphost config <subcommand>
```

**Subcommands**

#### 1. `set`
This command allows the user to change the config of the SNP platform. The user can provide the desired versions of the different TCB paramerters they would like to modify. The command will change the reported values by the PSP. In order to have this changes commited, the user would have to use snphost commit. The user can also provide a new mask-chip value that will change the mask chip bit field values in the config. 

**Usage:**
```sh
snphost config set [--tee TEE] [--snp-fw SNP-FW] [--mask-chip MASK-CHIP] [--bootloader BOOTLOADER] [--microcode MICROCODE] [--fmc FMC]
```

Pass only the fields to change. Omitted fields keep their current reported values.

| Flag           | Milan, Genoa, Bergamo, Siena | Turin, Sorano | Venice |
|----------------|:----------------------------:|:-------------:|:------:|
| `--tee`        | ✓                            | ✓             | ✓      |
| `--snp-fw`     | ✓                            | ✓             | ✓      |
| `--mask-chip`  | ✓                            | ✓             | ✓      |
| `--bootloader` | ✓                            | ✓             |        |
| `--microcode`  | ✓                            | ✓             |        |
| `--fmc`        |                              | ✓             | ✓      |

A blank cell means the flag is rejected for that generation, for example `invalid field bootloader for Venice`.

**Example:**
```sh
snphost config set --bootloader 10
```

#### 2.`reset`
This command resets the SEV-SNP platform. This will clear all persistent data managed by the platform and reset the platform configuration to its last committed version.

**Usage:**
```sh
snphost config reset 
```

**Example:**
```sh
snphost config reset
```

### 9. `verify`

Verify components that can be used in different SNP attestation workflows.

**Usage:**
```sh
snphost verify <subcommand>
```

**Subcommands:**

#### 1. `certs`
Verifies a certificate chain to make sure the correct signatures are applied to each certificate in the chain.

**Usage:**
```bash
snphost verify certs DIR-PATH
```

**Example:**
```bash
snphost verify ./certs
```

#### 2.  `vlek-hashtick`
Verifies thet the TCB values in a vlek-hashstick are valid. This let's a user know that the provided hashstick is valid before trying to loaded in the system.

**Usage:**
```bash
snphost verify vlek-hashtick HASHSTICK-PATH
```

**Example:**
```bash
snphost verify vlek-hashtick hashstick.bin
```

### 10. `vlek-load`
Loads a vlek-hashstick binary into the system so that users can do attestation with a valid VLEK.

**Usage:**
```bash
snphost vlek-load HASHSTICK-FILE
```

**Example:**
```bash
snphost vlek-load hashstick.bin
```

## Building

Some packages may need to be installed on the host system in order to build snphost.

```bash
#Rust Installation
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
source "$HOME/.cargo/env"
```

### Ubuntu Dependencies

```bash
sudo apt install build-essential
```

### RHEL and its compatible distributions Dependencies

```bash
sudo dnf groupinstall "Development Tools" "Development Libraries"
```

### openSUSE and its compatible distributions Dependencies

```bash
sudo zypper in -t pattern "devel_basis"
```

After installing the necessary dependencies, clone the `snphost` repository and build the project:

```bash
git clone https://github.com/virtee/snphost.git
cargo build --release
cd snphost/target/release
```

The compiled binary will be located in the `target/release` directory.

## Common Workflows

This section outlines common workflows for configuring and using `snphost` effectively on a host system with AMD SEV-SNP enabled.

### 1. Changing the SNP Configuration

To change the configuration of the SNP firmware, use the `config set` command followed by `commit`.

**Usage:**
```bash
snphost config set --bootloader BOOTLOADER
```

Pass only the flags you want to change. Each flag changes only its own field, and the other reported values stay as they are. The table under `config set` in the Usage section lists which flags each generation accepts.

This command is used to configure the TCB parameters and the Mask Chip value for the AMD SEV-SNP platform. The configuration consists of two main parts: setting the TCB values and setting the Mask Chip value.

#### Part 1. TCB Parameters

To view the current values of these fields, you can run:
```bash
snphost show tcb
```

**Example Output:**

```bash
Reported TCB: TCB Version:
  Microcode:   25
  SNP:         23
  TEE:         0
  Boot Loader: 10
  FMC:         None

Platform TCB: TCB Version:
  Microcode:   25
  SNP:         23
  TEE:         0
  Boot Loader: 10
  FMC:         None
```
With the config set command, you can change these values to an older version, but not to a newer version. Attempting to set a newer version will result in a failure.
Further, the config set command will change the Reported TCB. The Platform TCB will change only when you commit your changes.

#### Part 2. Mask Chip ID

The Mask Chip can be set to a value between 0 and 3, corresponding to its binary counterpart:
```bash
0 - 00
1 - 01
2 - 10
3 - 11
```
These values toggle the MASK-CHIP-KEY and MASK-CHIP-ID settings:

```bash
Bit 0: MASK-CHIP-ID
Bit 1: MASK-CHIP-KEY
```
For example, if you pass 2:

```bash
Bit 0 is 0, meaning MASK-CHIP-ID is disabled.
Bit 1 is 1, meaning MASK-CHIP-KEY is enabled.
```

To set the TCB parameters and Mask Chip, you can use the following command:

**Example:**
```bash
snphost config set --tee 0 --snp-fw 23 --bootloader 10 --microcode 25 --mask-chip 0
```

In this example,
```bash
--bootloader 10 is the Bootloader version.
--tee 0 is the TEE version.
--snp-fw 23 is the SNP Firmware level.
--microcode 25 is the Microcode level.
--mask-chip 0 disables both mask chip id and mask chip key.
```
Only the flags you pass are changed. On Venice, `--fmc 1` changes the FMC and leaves TEE and SNP firmware at their reported values. `--bootloader` on Venice fails with `invalid field bootloader for Venice`.

To commit these changes to firmware, you must use the snphost commit command by running:

```bash
snphost commit
```
*Note: Commit changes config permanently. You can't roll back to your previous version. Do Not commit values unless you are absolutely sure.*

---

### 2. Resetting Config Changes

To discard uncommitted configuration changes and revert to the last committed state:

```bash
snphost config reset
```

**Workflow:**

```bash
snphost config set --bootloader 10
# decide to discard changes
snphost config reset
```

This is useful for reverting accidental or experimental changes before they are made permanent.

---

### 3. Extended Attestation Flow

*Note: This was the workflow used to set-up the host for extended attestation, this functionality is currently unavailable in upstream kernel, and it's subject to change*

This flow demonstrates fetching host certificates, verifying the certs, importing them into the correct gchb format, and passing them to QEMU for extended guest attestation.

```bash
# Fetch certificates from KDS
snphost fetch ca pem ./certs
snphost fetch vek pem ./certs

# Verify the certificate chain (optional but recommended)
snphost verify ./certs

# Serialize to GHCB format for QEMU
snphost import ./certs ghcb-certs.bin

# (Optional) To inspect GHCB-formatted file contents:
snphost export pem ghcb-certs.bin ./decoded-certs
```

**Use with QEMU:**

You can now pass `ghcb-certs.bin` to QEMU via the `sev-snp-certs` option:

```bash
qemu-system-x86_64 \
  ... \
  -object sev-snp-guest,id=sev0,sev-snp-certs=ghcb-certs.bin \
  ...
```

The certificates can now be retrieved in the guest using extended attestation.

---

### Setting up a VLEK

This flow shows how a user would set-up their system to use a VLEK from the host side using the snphost tool:

```bash
### Request the vlek hashstick
### This will place the binary hashsticks file in the hashsticks-dir
snphost fetch hashsticks ./hashsticks-dir ./client-cert.pem ./client.key

### (Optional) Verfiy the hashstick
snphost verify vlek-hashstick ./hashsticks-dir/hashsticks

### Load the hashstick
snphost vlek-load ./hashsticks-dir/hashsticks
```
*Note: In order to complete this process, the user needs to register their machines with AMD in order for AMD to generate a VLEK seed for their servers and then provide them with the appropriate client key and certificate. Please reach out to one of our maintainers to point you in the right direction for this set-up process*


## Reporting Bugs

If you encounter any issues or bugs while using `snphost`, please report them by opening an issue by clicking [here](https://github.com/virtee/snphost/issues). Provide a detailed description of the problem, including steps to reproduce the issue and any relevant system information. This will help the maintainers address the problem more effectively.

---

*Note: This README is structured similarly to the [snpguest README](https://github.com/virtee/snpguest/blob/main/README.md) to maintain consistency across related projects.*
