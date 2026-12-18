# Forms: coprocessor and accelerator (Apple SEP, NVIDIA GPU CC, Microsoft Pluton)

Coprocessor TEEs are separate security processors reached through a mailbox (reach `mailbox-only`);
accelerator TEEs put a device's execution and memory inside the TEE (NVIDIA GPU CC: reach `shared-only`
via the CVM) (YAML `tee.forms`). OUT findings are usually oracles (F1, A1 with OL=A); IN findings are
mailbox/driver parsing, lifecycle and attestation binding.

## Apple Secure Enclave (coprocessor)

Facts from Apple Platform Security [1]:
- Dedicated Secure Enclave Processor, used only by the SEP, which helps prevent same-core side channels;
  runs an Apple-customised L4 microkernel; designed to keep data secure even if the Application Processor
  kernel is compromised.
- Memory Protection Engine: AES (XEX) encryption plus CMAC tags; from A11/S4, anti-replay values protected
  by an integrity tree rooted in SEP SRAM; on a tag mismatch the SEP stops accepting requests until reboot.
- Boot ROM verifies the sepOS signature; from A13 a Boot Monitor keeps a running hash used for OS-bound keys.
- UID/GID keys are not available through JTAG; AES engine and PKA have timing/SPA/DPA countermeasures.
- Power and clock monitors stop SEP clocks on an illegal operating point until SoC reset.
- Secure Storage Component (A12/S4+) provides counter lockboxes for passcode attempt limits and anti-replay.

Hunt focus (G1/G3 at the mailbox, L3 for anti-replay, A1 as key-use oracle): which AP-side principals can
send which mailbox requests; whether a request can make the SEP use a hardware key for an unauthorised
caller; state-machine order of biometric/passcode flows. Public SEP mailbox protocol details are not in the
sources here: `[unverified]`, so treat the mailbox as a black box and test from an authorised research device.

## NVIDIA GPU confidential computing (accelerator)

Facts from NVIDIA documentation [2][3]:
- Three modalities: confidential bare metal (tenant host trusted), confidential VMs, confidential containers.
- In CVM mode the CPU TEE is TDX or SEV-SNP and its protections and exclusions follow the CPU vendor's model.
- CPU-to-GPU traffic is encrypted; Blackwell multi-GPU CC encrypts NVLink; Hopper multi-GPU PPCIe leaves
  NVLink unencrypted, so fabric and physical access must be assessed.
- Each GPU is assigned whole to one CVM; plaintext in GPU memory is protected by access control, not
  memory encryption. Host administration is treated as potentially malicious; availability depends on the
  operator.

Public attack: TEE.fail showed NVIDIA GPU attestation reports are not bound to a specific CVM or CPU, so an
attacker with a forged CPU attestation can relay a genuine GPU report from elsewhere [4]. Hunt focus: L1 -
is GPU evidence bound to the CVM's identity and to the session key used for the encrypted channel; does the
relying party verify both CPU and GPU evidence together; GPU mode (CC vs PPCIe) recorded in evidence.

## Microsoft Pluton (security processor; form = coprocessor)

From Microsoft Learn [5]: a hardware security processor built into the SoC by silicon partners; isolates
cryptographic operations and key material from code running on the main CPU cores; integration in the SoC
reduces the attack surface between separate security chips and the CPU; Microsoft-authored firmware is
updated through Windows Update; Pluton verifies firmware integrity before execution and uses rollback
protection; on supported platforms a Rust-based firmware foundation is used; it can operate alongside a
separate TPM. Reach is mailbox-only by the coprocessor definition; the host interface is not described on
that page `[unverified]`. Firmware-chain questions go to firmware-boot-attestation-chain.

## Sources

1. https://support.apple.com/guide/security/the-secure-enclave-sec59b0b31ff/web
2. https://docs.nvidia.com/confidential-computing/index.html
3. https://docs.nvidia.com/confidential-computing/virtual-machines/threat-model
4. https://tee.fail/
5. https://learn.microsoft.com/en-us/windows/security/hardware-security/pluton/microsoft-pluton-security-processor
