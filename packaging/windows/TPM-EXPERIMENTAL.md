# Experimental platform KSP key envelope — source candidate only

This module uses only Microsoft Platform Crypto Provider; it rejects unavailable, ambiguous, software-reporting or virtual-isolation-reporting providers. The provider's reported implementation is not proof of a physical TPM or an attested key. Native hardware key operations remain unqualified. Do not use real keys or client data. The existing public Windows LTS preview is unchanged.

The candidate provisions a distinct named current-user RSA-2048 key with zero export policy and decrypt-only usage, without an overwrite flag. It checks properties again on every open. The wrap format is a bounded binary envelope containing a strict QryptPath-specific name and RSA-OAEP/SHA-256 ciphertext with a fixed domain label. Unsupported hardware or padding must refuse, never fall back. RSA is not post-quantum; the envelope is local key protection, not a quantum-resistant encapsulation scheme. The SQLCipher key necessarily enters application memory. No user-presence, ACL, PIN, physical-attestation, rollback or secure-memory guarantee is asserted.

Provision and wrap are separate opt-in steps. A failed provision may leave the newly named key; a failed envelope write may leave a partial file. No automatic key deletion or retry. Preserve existing raw recovery material separately; TPM or profile loss can make an envelope permanently unusable. Do not clear TPM or change policies. The source CLI is experimental, not part of the published binary. The hosted Windows runner reported 0x80090030; do not substitute a software KSP to claim TPM success. A later disposable hardware lab must verify persistence, nonexportability, OAEP roundtrip, tamper rejection, alternate-account refusal and key lifecycle before desktop integration.

## Disposable hardware admission procedure

Only on an explicitly authorized disposable test account on a TPM-capable Windows system, run from the exact candidate source with Python 3.14:

    python -m qryptpath.msp_windows_tpm_hardware_lab --authorize-disposable-key --output TPM-HARDWARE-LAB.json

The program reserves a new report path, performs read-only provider admission, and stops without creating keys if unavailable. If eligible, it provisions one random QryptPath-prefixed test key (no overwrite), tests policy denial for private-export *sizing* calls without requesting private key bytes, wraps a random synthetic database key, reopens it via a fresh provider/key handle, tests ciphertext tampering, and attempts cleanup only of the successfully created random test key. Successful NCryptDeleteKey releases the handle. A failed cleanup or partial provisioning must be investigated by the operator using the report's test_key_name; never clear the TPM. A sizing refusal is not a proof of every possible export path. No independent process, alternate-account, reboot, attestation or physical-device proof follows from a candidate-pass. A virtual TPM may also report hardware. Native validation remains pending; do not integrate key use in the public desktop until qualified.

Native API references: https://learn.microsoft.com/windows/win32/api/ncrypt/nf-ncrypt-ncryptdeletekey and https://learn.microsoft.com/windows/win32/api/ncrypt/nf-ncrypt-ncryptexportkey .

## Desktop diagnostic candidate

The MSP Control Center on Windows exposes a Diagnostic TPM button. The dialog starts no native query until the operator presses Diagnostiquer. It performs a read-only provider query on a worker thread, reports only capabilities, and permits exclusive JSON export. A ten-second UI deadline suppresses late results but does not forcibly cancel an OS call. Closing a dialog does not cancel an already-running native call. The same control-center instance refuses a new diagnostic while that closed call is still pending. No hardware key creation, wrapping or usage is exposed in the desktop. Files with the .tpm extension are explicitly rejected by the desktop key reader rather than treated as raw keys. Existing DPAPI and binary key behavior is retained. This candidate is not part of the published LTS preview.
