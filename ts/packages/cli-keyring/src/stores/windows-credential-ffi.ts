/**
 * Windows Credential Manager store backed by direct `advapi32.dll`
 * calls via `bun:ffi`. Mirrors the structure of the macOS FFI store
 * (`macos-security-ffi.ts`) so the rest of the package stays
 * runtime-agnostic.
 *
 * Why FFI instead of subprocess?
 *
 * - There is no Windows-bundled CLI that can store/retrieve generic
 *   blob credentials. `cmdkey.exe` is limited to network-style
 *   credentials and does not expose a stable interface for
 *   third-party tools. PowerShell wrappers around
 *   `Windows.Security.Credentials.PasswordVault` add ~300 ms per
 *   call (the cost of spawning powershell.exe), which would defeat
 *   the point of caching credentials at all.
 *
 * - Direct `Cred*` calls are sub-millisecond. The Windows
 *   Credential Manager backs them with the per-user "Generic
 *   Credentials" vault and persists with `CRED_PERSIST_LOCAL_MACHINE`
 *   so values survive logoff and machine restart but not user
 *   migration — semantics roughly equivalent to macOS Keychain's
 *   default and the Linux Secret Service's "default" collection.
 *
 * Pointer representation: every Win32 handle / pointer round-trips
 * as `bigint` to avoid the JS-number precision loss that bites
 * 64-bit kernel addresses. Heap pointers from `malloc` realistically
 * stay below 2^48 today, but the `Cred*` family does not document
 * an upper bound on the address space — the API is supposed to work
 * with `/LARGEADDRESSAWARE` binaries and post-Win10 ASLR, both of
 * which can hand you addresses above 2^53. Treating every pointer
 * as `bigint` means the store stays correct even if the OS hands
 * back a high address one day; the conversion to `number` happens
 * at most one place, just inside `toArrayBuffer` where the address
 * is used to wrap a small fixed window of memory.
 *
 * On-disk format: every secret is base64-encoded with the same
 * `b64:` prefix used by the macOS / Linux backends (`shared.ts`).
 * That keeps cross-store reads honest if a user ever migrates
 * `~/.composio` between operating systems by hand and means the
 * Credential Manager value never contains raw NUL bytes that
 * would confuse the GUI viewer (credwiz.exe truncates on first
 * NUL).
 *
 * This module must not be imported from Node — it depends on
 * `bun:ffi`. The picker in `windows-credential.ts` is responsible
 * for loading this file only when `typeof Bun !== 'undefined'`.
 */

import { dlopen, FFIType, ptr, toArrayBuffer } from 'bun:ffi';
import type { CredentialStore, EntryModifiers } from '../core/store';
import { CredentialPersistence } from '../core/persistence';
import { KeyringError } from '../core/errors';
import { bytesToUtf8, decodeSecret, encodeSecret, utf8ToBytes } from './shared';

// ---------------------------------------------------------------------------
// Win32 constants
// ---------------------------------------------------------------------------

/** `CredentialW.Type` — generic blob, opaque to the OS. */
const CRED_TYPE_GENERIC = 1;

/**
 * `CredentialW.Persist` — survives logoff and machine restart, scoped
 * to the current user account. Matches what Microsoft's own
 * "Internet or network address" credentials use and what keyring-rs's
 * Windows backend writes by default.
 */
const CRED_PERSIST_LOCAL_MACHINE = 2;

// Win32 error codes we care about. The complete list lives in
// <winerror.h>; only entries that map to a distinct KeyringError
// variant are repeated here.
const ERROR_NOT_FOUND = 1168;
const ERROR_NO_SUCH_LOGON_SESSION = 1312;
const ERROR_INVALID_PARAMETER = 87;
const ERROR_INVALID_FLAGS = 1004;
const ERROR_BAD_USERNAME = 2202;

const NO_STORAGE_ACCESS_CODES = new Set([
  ERROR_NO_SUCH_LOGON_SESSION,
  // The credential manager service can be disabled by group policy
  // (`HKLM\SYSTEM\CurrentControlSet\Control\Lsa\DisableDomainCreds = 1`).
  // CredRead/Write return ERROR_NOT_CAPABLE (50) in that environment.
  50,
]);

// ---------------------------------------------------------------------------
// Library bindings
// ---------------------------------------------------------------------------

const advapi32 = dlopen('advapi32.dll', {
  CredReadW: {
    // LPCWSTR TargetName, DWORD Type, DWORD Flags, PCREDENTIALW *Credential
    args: [FFIType.ptr, FFIType.u32, FFIType.u32, FFIType.ptr],
    returns: FFIType.bool,
  },
  CredWriteW: {
    // PCREDENTIALW Credential, DWORD Flags
    args: [FFIType.ptr, FFIType.u32],
    returns: FFIType.bool,
  },
  CredDeleteW: {
    // LPCWSTR TargetName, DWORD Type, DWORD Flags
    args: [FFIType.ptr, FFIType.u32, FFIType.u32],
    returns: FFIType.bool,
  },
  CredFree: {
    // PVOID Buffer
    args: [FFIType.u64],
    returns: FFIType.void,
  },
});

const kernel32 = dlopen('kernel32.dll', {
  GetLastError: {
    args: [],
    returns: FFIType.u32,
  },
  // FormatMessageW(dwFlags, lpSource, dwMessageId, dwLanguageId, lpBuffer, nSize, Arguments)
  FormatMessageW: {
    args: [
      FFIType.u32,
      FFIType.u64,
      FFIType.u32,
      FFIType.u32,
      FFIType.ptr,
      FFIType.u32,
      FFIType.u64,
    ],
    returns: FFIType.u32,
  },
});

const FORMAT_MESSAGE_FROM_SYSTEM = 0x00001000;
const FORMAT_MESSAGE_IGNORE_INSERTS = 0x00000200;

// ---------------------------------------------------------------------------
// CREDENTIALW layout (x64 — the only Windows architecture we ship today)
// ---------------------------------------------------------------------------
//
//   offset  size  field
//   ------  ----  -----
//      0     4    DWORD Flags
//      4     4    DWORD Type
//      8     8    LPWSTR TargetName
//     16     8    LPWSTR Comment
//     24     8    FILETIME LastWritten (low DWORD + high DWORD)
//     32     4    DWORD CredentialBlobSize
//     36     4    (padding for 8-byte alignment of next field)
//     40     8    LPBYTE CredentialBlob
//     48     4    DWORD Persist
//     52     4    DWORD AttributeCount
//     56     8    PCREDENTIAL_ATTRIBUTEW Attributes
//     64     8    LPWSTR TargetAlias
//     72     8    LPWSTR UserName
//     ----------  -----------------------------
//     80                  total
//
// A Windows 32-bit build would use 4-byte pointers; we don't ship 32-bit
// Windows so the struct is x64-only by design.

const CREDENTIALW_SIZE = 80;
const OFFSET_TYPE = 4;
const OFFSET_TARGET_NAME = 8;
const OFFSET_BLOB_SIZE = 32;
const OFFSET_BLOB = 40;
const OFFSET_PERSIST = 48;
const OFFSET_USERNAME = 72;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/**
 * Encode a JS string to a NUL-terminated UTF-16LE Uint8Array. JS
 * strings are already UTF-16 code units internally, so we just dump
 * the code units to bytes — surrogate pairs round-trip correctly
 * because Win32 `LPWSTR` operates on the same code-unit basis.
 */
function utf16le(s: string): Uint8Array {
  const bytes = new Uint8Array((s.length + 1) * 2);
  const view = new DataView(bytes.buffer);
  for (let i = 0; i < s.length; i++) {
    view.setUint16(i * 2, s.charCodeAt(i), true);
  }
  view.setUint16(s.length * 2, 0, true); // NUL terminator
  return bytes;
}

/**
 * Decode a NUL-terminated UTF-16LE byte buffer back to a JS string.
 * Stops at the first 0x0000 code unit.
 */
function utf16leToString(bytes: Uint8Array): string {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const codeUnits: number[] = [];
  for (let i = 0; i + 1 < bytes.byteLength; i += 2) {
    const unit = view.getUint16(i, true);
    if (unit === 0) break;
    codeUnits.push(unit);
  }
  return String.fromCharCode(...codeUnits);
}

/**
 * Wrap a raw pointer as a NUL-terminated UTF-16LE string. The Win32
 * API never tells us the length up front, so we walk in 64-byte
 * chunks until we see the terminator (capped at a sanity limit so a
 * corrupt struct can't loop forever).
 */
function readUtf16leString(addr: bigint): string {
  if (addr === 0n) return '';
  const MAX_BYTES = 65536; // 32k code units; far more than any real TargetName
  const probe = new Uint8Array(toArrayBuffer(Number(addr) as never, 0, MAX_BYTES));
  return utf16leToString(probe);
}

/**
 * `(service, user)` → unique TargetName. Format mirrors keyring-rs's
 * Windows backend (`{user}@{service}`) so a credential written by
 * either tool is readable by the other.
 */
function targetName(service: string, user: string): string {
  return `${user}@${service}`;
}

function validateSpecifier(service: string, user: string): void {
  if (service.length === 0) {
    throw new KeyringError({
      kind: 'Invalid',
      param: 'service',
      reason: 'service must be a non-empty string',
    });
  }
  if (user.length === 0) {
    throw new KeyringError({
      kind: 'Invalid',
      param: 'user',
      reason: 'user must be a non-empty string',
    });
  }
  if (service.includes('\0') || user.includes('\0')) {
    throw new KeyringError({
      kind: 'Invalid',
      param: service.includes('\0') ? 'service' : 'user',
      reason: 'must not contain NUL bytes',
    });
  }
  // Win32's CRED_MAX_GENERIC_TARGET_NAME_LENGTH is 32767 *characters*
  // (code units) including the NUL. We're well under in normal use,
  // but reject explicitly so a long input fails with a clear error
  // rather than ERROR_INVALID_PARAMETER from Cred*.
  const target = targetName(service, user);
  if (target.length > 32766) {
    throw new KeyringError({
      kind: 'TooLong',
      attr: 'TargetName',
      limit: 32766,
    });
  }
}

/**
 * Pull the most recent Win32 error code and translate it to a
 * KeyringError. `operation` is included in the human-readable
 * message so downstream logs disambiguate which Cred* call failed.
 */
function lastErrorToKeyringError(operation: string): KeyringError {
  const code = kernel32.symbols.GetLastError();
  if (code === ERROR_NOT_FOUND) {
    return new KeyringError({ kind: 'NoEntry' });
  }
  const message = formatWin32Error(code) ?? `${operation} failed with Win32 error ${code}`;
  if (NO_STORAGE_ACCESS_CODES.has(code)) {
    return new KeyringError({ kind: 'NoStorageAccess', cause: new Error(message) });
  }
  if (
    code === ERROR_INVALID_PARAMETER ||
    code === ERROR_INVALID_FLAGS ||
    code === ERROR_BAD_USERNAME
  ) {
    return new KeyringError({
      kind: 'Invalid',
      param: 'win32',
      reason: message,
    });
  }
  return new KeyringError({
    kind: 'PlatformFailure',
    cause: new Error(`${operation}: ${message}`),
  });
}

/**
 * Best-effort human message for a Win32 error code via
 * `FormatMessageW`. Returns `null` if the system message table has
 * no entry for the code (which happens for some less-common
 * Credential Manager errors).
 */
function formatWin32Error(code: number): string | null {
  const buf = new Uint8Array(1024); // 512 UTF-16 code units
  const written = kernel32.symbols.FormatMessageW(
    FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
    0n,
    code,
    0,
    buf,
    buf.byteLength / 2,
    0n
  );
  if (written === 0) return null;
  // Strip trailing CR/LF that FormatMessage always appends.
  return utf16leToString(buf.subarray(0, written * 2)).replace(/[\r\n]+$/, '');
}

// ---------------------------------------------------------------------------
// Store implementation
// ---------------------------------------------------------------------------

export class WindowsCredentialFFIStore implements CredentialStore {
  readonly id = 'windows-credential-ffi';
  readonly vendor = 'Windows Credential Manager (via bun:ffi advapi32)';

  persistence(): CredentialPersistence {
    return CredentialPersistence.UntilDelete;
  }

  async setSecret(
    service: string,
    user: string,
    secret: Uint8Array,
    modifiers: EntryModifiers
  ): Promise<void> {
    validateSpecifier(service, user);
    if (modifiers.keychain !== undefined) {
      throw new KeyringError({
        kind: 'NotSupportedByStore',
        operation: `windows credential domain "${modifiers.keychain}"`,
      });
    }

    const target = utf16le(targetName(service, user));
    const username = utf16le(user);
    const blob = utf8ToBytes(encodeSecret(secret));

    const cred = new Uint8Array(CREDENTIALW_SIZE);
    const view = new DataView(cred.buffer);

    // Flags = 0
    view.setUint32(0, 0, true);
    // Type = CRED_TYPE_GENERIC
    view.setUint32(OFFSET_TYPE, CRED_TYPE_GENERIC, true);
    // TargetName pointer
    view.setBigUint64(OFFSET_TARGET_NAME, BigInt(ptr(target)), true);
    // CredentialBlobSize (in bytes, NOT code units)
    view.setUint32(OFFSET_BLOB_SIZE, blob.byteLength, true);
    // CredentialBlob pointer
    view.setBigUint64(OFFSET_BLOB, BigInt(ptr(blob)), true);
    // Persist = LOCAL_MACHINE
    view.setUint32(OFFSET_PERSIST, CRED_PERSIST_LOCAL_MACHINE, true);
    // UserName pointer (the displayable user — distinct from the
    // TargetName which encodes both the user and service)
    view.setBigUint64(OFFSET_USERNAME, BigInt(ptr(username)), true);
    // All other fields stay zero.

    const ok = advapi32.symbols.CredWriteW(cred, 0);
    if (!ok) {
      throw lastErrorToKeyringError('CredWriteW');
    }

    // Pin the input buffers until CredWrite returns. The Cred* family
    // copies its inputs synchronously so this is just a static-analysis
    // hint to the JS engine that target/username/blob must outlive the
    // call.
    void target;
    void username;
    void blob;
  }

  async getSecret(service: string, user: string, modifiers: EntryModifiers): Promise<Uint8Array> {
    validateSpecifier(service, user);
    if (modifiers.keychain !== undefined) {
      throw new KeyringError({
        kind: 'NotSupportedByStore',
        operation: `windows credential domain "${modifiers.keychain}"`,
      });
    }

    const target = utf16le(targetName(service, user));
    // PCREDENTIALW *Credential out-pointer: pass an 8-byte buffer the
    // call can write a struct address into.
    const outPtr = new Uint8Array(8);

    const ok = advapi32.symbols.CredReadW(target, CRED_TYPE_GENERIC, 0, outPtr);
    if (!ok) {
      throw lastErrorToKeyringError('CredReadW');
    }

    const credAddr = new DataView(outPtr.buffer).getBigUint64(0, true);
    if (credAddr === 0n) {
      // Defensive: CredReadW returning TRUE with NULL output would be
      // an OS bug, but if it ever happens we surface it as NoEntry
      // rather than crashing.
      throw new KeyringError({ kind: 'NoEntry' });
    }

    try {
      const credBuf = toArrayBuffer(Number(credAddr) as never, 0, CREDENTIALW_SIZE);
      const credView = new DataView(credBuf);
      const blobSize = credView.getUint32(OFFSET_BLOB_SIZE, true);
      const blobAddr = credView.getBigUint64(OFFSET_BLOB, true);
      if (blobSize === 0 || blobAddr === 0n) {
        return new Uint8Array();
      }
      const blobBytes = new Uint8Array(toArrayBuffer(Number(blobAddr) as never, 0, blobSize));
      // Copy out before we hand the OS-allocated buffer back via
      // CredFree — `toArrayBuffer` is a non-copying view and the
      // backing memory is freed in the `finally`.
      const copy = new Uint8Array(blobBytes);
      try {
        return decodeSecret(bytesToUtf8(copy));
      } catch {
        // Legacy entry written without the `b64:` prefix (e.g. by an
        // older keyring-rs build) — return raw bytes so the next
        // `setPassword` rewrites it canonically.
        return copy;
      }
    } finally {
      advapi32.symbols.CredFree(credAddr);
    }
  }

  async deleteCredential(service: string, user: string, modifiers: EntryModifiers): Promise<void> {
    validateSpecifier(service, user);
    if (modifiers.keychain !== undefined) {
      throw new KeyringError({
        kind: 'NotSupportedByStore',
        operation: `windows credential domain "${modifiers.keychain}"`,
      });
    }

    const target = utf16le(targetName(service, user));
    const ok = advapi32.symbols.CredDeleteW(target, CRED_TYPE_GENERIC, 0);
    if (!ok) {
      throw lastErrorToKeyringError('CredDeleteW');
    }
  }
}
