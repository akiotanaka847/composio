/**
 * Windows backend picker.
 *
 * The production CLI runs on Bun, so the FFI backend is the only path
 * we ship — it calls `advapi32.dll`'s `Cred*` functions directly via
 * `bun:ffi`. There is no subprocess fallback on Windows: the in-box
 * `cmdkey.exe` only exposes a subset of credential semantics (network
 * credentials only; no opaque blob storage with arbitrary
 * `TargetName`s) and shelling out to PowerShell to wrap
 * `Windows.Security.Credentials.PasswordVault` would add ~300 ms per
 * call, which defeats the point of having a credential store at all.
 *
 * Under Node — typically tests or tooling that imports this package
 * without the Bun runtime — every operation throws `NoStorageAccess`.
 * Callers that need to test against a real backend on Node should
 * inject a mock via `setDefaultStore()`.
 */

import type { CredentialStore } from '../core/store';
import { KeyringError } from '../core/errors';

const isBun = typeof (globalThis as { Bun?: unknown }).Bun !== 'undefined';

/**
 * Resolve the Windows credential store. Async to mirror the macOS
 * picker's interface and because the FFI module is imported on demand
 * (it touches `bun:ffi` at module load and would crash a non-Bun
 * import).
 */
export async function createWindowsStore(): Promise<CredentialStore> {
  if (!isBun) {
    return new WindowsBunRequiredStore();
  }
  // The FFI module calls `dlopen()` at top level. On Bun builds that
  // ship without TinyCC (notably `bun-windows-arm64` as of 1.3.10),
  // `dlopen` throws `bun:ffi dlopen() is not available in this build
  // (TinyCC is disabled)` synchronously during module evaluation —
  // crashing every CLI invocation before any command runs. Catch
  // that here and downshift to the no-storage stand-in, which makes
  // the CLI's plaintext-fallback path (see ComposioUserContext) kick
  // in transparently. The user still gets a working CLI; the only
  // observable difference is that the API key lives in
  // `~/.composio/user_data.json` instead of Windows Credential Manager.
  try {
    const mod = await import('./windows-credential-ffi');
    return new mod.WindowsCredentialFFIStore();
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    if (message.includes('TinyCC') || message.includes('bun:ffi')) {
      return new WindowsFfiUnavailableStore(message);
    }
    throw err;
  }
}

/**
 * Synchronous variant — returns the no-op store unconditionally.
 * Provided so the synchronous `createDefaultStoreSync()` factory in
 * `core/index.ts` can compile, but the resulting store is only useful
 * under Node and only for "do nothing, fail loudly on use" semantics.
 */
export function createWindowsStoreSync(): CredentialStore {
  return new WindowsBunRequiredStore();
}

/**
 * Stand-in store used under Node. Every operation throws
 * `NoStorageAccess` so the failure message is unambiguous: this is
 * the Windows backend telling you it needs Bun, not a generic
 * "platform unsupported" error from `UnsupportedPlatformStore`.
 */
/**
 * Stand-in used when Bun's FFI subsystem is disabled at runtime —
 * specifically `bun-windows-arm64`, which ships without TinyCC and
 * therefore without `dlopen`. Every operation throws
 * `NoStorageAccess` so the CLI's plaintext fallback path takes over.
 */
class WindowsFfiUnavailableStore implements CredentialStore {
  readonly id = 'windows-credential-ffi-unavailable';
  readonly vendor = 'Windows Credential Manager (bun:ffi unavailable on this Bun build)';
  private readonly reason: string;

  constructor(reason: string) {
    this.reason = reason;
  }

  persistence() {
    return 0 as never;
  }

  async setSecret(): Promise<void> {
    throw this.fail('setSecret');
  }

  async getSecret(): Promise<Uint8Array> {
    throw this.fail('getSecret');
  }

  async deleteCredential(): Promise<void> {
    throw this.fail('deleteCredential');
  }

  private fail(op: string): KeyringError {
    return new KeyringError({
      kind: 'NoStorageAccess',
      cause: new Error(
        `Windows credential ${op}() requires bun:ffi; this Bun build disabled FFI: ${this.reason}`
      ),
    });
  }
}

class WindowsBunRequiredStore implements CredentialStore {
  readonly id = 'windows-credential-bun-required';
  readonly vendor = 'Windows Credential Manager (requires Bun runtime — none detected)';

  persistence() {
    // We can't honestly report what the actual store would do, so
    // return UntilDelete (the Cred*() default) — this matches what
    // production calls will see if they retry under Bun.
    return 0 as never;
  }

  async setSecret(): Promise<void> {
    throw this.fail('setSecret');
  }

  async getSecret(): Promise<Uint8Array> {
    throw this.fail('getSecret');
  }

  async deleteCredential(): Promise<void> {
    throw this.fail('deleteCredential');
  }

  private fail(op: string): KeyringError {
    return new KeyringError({
      kind: 'NoStorageAccess',
      cause: new Error(
        `Windows credential ${op}() requires the Bun runtime; current process is not Bun`
      ),
    });
  }
}
