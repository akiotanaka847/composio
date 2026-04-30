/**
 * Windows Credential Manager backend roundtrip test — exercises the
 * real `bun:ffi` `Cred*` path against the live per-user vault.
 *
 * Gated three times: the test only runs when
 *
 *   - we are on Windows (`process.platform === 'win32'`), AND
 *   - we are in Bun (`globalThis.Bun !== undefined`), AND
 *   - `COMPOSIO_KEYRING_E2E=1` is set in the env.
 *
 * The platform gate keeps macOS / Linux CI from importing
 * `windows-credential-ffi.ts` (which would dlopen `advapi32.dll` and
 * fail). The Bun gate covers the same hazard for non-Bun runtimes.
 * The env gate keeps the default `pnpm test` from writing to the
 * developer's real Credential Manager vault.
 *
 * Run on a Windows host with:
 *
 *     COMPOSIO_KEYRING_E2E=1 bun --bun x vitest run test/windows-credential.test.ts
 */

import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { randomUUID } from 'node:crypto';
import { Entry } from '../src/core/entry';
import { KeyringError } from '../src/core/errors';
import { setDefaultStore, unsetDefaultStore } from '../src/core/store';
import type { CredentialStore } from '../src/core/store';

const onWindows = process.platform === 'win32';
const underBun = typeof (globalThis as { Bun?: unknown }).Bun !== 'undefined';
const enabled = onWindows && underBun && process.env.COMPOSIO_KEYRING_E2E === '1';
const suite = enabled ? describe : describe.skip;

suite('windows: WindowsCredentialFFIStore roundtrip', () => {
  let store: CredentialStore;

  beforeAll(async () => {
    // Import dynamically — never touch this module from Node, and
    // never import advapi32 outside Windows.
    const mod = await import('../src/stores/windows-credential-ffi');
    store = new mod.WindowsCredentialFFIStore();
    setDefaultStore(store);
  });

  afterAll(() => {
    unsetDefaultStore();
  });

  it('reports the expected id and vendor', () => {
    expect(store.id).toBe('windows-credential-ffi');
    expect(store.vendor).toContain('advapi32');
  });

  it('roundtrips a password', async () => {
    const entry = new Entry(`com.composio.cli.win.${randomUUID()}`, 'default');
    try {
      const password = `win-${randomUUID()}`;
      await entry.setPassword(password);
      expect(await entry.getPassword()).toBe(password);
    } finally {
      try {
        await entry.deleteCredential();
      } catch {
        /* best-effort cleanup */
      }
    }
  });

  it('overwrites on repeated setPassword without duplicate error', async () => {
    const entry = new Entry(`com.composio.cli.win.${randomUUID()}`, 'default');
    try {
      await entry.setPassword('first');
      await entry.setPassword('second');
      await entry.setPassword('third');
      expect(await entry.getPassword()).toBe('third');
    } finally {
      try {
        await entry.deleteCredential();
      } catch {
        /* best-effort cleanup */
      }
    }
  });

  it('throws NoEntry for a missing credential', async () => {
    const entry = new Entry(`com.composio.cli.win.nonexistent.${randomUUID()}`, 'default');
    await expect(entry.getPassword()).rejects.toSatisfy(
      (err: unknown) => err instanceof KeyringError && err.kind === 'NoEntry'
    );
  });

  it('roundtrips arbitrary binary bytes', async () => {
    const entry = new Entry(`com.composio.cli.win.bin.${randomUUID()}`, 'default');
    try {
      const bytes = new Uint8Array(256);
      for (let i = 0; i < 256; i++) bytes[i] = i;
      await entry.setSecret(bytes);
      const got = await entry.getSecret();
      expect(Array.from(got)).toEqual(Array.from(bytes));
    } finally {
      try {
        await entry.deleteCredential();
      } catch {
        /* best-effort cleanup */
      }
    }
  });

  it('roundtrips Unicode in the secret value', async () => {
    // Specifically exercises the UTF-16 encoding path — credentials
    // written with multi-codepoint characters must come back byte-
    // identical because we route every secret through the base64
    // wrapper from shared.ts.
    const entry = new Entry(`com.composio.cli.win.uni.${randomUUID()}`, 'default');
    try {
      const password = '∇·E = ρ/ε₀ — 日本語 — 🦀';
      await entry.setPassword(password);
      expect(await entry.getPassword()).toBe(password);
    } finally {
      try {
        await entry.deleteCredential();
      } catch {
        /* best-effort cleanup */
      }
    }
  });

  it('delete then read throws NoEntry', async () => {
    const entry = new Entry(`com.composio.cli.win.del.${randomUUID()}`, 'default');
    await entry.setPassword('x');
    await entry.deleteCredential();
    await expect(entry.getPassword()).rejects.toSatisfy(
      (err: unknown) => err instanceof KeyringError && err.kind === 'NoEntry'
    );
  });

  it('delete on missing entry throws NoEntry', async () => {
    const entry = new Entry(`com.composio.cli.win.miss.${randomUUID()}`, 'default');
    await expect(entry.deleteCredential()).rejects.toSatisfy(
      (err: unknown) => err instanceof KeyringError && err.kind === 'NoEntry'
    );
  });

  it('rejects NUL bytes in service or user', async () => {
    await expect(store.setSecret('svc\0bad', 'user', new Uint8Array(), {})).rejects.toSatisfy(
      (err: unknown) => err instanceof KeyringError && err.kind === 'Invalid'
    );
    await expect(store.setSecret('svc', 'user\0bad', new Uint8Array(), {})).rejects.toSatisfy(
      (err: unknown) => err instanceof KeyringError && err.kind === 'Invalid'
    );
  });

  it('rejects empty service or user', async () => {
    await expect(store.setSecret('', 'user', new Uint8Array(), {})).rejects.toSatisfy(
      (err: unknown) => err instanceof KeyringError && err.kind === 'Invalid'
    );
    await expect(store.setSecret('svc', '', new Uint8Array(), {})).rejects.toSatisfy(
      (err: unknown) => err instanceof KeyringError && err.kind === 'Invalid'
    );
  });
});

// Sanity-only test that ALWAYS runs (regardless of platform / Bun /
// E2E flag) to guarantee the picker module is importable from any
// runtime — this protects against accidental top-level use of
// `bun:ffi` in `windows-credential.ts` that would crash a vitest
// run on non-Windows hosts.
describe('windows: picker module is importable from non-Bun runtimes', () => {
  it('exports the picker without touching bun:ffi at module load', async () => {
    const mod = await import('../src/stores/windows-credential');
    expect(typeof mod.createWindowsStore).toBe('function');
    expect(typeof mod.createWindowsStoreSync).toBe('function');
  });

  it('sync stub returns NoStorageAccess on use under non-Windows / non-Bun', async () => {
    if (process.platform === 'win32' && underBun) {
      // On a real Windows + Bun environment the picker would resolve
      // to the FFI store; the stub-store assertion only makes sense
      // when one of those preconditions is missing.
      return;
    }
    const mod = await import('../src/stores/windows-credential');
    const store = mod.createWindowsStoreSync();
    await expect(store.setSecret('s', 'u', new Uint8Array(), {})).rejects.toSatisfy(
      (err: unknown) => err instanceof KeyringError && err.kind === 'NoStorageAccess'
    );
  });
});
