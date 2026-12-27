import { AsyncLocalStorage } from "node:async_hooks";

export type OwnedResource = {
  close(): Promise<void>;
};

export type ResourceOwner = {
  peers: Set<OwnedResource>;
};

const storage = new AsyncLocalStorage<ResourceOwner>();
const pairingStorage = new AsyncLocalStorage<string>();
const pairingCleanups = new Map<string, Set<() => void>>();

export function withResourceOwner<T>(
  owner: ResourceOwner,
  run: () => Promise<T>,
): Promise<T> {
  return storage.run(owner, run);
}

export function currentResourceOwner(): ResourceOwner | undefined {
  return storage.getStore();
}

export function withPairingId<T>(id: string, run: () => Promise<T>): Promise<T> {
  return pairingStorage.run(id, run);
}

export function withPairingScope<T>(
  id: string,
  run: () => Promise<T>,
): Promise<T> {
  return pairingStorage.run(id, run).finally(() => {
    cleanupPairingState(id);
  });
}

export function currentPairingId(): string | undefined {
  return pairingStorage.getStore();
}

export function registerPairingCleanupForId(
  id: string,
  cleanup: () => void,
): void {
  if (!id) return;
  let set = pairingCleanups.get(id);
  if (!set) {
    set = new Set();
    pairingCleanups.set(id, set);
  }
  set.add(cleanup);
}

export function registerPairingCleanup(cleanup: () => void): void {
  const id = pairingStorage.getStore();
  if (id) registerPairingCleanupForId(id, cleanup);
}

export function cleanupPairingState(id: string): void {
  if (!id) return;
  const set = pairingCleanups.get(id);
  if (!set) return;
  pairingCleanups.delete(id);
  for (const cleanup of set) {
    try {
      cleanup();
    } catch {
      // Cleanup must not mask the pairing result.
    }
  }
}
