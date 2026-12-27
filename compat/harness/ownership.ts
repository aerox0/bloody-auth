import { AsyncLocalStorage } from "node:async_hooks";

export type OwnedResource = {
  close(): Promise<void>;
};

export type ResourceOwner = {
  peers: Set<OwnedResource>;
};

const storage = new AsyncLocalStorage<ResourceOwner>();
const pairingStorage = new AsyncLocalStorage<string>();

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

export function currentPairingId(): string | undefined {
  return pairingStorage.getStore();
}
