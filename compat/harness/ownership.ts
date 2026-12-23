import { AsyncLocalStorage } from "node:async_hooks";

export type OwnedResource = {
  close(): Promise<void>;
};

export type ResourceOwner = {
  peers: Set<OwnedResource>;
};

const storage = new AsyncLocalStorage<ResourceOwner>();

export function withResourceOwner<T>(
  owner: ResourceOwner,
  run: () => Promise<T>,
): Promise<T> {
  return storage.run(owner, run);
}

export function currentResourceOwner(): ResourceOwner | undefined {
  return storage.getStore();
}
