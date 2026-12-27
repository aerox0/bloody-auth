import { currentPairingId, registerPairingCleanup } from "./ownership.js";

/// Returns a proxy over per-pairing mutable state. Outside a pairing context
/// (for example a standalone fixture test) all callers share the default slot.
export function pairingState<T extends object>(factory: () => T): T {
  const states = new Map<string, T>();
  const registered = new Set<string>();
  const state = (): T => {
    const id = currentPairingId() ?? "";
    let current = states.get(id);
    if (!current) {
      current = factory();
      states.set(id, current);
      if (id && !registered.has(id)) {
        registered.add(id);
        registerPairingCleanup(() => {
          states.delete(id);
          registered.delete(id);
        });
      }
    }
    return current;
  };
  const shell = factory();
  return new Proxy(shell, {
    get(_target, property) {
      const target = state();
      const value = Reflect.get(target, property, target);
      return typeof value === "function" ? value.bind(target) : value;
    },
    set(_target, property, value) {
      const target = state();
      return Reflect.set(target, property, value, target);
    },
    deleteProperty(_target, property) {
      const target = state();
      return Reflect.deleteProperty(target, property);
    },
    has(_target, property) {
      return property in state();
    },
    ownKeys() {
      return Reflect.ownKeys(state());
    },
    getOwnPropertyDescriptor(_target, property) {
      return Reflect.getOwnPropertyDescriptor(state(), property);
    },
  }) as T;
}
