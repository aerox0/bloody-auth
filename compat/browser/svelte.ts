import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import type { Plugin } from "esbuild";
import type { Page } from "playwright";
import { resolveCompatSdkEntry } from "../harness/reference.js";
import {
  BINDING_BRIDGE_RUNTIME,
  buildBindingBundle,
  createBrowserBindingHarness,
  type BindingHarness,
  type BrowserBindingProfile,
} from "./vanilla.js";

const COMPAT_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");

const SVELTE_COMPONENT_SOURCE = `<script>
  let { sessionStore, activeOrgStore, activeRoleStore, onUpdate } = $props();

  $effect(() => {
    onUpdate($sessionStore, $activeOrgStore, $activeRoleStore);
  });
</script>

<div
  data-svelte-user={$sessionStore?.data?.user?.email ?? ""}
  data-svelte-org={$activeOrgStore?.data?.id ?? $sessionStore?.data?.session?.activeOrganizationId ?? ""}
  data-svelte-role={$activeRoleStore?.data?.role ?? ""}
>{$sessionStore?.data?.user?.email ?? "anonymous"}</div>
`;

let svelteBindingBundlePromise: Promise<string> | null = null;

export async function loadSvelteBindingBundle(): Promise<string> {
  if (!svelteBindingBundlePromise) {
    svelteBindingBundlePromise = (async () => {
      const svelteEntry = await resolveCompatSdkEntry("better-auth/svelte");
      const pluginsEntry = await resolveCompatSdkEntry(
        "better-auth/client/plugins",
      );
      const { compile } = await import("svelte/compiler");
      const compiled = compile(SVELTE_COMPONENT_SOURCE, {
        generate: "client",
        filename: "AuthView.svelte",
        dev: false,
      });

      const virtualSveltePlugin: Plugin = {
        name: "virtual-svelte-auth-view",
        setup(buildApi) {
          buildApi.onResolve({ filter: /^virtual:auth-view\.svelte$/ }, () => ({
            path: "virtual:auth-view.svelte",
            namespace: "virtual-svelte",
          }));
          buildApi.onLoad(
            { filter: /.*/, namespace: "virtual-svelte" },
            () => ({
              contents: compiled.js.code,
              loader: "js",
              resolveDir: COMPAT_ROOT,
            }),
          );
        },
      };

      const source = `
import { mount, unmount } from "svelte";
import AuthView from "virtual:auth-view.svelte";
import { createAuthClient } from ${JSON.stringify(svelteEntry)};
import { organizationClient, twoFactorClient } from ${JSON.stringify(pluginsEntry)};
${BINDING_BRIDGE_RUNTIME}

globalThis.__bloodyBindingMount = (options) => {
  const { client, updateFromFramework, actions } = createBindingController(
    "svelte",
    createAuthClient,
    organizationClient,
    twoFactorClient,
    options,
  );

  const sessionStore = client.useSession();
  const activeOrgStore = client.useActiveOrganization();
  const activeRoleStore = client.useActiveMemberRole();

  // Seed initial snapshot synchronously so SSR hydration is observable immediately
  // before Svelte's microtask $effect flushes.
  updateFromFramework(sessionStore.get(), activeOrgStore.get(), activeRoleStore.get());

  const container = document.getElementById("bloody-binding-root");
  if (!container) {
    throw new Error("Missing #bloody-binding-root container");
  }
  const instance = mount(AuthView, {
    target: container,
    props: {
      sessionStore,
      activeOrgStore,
      activeRoleStore,
      onUpdate(sessionVal, activeOrgVal, activeRoleVal) {
        updateFromFramework(sessionVal, activeOrgVal, activeRoleVal);
      },
    },
  });

  globalThis.__bloodyBindingActions = actions;
  globalThis.__bloodyBindingUnmount = () => {
    void unmount(instance);
  };
};
`;
      return await buildBindingBundle({
        binding: "svelte",
        source,
        plugins: [virtualSveltePlugin],
      });
    })();
  }
  return svelteBindingBundlePromise;
}

export function createSvelteBinding(
  page: Page,
  profile: BrowserBindingProfile,
): BindingHarness {
  return createBrowserBindingHarness(
    "svelte",
    page,
    profile,
    loadSvelteBindingBundle,
  );
}
