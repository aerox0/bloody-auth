import type { Page } from "playwright";
import { resolveCompatSdkEntry } from "../harness/reference.js";
import {
  BINDING_BRIDGE_RUNTIME,
  buildBindingBundle,
  createBrowserBindingHarness,
  type BindingHarness,
  type BrowserBindingProfile,
} from "./vanilla.js";

let vueBindingBundlePromise: Promise<string> | null = null;

export async function loadVueBindingBundle(): Promise<string> {
  if (!vueBindingBundlePromise) {
    vueBindingBundlePromise = (async () => {
      const vueEntry = await resolveCompatSdkEntry("better-auth/vue");
      const pluginsEntry = await resolveCompatSdkEntry(
        "better-auth/client/plugins",
      );
      const source = `
import { createApp, defineComponent, h, watchEffect } from "vue";
import { createAuthClient } from ${JSON.stringify(vueEntry)};
import { organizationClient, twoFactorClient } from ${JSON.stringify(pluginsEntry)};
${BINDING_BRIDGE_RUNTIME}

globalThis.__bloodyBindingMount = (options) => {
  const { client, updateFromFramework, actions } = createBindingController(
    "vue",
    createAuthClient,
    organizationClient,
    twoFactorClient,
    options,
  );

  const AuthView = defineComponent({
    name: "BloodyAuthVueView",
    setup() {
      const session = client.useSession();
      const activeOrg = client.useActiveOrganization();
      const activeRole = client.useActiveMemberRole();

      watchEffect(() => {
        updateFromFramework(session.value, activeOrg.value, activeRole.value);
      });

      return () => {
        const s = session.value;
        const o = activeOrg.value;
        const r = activeRole.value;
        return h(
          "div",
          {
            "data-vue-user": s?.data?.user?.email ?? "",
            "data-vue-org": o?.data?.id ?? s?.data?.session?.activeOrganizationId ?? "",
            "data-vue-role": r?.data?.role ?? "",
          },
          s?.data?.user?.email ?? "anonymous",
        );
      };
    },
  });

  const container = document.getElementById("bloody-binding-root");
  if (!container) {
    throw new Error("Missing #bloody-binding-root container");
  }
  const app = createApp(AuthView);
  app.mount(container);

  globalThis.__bloodyBindingActions = actions;
  globalThis.__bloodyBindingUnmount = () => {
    app.unmount();
  };
};
`;
      return await buildBindingBundle({ binding: "vue", source });
    })();
  }
  return vueBindingBundlePromise;
}

export function createVueBinding(
  page: Page,
  profile: BrowserBindingProfile,
): BindingHarness {
  return createBrowserBindingHarness(
    "vue",
    page,
    profile,
    loadVueBindingBundle,
  );
}
