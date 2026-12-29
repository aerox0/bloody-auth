import type { Page } from "playwright";
import { resolveCompatSdkEntry } from "../harness/reference.js";
import {
  BINDING_BRIDGE_RUNTIME,
  buildBindingBundle,
  createBrowserBindingHarness,
  type BindingHarness,
  type BrowserBindingProfile,
} from "./vanilla.js";

let solidBindingBundlePromise: Promise<string> | null = null;

export async function loadSolidBindingBundle(): Promise<string> {
  if (!solidBindingBundlePromise) {
    solidBindingBundlePromise = (async () => {
      const solidEntry = await resolveCompatSdkEntry("better-auth/solid");
      const pluginsEntry = await resolveCompatSdkEntry(
        "better-auth/client/plugins",
      );
      const source = `
import { createEffect, createRoot } from "solid-js";
import { createAuthClient } from ${JSON.stringify(solidEntry)};
import { organizationClient, twoFactorClient } from ${JSON.stringify(pluginsEntry)};
${BINDING_BRIDGE_RUNTIME}

globalThis.__bloodyBindingMount = (options) => {
  const { client, updateFromFramework, actions } = createBindingController(
    "solid",
    createAuthClient,
    organizationClient,
    twoFactorClient,
    options,
  );

  const container = document.getElementById("bloody-binding-root");
  if (!container) {
    throw new Error("Missing #bloody-binding-root container");
  }

  const dispose = createRoot((rootDispose) => {
    const session = client.useSession();
    const activeOrg = client.useActiveOrganization();
    const activeRole = client.useActiveMemberRole();

    createEffect(() => {
      const s = session();
      const o = activeOrg();
      const r = activeRole();
      // Read nested reactive store properties so Solid tracks fine-grained changes
      // produced by solid-js/store reconcile().
      const snapshotSession = s
        ? {
            data: s.data
              ? {
                  user: s.data.user
                    ? {
                        id: s.data.user.id,
                        email: s.data.user.email,
                        name: s.data.user.name,
                        twoFactorEnabled: s.data.user.twoFactorEnabled,
                      }
                    : null,
                  session: s.data.session
                    ? {
                        id: s.data.session.id,
                        activeOrganizationId: s.data.session.activeOrganizationId,
                      }
                    : null,
                }
              : null,
            error: s.error,
            isPending: s.isPending,
            isRefetching: s.isRefetching,
          }
        : null;
      const snapshotOrg = o
        ? {
            data: o.data
              ? { id: o.data.id, name: o.data.name, slug: o.data.slug }
              : null,
            error: o.error,
            isPending: o.isPending,
            isRefetching: o.isRefetching,
          }
        : null;
      const snapshotRole = r
        ? {
            data: r.data ? { role: r.data.role } : null,
            error: r.error,
            isPending: r.isPending,
            isRefetching: r.isRefetching,
          }
        : null;

      const state = updateFromFramework(snapshotSession, snapshotOrg, snapshotRole);
      container.textContent = state.user ? state.user.email : "anonymous";
      container.setAttribute("data-solid-user", state.user ? state.user.email : "");
      container.setAttribute("data-solid-org", state.organizationId ?? "");
      container.setAttribute("data-solid-role", state.role ?? "");
    });

    return rootDispose;
  });

  globalThis.__bloodyBindingActions = actions;
  globalThis.__bloodyBindingUnmount = () => {
    dispose();
  };
};
`;
      return await buildBindingBundle({ binding: "solid", source });
    })();
  }
  return solidBindingBundlePromise;
}

export function createSolidBinding(
  page: Page,
  profile: BrowserBindingProfile,
): BindingHarness {
  return createBrowserBindingHarness(
    "solid",
    page,
    profile,
    loadSolidBindingBundle,
  );
}
