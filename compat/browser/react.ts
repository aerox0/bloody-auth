import type { Page } from "playwright";
import { resolveCompatSdkEntry } from "../harness/reference.js";
import {
  BINDING_BRIDGE_RUNTIME,
  buildBindingBundle,
  createBrowserBindingHarness,
  type BindingHarness,
  type BrowserBindingProfile,
} from "./vanilla.js";

let reactBindingBundlePromise: Promise<string> | null = null;

export async function loadReactBindingBundle(): Promise<string> {
  if (!reactBindingBundlePromise) {
    reactBindingBundlePromise = (async () => {
      const reactEntry = await resolveCompatSdkEntry("better-auth/react");
      const pluginsEntry = await resolveCompatSdkEntry(
        "better-auth/client/plugins",
      );
      const source = `
import { createElement } from "react";
import { createRoot } from "react-dom/client";
import { createAuthClient } from ${JSON.stringify(reactEntry)};
import { organizationClient, twoFactorClient } from ${JSON.stringify(pluginsEntry)};
${BINDING_BRIDGE_RUNTIME}

globalThis.__bloodyBindingMount = (options) => {
  const { client, updateFromFramework, actions } = createBindingController(
    "react",
    createAuthClient,
    organizationClient,
    twoFactorClient,
    options,
  );

  function AuthStatus() {
    const session = client.useSession();
    const activeOrg = client.useActiveOrganization();
    const activeRole = client.useActiveMemberRole();
    const state = updateFromFramework(session, activeOrg, activeRole);
    return createElement(
      "div",
      {
        "data-react-user": state.user ? state.user.email : "",
        "data-react-org": state.organizationId ?? "",
        "data-react-role": state.role ?? "",
      },
      state.user ? state.user.email : "anonymous",
    );
  }

  const container = document.getElementById("bloody-binding-root");
  if (!container) {
    throw new Error("Missing #bloody-binding-root container");
  }
  const root = createRoot(container);
  root.render(createElement(AuthStatus, null));

  globalThis.__bloodyBindingActions = actions;
  globalThis.__bloodyBindingUnmount = () => {
    root.unmount();
  };
};
`;
      return await buildBindingBundle({ binding: "react", source });
    })();
  }
  return reactBindingBundlePromise;
}

export function createReactBinding(
  page: Page,
  profile: BrowserBindingProfile,
): BindingHarness {
  return createBrowserBindingHarness(
    "react",
    page,
    profile,
    loadReactBindingBundle,
  );
}
