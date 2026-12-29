import type { Page } from "playwright";
import { resolveCompatSdkEntry } from "../harness/reference.js";
import {
  BINDING_BRIDGE_RUNTIME,
  buildBindingBundle,
  createBrowserBindingHarness,
  type BindingHarness,
  type BrowserBindingProfile,
} from "./vanilla.js";

const LYNX_RUNTIME_SHIM = `
if (typeof globalThis.lynxCoreInject === "undefined") {
  globalThis.lynxCoreInject = {
    tt: {
      _params: {
        initData: {},
        updateData: {},
      },
    },
  };
}
if (typeof globalThis.lynx === "undefined") {
  globalThis.lynx = {
    __globalProps: {},
    __initData: {},
    queueMicrotask(fn) {
      queueMicrotask(fn);
    },
    getJSModule() {
      return { addListener() {}, removeListener() {} };
    },
    getCoreContext() {
      return { addEventListener() {}, removeEventListener() {} };
    },
    registerDataProcessors() {},
    reportError(err) {
      throw err;
    },
  };
}
`;

let lynxBindingBundlePromise: Promise<string> | null = null;

export async function loadLynxBindingBundle(): Promise<string> {
  if (!lynxBindingBundlePromise) {
    lynxBindingBundlePromise = (async () => {
      const lynxEntry = await resolveCompatSdkEntry("better-auth/lynx");
      const pluginsEntry = await resolveCompatSdkEntry(
        "better-auth/client/plugins",
      );
      const source = `
import { createElement, Fragment, root } from "@lynx-js/react";
import { createAuthClient } from ${JSON.stringify(lynxEntry)};
import { organizationClient, twoFactorClient } from ${JSON.stringify(pluginsEntry)};
${BINDING_BRIDGE_RUNTIME}

globalThis.__bloodyBindingMount = (options) => {
  const { client, updateFromFramework, actions } = createBindingController(
    "lynx",
    createAuthClient,
    organizationClient,
    twoFactorClient,
    options,
  );

  function AuthLynxView() {
    const session = client.useSession();
    const activeOrg = client.useActiveOrganization();
    const activeRole = client.useActiveMemberRole();
    const state = updateFromFramework(session, activeOrg, activeRole);
    const container = document.getElementById("bloody-binding-root");
    if (container) {
      container.setAttribute("data-lynx-user", state.user ? state.user.email : "");
      container.setAttribute("data-lynx-org", state.organizationId ?? "");
      container.setAttribute("data-lynx-role", state.role ?? "");
      container.textContent = state.user ? state.user.email : "anonymous";
    }
    return createElement(Fragment, null);
  }

  root.render(createElement(AuthLynxView, null));

  globalThis.__bloodyBindingActions = actions;
  globalThis.__bloodyBindingUnmount = () => {
    root.render(null);
  };
};
`;
      return await buildBindingBundle({
        binding: "lynx",
        source,
        banner: LYNX_RUNTIME_SHIM,
        define: {
          __JS__: "true",
          __BACKGROUND__: "true",
          __MAIN_THREAD__: "false",
          __LEPUS__: "false",
          __DEV__: "false",
          __PROFILE__: "false",
          __ALOG__: "false",
          __ALOG_ELEMENT_API__: "false",
          __ENABLE_SSR__: "false",
          __FIRST_SCREEN_SYNC_TIMING__: '"immediately"',
          __DISABLE_CREATE_SELECTOR_QUERY_INCOMPATIBLE_WARNING__: "true",
          __USE_ELEMENT_TEMPLATE__: "false",
          __COMPONENT_ATTRIBUTES__: "false",
          __EXTRACT_STR__: "false",
          __GLOBAL_PROPS_MODE__: '"json"',
        },
      });
    })();
  }
  return lynxBindingBundlePromise;
}

export function createLynxBinding(
  page: Page,
  profile: BrowserBindingProfile,
): BindingHarness {
  return createBrowserBindingHarness(
    "lynx",
    page,
    profile,
    loadLynxBindingBundle,
  );
}
