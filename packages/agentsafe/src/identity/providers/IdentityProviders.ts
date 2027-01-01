import { ENTRA } from "../EntraTokens.js";
import { AUTH0 } from "./Auth0Tokens.js";
import { OKTA } from "./OktaTokens.js";
import type { ProviderRules } from "./ProviderRules.js";

/** Providers whose tokens need their own reading. */
export const IDENTITY_PROVIDERS = ["entra", "okta", "auth0"] as const;
export type IdentityProvider = (typeof IDENTITY_PROVIDERS)[number];

const RULES: Readonly<Record<IdentityProvider, ProviderRules>> = {
  entra: ENTRA,
  okta: OKTA,
  auth0: AUTH0,
};

/** The rules a provider's tokens are read by. */
export function providerRules(provider: IdentityProvider): ProviderRules {
  return RULES[provider];
}
