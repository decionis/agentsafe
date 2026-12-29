import type { GuardrailConfig } from "../gateway/GatewayConfig.js";
import { BedrockGuardrailProvider } from "./BedrockGuardrailProvider.js";
import { GuardrailCheck } from "./GuardrailCheck.js";

/** The check a configuration names: one construction for the gateway and `agentsafe mcp`. */
export function configuredGuardrail(section: GuardrailConfig): GuardrailCheck {
  return new GuardrailCheck({
    provider: new BedrockGuardrailProvider({
      guardrailId: section.guardrailId,
      guardrailVersion: section.guardrailVersion,
      ...(section.region === null ? {} : { region: section.region }),
      ...(section.webIdentity === null ? {} : { webIdentity: section.webIdentity }),
    }),
    timeoutMs: section.timeoutMs,
    maxChars: section.maxChars,
  });
}
