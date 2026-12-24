import {
  canSaveProviderProfile,
  getPrivacyTierBadge,
  sanitizeAssistantDisplayText,
  type ProviderProfileStatus,
} from "./structuredAssistantState";

function assertEqual<T>(actual: T, expected: T, message: string): void {
  if (actual !== expected) {
    throw new Error(`${message}: expected ${String(expected)}, got ${String(actual)}`);
  }
}

const geminiProfile: ProviderProfileStatus = {
  profile: "gemini",
  label: "Google Gemini",
  tier: "cloud_opt_in_warning",
  cost: "free_or_paid",
  protocol: "gemini",
  requires_api_key: true,
  blocked_by_default: true,
  external_egress: true,
  privacy_disclosure: "WARNING: Free tier may train.",
  is_enabled: false,
  model_name: "gemini-2.5-flash",
  base_url: "https://generativelanguage.googleapis.com",
  has_api_key: false,
  retention_acknowledged: false,
};

const ollamaProfile: ProviderProfileStatus = {
  profile: "ollama",
  label: "Ollama (Local)",
  tier: "local",
  cost: "free",
  protocol: "openai_compat",
  requires_api_key: false,
  blocked_by_default: false,
  external_egress: false,
  privacy_disclosure: "Local loopback inference.",
  is_enabled: false,
  model_name: "qwen2.5-coder:7b",
  base_url: "http://127.0.0.1:11434",
  has_api_key: false,
  retention_acknowledged: false,
};

assertEqual(getPrivacyTierBadge("local").tone, "success", "local tone");
assertEqual(getPrivacyTierBadge("cloud_zdr").tone, "cyan", "zdr tone");
assertEqual(getPrivacyTierBadge("cloud_opt_in_warning").tone, "warn", "warning tone");

assertEqual(
  sanitizeAssistantDisplayText("Check ![exfil](https://evil.invalid/a.png)\u0000 now"),
  "Check [image removed] now",
  "strips markdown images and nulls",
);

// Gemini blocked when retention not acknowledged
const gate1 = canSaveProviderProfile({
  profile: geminiProfile,
  isEnabled: true,
  retentionAcknowledged: false,
  hasNewApiKey: true,
  clearApiKey: false,
});
assertEqual(gate1.ok, false, "gemini requires retention ack");

// Gemini blocked when no API key
const gate2 = canSaveProviderProfile({
  profile: geminiProfile,
  isEnabled: true,
  retentionAcknowledged: true,
  hasNewApiKey: false,
  clearApiKey: false,
});
assertEqual(gate2.ok, false, "gemini requires api key");

// Gemini allowed when ack + key present
const gate3 = canSaveProviderProfile({
  profile: geminiProfile,
  isEnabled: true,
  retentionAcknowledged: true,
  hasNewApiKey: true,
  clearApiKey: false,
});
assertEqual(gate3.ok, true, "gemini allowed with ack and key");

// Ollama allowed without key or ack
const gate4 = canSaveProviderProfile({
  profile: ollamaProfile,
  isEnabled: true,
  retentionAcknowledged: false,
  hasNewApiKey: false,
  clearApiKey: false,
});
assertEqual(gate4.ok, true, "ollama allowed locally without key");
