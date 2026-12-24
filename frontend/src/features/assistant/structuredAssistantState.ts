import { toSafePlainTextDisplay } from "../../utils/safeTextRendering";

export type PrivacyTier =
  | "local"
  | "cloud_zdr"
  | "cloud_no_train"
  | "cloud_paid"
  | "cloud_opt_in_warning"
  | "custom"
  | string;

export interface ProviderProfileStatus {
  profile: string;
  label: string;
  tier: PrivacyTier;
  cost: string;
  protocol: string;
  requires_api_key: boolean;
  blocked_by_default: boolean;
  external_egress: boolean;
  privacy_disclosure: string;
  is_enabled: boolean;
  model_name: string;
  base_url: string | null;
  has_api_key: boolean;
  retention_acknowledged: boolean;
}

export interface AssistantProviderOption {
  profile: string;
  label: string;
  tier: PrivacyTier;
  cost: string;
  model_name: string;
  external_egress: boolean;
  privacy_disclosure: string;
}

export interface StructuredPreview {
  provider: string;
  provider_label: string;
  model_name: string;
  destination_endpoint: string;
  destination_digest: string;
  privacy_tier: string;
  external_egress: boolean;
  privacy_disclosure: string;
  payload: string;
  digest: string;
  token: string;
  expires_at: string;
  redacted_fields: number;
}

export interface StructuredSuggestedAction {
  kind: "lab_handoff" | "finding_draft" | "none";
  lab?: "crypto" | "forensics" | "web" | "binary" | null;
  title?: string | null;
  severity?: "info" | "low" | "medium" | "high" | null;
  summary?: string | null;
}

export interface StructuredProposal {
  id: string;
  provider: string;
  recommendation: string;
  summary: string;
  explanation: string;
  next_steps: string[];
  evidence_refs: string[];
  suggested_action?: StructuredSuggestedAction | null;
  status: "pending" | "approved" | "rejected";
  created_finding_id?: string | null;
}

export function getPrivacyTierBadge(tier: PrivacyTier): {
  tone: "success" | "cyan" | "neutral" | "warn";
  label: string;
} {
  switch (tier) {
    case "local":
      return { tone: "success", label: "LOCAL · ZERO EGRESS" };
    case "cloud_zdr":
      return { tone: "cyan", label: "CLOUD · ZDR" };
    case "cloud_no_train":
    case "cloud_paid":
      return { tone: "neutral", label: "CLOUD · NO TRAIN" };
    case "cloud_opt_in_warning":
      return { tone: "warn", label: "RETENTION WARNING" };
    case "custom":
      return { tone: "warn", label: "CUSTOM ENDPOINT" };
    default:
      return { tone: "neutral", label: "PROVIDER" };
  }
}

const MARKDOWN_IMAGE_RE = /!\[[^\]]*\]\([^)]*\)/g;

export function sanitizeAssistantDisplayText(
  raw: string | null | undefined,
  fallback = "",
): string {
  const plain = toSafePlainTextDisplay(raw, fallback);
  return plain.replace(MARKDOWN_IMAGE_RE, "[image removed]");
}

export function canSaveProviderProfile(params: {
  profile: ProviderProfileStatus;
  isEnabled: boolean;
  retentionAcknowledged: boolean;
  hasNewApiKey: boolean;
  clearApiKey: boolean;
}): { ok: boolean; reason: string | null } {
  const { profile, isEnabled, retentionAcknowledged, hasNewApiKey, clearApiKey } = params;
  if (!isEnabled) {
    return { ok: true, reason: null };
  }
  if (profile.blocked_by_default && !retentionAcknowledged) {
    return {
      ok: false,
      reason: "Acknowledge the retention/training privacy warning before enabling this provider.",
    };
  }
  const willHaveKey = hasNewApiKey || (profile.has_api_key && !clearApiKey);
  if (profile.requires_api_key && !willHaveKey) {
    return {
      ok: false,
      reason: "Provide an API key (or keep an existing stored key) before enabling.",
    };
  }
  return { ok: true, reason: null };
}
