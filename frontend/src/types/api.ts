export interface ApiErrorEnvelope {
  error: {
    code: string;
    message: string;
    details?: unknown;
  };
}

export interface User {
  id: string;
  username: string;
  email: string | null;
  role: "admin" | "member" | string;
  is_active: boolean;
  last_login_at: string | null;
  created_at: string;
}

export interface LoginResponse {
  user: User;
  csrf_token: string;
}

export interface HealthResponse {
  auth_enabled?: boolean;
  local_operator?: boolean;
  status: string;
  service: string;
  run_mode: string;
  job_backend: string;
}

export interface ReviewScope {
  id: string;
  target: string | null;
  tools: ("http_headers" | "pcap_summary")[];
  confirmed_at: string;
  expires_at: string;
  revoked_at: string | null;
  status: "active" | "expired" | "revoked" | "unavailable";
}

export interface SettingItem {
  key: string;
  value: unknown;
  is_secret: boolean;
  updated_at: string;
}

export interface AuditEvent {
  id: string;
  actor_user_id: string | null;
  actor_username?: string | null;
  action: string;
  target_type: string | null;
  target_id: string | null;
  metadata_json: Record<string, unknown> | null;
  ip_address: string | null;
  created_at: string;
}

export interface AuditListQueryParams {
  limit?: number;
  offset?: number;
  action?: string;
  actorUserId?: string;
  targetType?: string;
  createdAfter?: string;
  createdBefore?: string;
}

export interface UsersListQueryParams {
  limit?: number;
  offset?: number;
}

export type ChallengeCategory =
  | "crypto"
  | "forensics"
  | "web"
  | "pwn"
  | "reversing"
  | "misc"
  | "osint"
  | "stego"
  | "network"
  | "other";

export type ChallengeStatus = "new" | "investigating" | "stuck" | "solved" | "archived";
export type ChallengeDifficulty = "easy" | "medium" | "hard" | "insane";

export interface Challenge {
  id: string;
  title: string;
  slug: string;
  category: ChallengeCategory | string;
  difficulty: ChallengeDifficulty | string;
  points: number | null;
  event_name: string | null;
  description: string;
  flag_format_regex: string | null;
  remote_info: string | null;
  status: ChallengeStatus | string;
  time_spent_seconds: number;
  tags: string[];
  file_count: number;
  flag_count: number;
  confirmed_flag_count: number;
  archived_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface ChallengeHint {
  id: string;
  challenge_id: string;
  title: string;
  content: string | null;
  cost_points: number | null;
  is_unlocked: boolean;
  created_at: string;
}

export interface ChallengeFile {
  id: string;
  challenge_id: string;
  parent_file_id: string | null;
  original_filename: string;
  sha256: string;
  md5: string;
  sha1: string;
  size_bytes: number;
  detected_mime: string;
  magic_description: string;
  is_extracted_child: boolean;
  is_notable: boolean;
  has_analysis?: boolean;
  created_at: string;
}

export interface ChallengeFileDeleteResponse {
  deleted: boolean;
  file_id: string;
  blob_removed: boolean;
  detached_findings: number;
  detached_jobs: number;
  used_challenge_bytes: number;
  remaining_quota_bytes: number;
}

export interface HexLine {
  offset: number;
  offset_hex: string;
  hex: string;
  ascii: string;
}

export interface HexPage {
  offset: number;
  limit: number;
  total_size: number;
  bytes_returned: number;
  redacted: boolean;
  redacted_spans_count: number;
  lines: HexLine[];
}

export interface MaskedFlag {
  id: string;
  challenge_id: string;
  value_masked: string;
  status: "candidate" | "confirmed" | "rejected" | string;
  source_type: string;
  source_ref_id: string | null;
  confirmed_at: string | null;
  created_at: string;
  remaining_confirmed_flags?: number | null;
  challenge_status?: ChallengeStatus | string | null;
}

export interface RevealedFlag {
  id: string;
  challenge_id: string;
  value: string;
  status: string;
}

export interface TimelineEvent {
  id: string;
  challenge_id: string;
  actor_user_id: string | null;
  event_type: string;
  summary: string;
  details_json: Record<string, unknown> | null;
  created_at: string;
}

export type ToolStateId = "ready" | "sandbox_unavailable" | "probe_failed" | "not_installed";

export interface ToolStatus {
  tool_id: string;
  display_name: string;
  description: string;
  worker_profile: string;
  requires_file: boolean;
  available: boolean;
  state?: ToolStateId;
  state_detail?: string | null;
  last_succeeded_at?: string | null;
  require_confinement?: boolean;
  confinement_active?: boolean;
  binary_path: string | null;
  version: string | null;
  params_schema: Record<string, unknown>;
}

export interface JobArtifact {
  id: string;
  job_id: string;
  artifact_type: string;
  name: string;
  sha256: string;
  size_bytes: number;
  created_at: string;
}

export interface JobItem {
  id: string;
  challenge_id: string;
  challenge_title?: string | null;
  file_id: string | null;
  file_name?: string | null;
  tool_id: string;
  worker_profile: string;
  status: string;
  params_json: Record<string, unknown> | null;
  equivalent_cli: string;
  exit_code: number | null;
  stdout_preview: string;
  stderr_preview: string;
  is_truncated: boolean;
  error_message: string | null;
  started_at: string | null;
  finished_at: string | null;
  created_at: string;
  artifacts: JobArtifact[];
}

export interface JobsListQueryParams {
  status?: string;
  toolId?: string;
  challengeId?: string;
  limit?: number;
  offset?: number;
}

export interface AnalysisResultSection {
  id: string;
  section: string;
  severity: "info" | "notable" | "warning" | string;
  title: string;
  payload_json: Record<string, unknown> | unknown[] | null;
  created_at: string;
}

export interface AnalysisRun {
  id: string;
  challenge_id: string;
  file_id: string;
  status: string;
  summary_json: Record<string, unknown> | null;
  suggested_categories_json: Array<{
    category: string;
    score: number;
    reasons: string[];
    next_steps: string[];
  }> | null;
  notable_count: number;
  started_at: string | null;
  finished_at: string | null;
  created_at: string;
  results: AnalysisResultSection[];
}

export interface FindingItem {
  id: string;
  challenge_id: string;
  file_id: string | null;
  job_id: string | null;
  title: string;
  category: string;
  severity: string;
  confidence: string;
  content: string;
  evidence_json: Record<string, unknown> | unknown[] | null;
  created_at: string;
  updated_at: string;
}

export interface NoteItem {
  id: string;
  challenge_id: string;
  title: string;
  content_markdown: string;
  pinned: boolean;
  created_at: string;
  updated_at: string;
}

export interface WriteupItem {
  id: string;
  challenge_id: string;
  version: number;
  title: string;
  content_markdown: string;
  lessons_learned: string;
  include_flag_explicit: boolean;
  is_published_kb: boolean;
  created_at: string;
  updated_at: string;
}

export interface ReportExportResponse {
  filename: string;
  included_flag: boolean;
  markdown: string;
}

export interface DashboardSummary {
  counts: {
    total_challenges: number;
    active_challenges: number;
    solved_challenges: number;
    archived_challenges?: number;
    total_jobs: number;
    total_findings: number;
    flag_candidates: number;
    confirmed_flags: number;
    tools_available: number;
    tools_runnable?: number;
    tools_total: number;
  };
  sandbox_active?: boolean;
  recent_challenges: Array<{ id: string; title: string; category: string; status: string }>;
  recent_jobs: Array<{ id: string; challenge_id: string; tool_id: string; status: string; exit_code: number | null }>;
  recent_findings: Array<{ id: string; challenge_id: string; title: string; severity: string; confidence: string }>;
}

// Phase 6a Crypto Lab Types
export interface CryptoRecipeParamSpec {
  name: string;
  label: string;
  type: "int" | "string" | "select";
  default: string | number | boolean;
  min?: number;
  max?: number;
  options?: string[];
}

export interface CryptoRecipeOperation {
  id: string;
  label: string;
  category: string;
  params?: CryptoRecipeParamSpec[];
}

export interface CryptoRecipeStepSpec {
  op: string;
  params: Record<string, string | number | boolean>;
}

export interface SavedCryptoRecipe {
  id: string;
  name: string;
  description: string;
  steps: CryptoRecipeStepSpec[];
  tags: string[];
  created_by: string | null;
  created_at: string;
}

export interface ImportedCryptoRecipePreview {
  name: string;
  description: string;
  steps: CryptoRecipeStepSpec[];
  tags: string[];
  warnings: string[];
}

export interface RecipeImportResponse {
  detected_format: string;
  recipes: ImportedCryptoRecipePreview[];
  warnings: string[];
  saved: boolean;
  saved_items: SavedCryptoRecipe[];
}

export interface CryptoModuleInfo {
  id: string;
  title: string;
  description: string;
  limitations: string;
}

export interface CryptoCatalogResponse {
  modules: CryptoModuleInfo[];
  recipe_operations: CryptoRecipeOperation[];
  des_warning: string;
}

export interface CryptoRecipeResponse {
  success: boolean;
  error: string | null;
  initial_length: number;
  input_length?: number;
  output_length?: number;
  output_truncated?: boolean;
  final_output: string;
  matched_flags?: string[];
  steps: Array<{
    step_index: number;
    operation: string;
    params?: Record<string, unknown>;
    output_preview: string;
    length: number;
    full_length?: number;
    preview_truncated?: boolean;
    output_truncated?: boolean;
    entropy: number;
  }>;
  explanation: string;
  limitations: string;
}

export interface CryptoFrequencyResponse {
  length_chars: number;
  alpha_count: number;
  shannon_entropy: number;
  index_of_coincidence: number;
  ioc_interpretation: string;
  chi_squared_english: number;
  printable_score: number;
  letter_frequencies: Array<{
    letter: string;
    count: number;
    observed_pct: number;
    expected_english_pct: number;
  }>;
  top_bigrams: Array<{ ngram: string; count: number }>;
  top_trigrams: Array<{ ngram: string; count: number }>;
  estimated_key_lengths: Array<{ key_length: number; avg_column_ioc: number }>;
  explanation: string;
  limitations: string;
}

export interface CryptoClassicalResponse {
  cipher: string;
  mode: string;
  output: string;
  recovered_key?: string;
  matched_flags?: string[];
  candidates: Array<Record<string, unknown>>;
  explanation: string;
  limitations: string;
}

export interface CryptoXorResponse {
  mode: string;
  best?: Record<string, unknown> | null;
  candidates?: Array<Record<string, unknown>>;
  keysize_estimates?: Array<{ keysize: number; normalized_hamming: number }>;
  matches?: Array<{
    offset: number;
    printable_ratio: number;
    printable_score: number;
    recovered_text: string;
    recovered_hex: string;
    matched_flags?: string[];
  }>;
  target_mode?: string;
  target_length?: number;
  total_printable_windows?: number;
  scored_candidates?: number;
  candidates_truncated?: boolean;
  matches_truncated?: boolean;
  budget_exhausted?: boolean;
  truncated?: boolean;
  output_truncated?: boolean;
  output_length?: number;
  matched_flags?: string[];
  output_hex?: string;
  output_base64?: string;
  output_utf8?: string;
  explanation: string;
  limitations: string;
}

export interface CryptoSymmetricResponse {
  algorithm: string;
  mode: string;
  operation: string;
  obsolete_algorithm: boolean;
  warnings: string[];
  output_hex?: string;
  output_base64?: string;
  output_utf8?: string;
  tag_hex?: string | null;
  matched_flags?: string[];
  ecb_analysis?: {
    block_size: number;
    total_blocks: number;
    unique_blocks: number;
    repeated_block_count: number;
    ecb_detected: boolean;
    repeated_blocks?: Array<{ block_hex: string; block_indices: number[] }>;
  } | null;
  explanation: string;
  limitations: string;
}

export interface CryptoRsaResponse {
  attack: string;
  succeeded: boolean;
  factored?: boolean;
  prime_factorization_complete?: boolean;
  decryption_verified?: boolean | null;
  factors?: string[];
  modulus_bits?: number;
  security_indicators?: string[];
  p?: string | null;
  q?: string | null;
  d?: string | null;
  ciphertext_c?: string | null;
  m_int?: string;
  m_hex?: string;
  m_utf8?: string;
  matched_flags?: string[];
  wrap_offset_k?: number;
  derivation_steps: string[];
  explanation: string;
  limitations: string;
}

export interface CryptoPaddingOracleResponse {
  simulator_only: boolean;
  local_key_hex: string;
  iv_hex: string;
  ciphertext_hex: string;
  block_count: number;
  total_oracle_queries: number;
  blocks: Array<{
    block_index: number;
    previous_block_hex: string;
    ciphertext_block_hex: string;
    intermediate_state_hex: string;
    recovered_block_hex: string;
    recovered_ascii: string;
    oracle_queries_used: number;
  }>;
  recovered_padded_hex: string;
  pkcs7_pad_len: number;
  recovered_plaintext_hex: string;
  recovered_plaintext_utf8: string;
  matched_flags?: string[];
  explanation: string;
  limitations: string;
}

export interface CryptoHashResponse {
  mode: string;
  input_length: number;
  identified: Array<{
    algorithm: string;
    confidence: string;
    bit_length: number | null;
    hashcat_mode: string | null;
    john_format: string | null;
    notes: string;
  }>;
  digests: Record<string, string>;
  explanation: string;
  limitations: string;
}

export interface CryptoAutoSolveCandidate {
  rank: number;
  steps: string[];
  reasoning: string[];
  output_text: string;
  output_length?: number;
  output_truncated?: boolean;
  entropy: number;
  chi_squared: number;
  printable_score: number;
  verified_flag_match: boolean;
  verification_status: "verified_flag_pattern" | "unverified_heuristic_candidate" | string;
  matched_flags: string[];
}

export interface CryptoAutoSolveResponse {
  verified_recovery: boolean;
  verification_notice: string;
  states_explored: number;
  states_expanded?: number;
  budget_exhausted?: boolean;
  max_depth: number;
  candidates: CryptoAutoSolveCandidate[];
  explanation: string;
  limitations: string;
}

export interface CryptoLoadedFileResponse {
  file_id: string;
  challenge_id: string;
  filename: string;
  size_bytes: number;
  loaded_bytes: number;
  truncated: boolean;
  utf8_text: string;
  hex_text: string;
  base64_text: string;
}

// Phase 6b Forensics & Steganography Lab Types
export interface ForensicsModuleInfo {
  id: string;
  title: string;
  description: string;
  limitations: string;
}

export interface ForensicsCatalogResponse {
  modules: ForensicsModuleInfo[];
  tool_availability: Record<string, boolean>;
  python_capabilities: Record<string, boolean>;
  timeout_semantics: string;
}

export interface ForensicsPromotedChild {
  source_entry: string;
  challenge_file_id: string;
  parent_file_id: string;
  sanitized_filename: string;
  size_bytes: number;
  sha256: string;
  detected_mime: string;
  redacted_flag_spans: number;
  is_nested_archive: boolean;
  auto_analyzed?: boolean;
}

export interface ForensicsOverviewResponse {
  filename: string;
  hashes: {
    size_bytes: number;
    md5: string;
    sha1: string;
    sha256: string;
  };
  type_info: {
    detected_kind: string;
    libmagic_mime: string;
    libmagic_description: string;
    extension: string;
    extension_mismatch: boolean;
    mismatch_reason: string;
  };
  structural_header: Record<string, unknown>;
  entropy: {
    overall: number;
    high_entropy: boolean;
    block_size: number;
    blocks: Array<{ index: number; offset: number; size: number; entropy: number }>;
  };
  embedded: {
    embedded_signatures: Array<{ offset: number; offset_hex?: string; signature: string }>;
    trailing_data: { format: string; eof_offset: number; trailing_bytes: number } | null;
  };
  metadata: {
    pillow: {
      format: string | null;
      mode: string;
      width: number;
      height: number;
      frames: number;
      info: Record<string, string>;
      info_truncated: boolean;
    } | null;
    pillow_warning: string | null;
    exiftool_available: boolean;
    exiftool: unknown;
    exiftool_stderr: string;
  };
  limitations: string;
  masked_flags: string[];
}

export interface ForensicsHexResponse {
  offset: number;
  limit: number;
  total_size: number;
  bytes_returned: number;
  redacted_spans_count: number;
  masked_flags: string[];
  lines: HexLine[];
}

export interface ForensicsStringsEntry {
  encoding: string;
  offset: number;
  offset_hex: string;
  length: number;
  value: string;
}

export interface ForensicsStringsResponse {
  offset_start: number;
  bytes_scanned: number;
  total_size: number;
  total_matched: number;
  returned_count: number;
  scan_truncated: boolean;
  omitted_boundary_runs: number;
  budget_exhausted: boolean;
  entries: ForensicsStringsEntry[];
  limitations: string;
  masked_flags: string[];
}

export interface ForensicsCarveCandidate {
  index: number;
  offset: number;
  offset_hex: string;
  length: number;
  exact_bounds: boolean;
  kind: string;
  description: string;
  suggested_filename: string;
  extractable: boolean;
}

export interface ForensicsCarveResponse {
  mode: "scan" | "extract_slice";
  total_size?: number;
  bytes_scanned?: number;
  scan_truncated?: boolean;
  budget_exhausted?: boolean;
  candidates?: ForensicsCarveCandidate[];
  promoted?: boolean;
  promoted_file?: ForensicsPromotedChild | null;
  challenge_quota_remaining_bytes?: number;
  offset?: number;
  length?: number;
  sanitized_filename?: string;
  sha256?: string;
  detected_mime?: string;
  magic_description?: string;
  redacted_spans_count?: number;
  preview_hex_lines?: HexLine[];
  limitations?: string;
  masked_flags: string[];
}

export interface ForensicsArchiveEntry {
  entry_index?: number;
  name: string;
  is_dir: boolean;
  size_bytes: number | null;
  compressed_bytes: number | null;
  encrypted: boolean;
  is_symlink: boolean;
  is_special: boolean;
  is_traversal: boolean;
  bomb_indicator: boolean;
  extractable: boolean;
}

export interface ForensicsArchiveResponse {
  mode: "inspect" | "extract";
  archive_format: string;
  archive_size_bytes?: number;
  total_entries?: number;
  returned_entries?: number;
  truncated?: boolean;
  declared_uncompressed_bytes?: number;
  limits?: {
    max_depth: number;
    max_extract_files: number;
    max_entry_bytes: number;
    max_total_bytes: number;
    max_ratio: number;
  };
  warnings?: string[];
  entries?: ForensicsArchiveEntry[];
  extracted_files?: ForensicsPromotedChild[];
  skipped_entries?: Array<{ archive_entry: string; reason: string }>;
  total_extracted_bytes?: number;
  challenge_quota_remaining_bytes?: number;
  budget_exhausted?: boolean;
  limitations: string;
  masked_flags: string[];
}

export interface ForensicsPngChunk {
  index: number;
  offset: number;
  offset_hex: string;
  type: string;
  critical?: boolean;
  length: number;
  expected_crc_hex?: string;
  computed_crc_hex?: string;
  crc_valid: boolean;
  error?: string;
  ihdr?: Record<string, unknown>;
  text_keyword?: string;
  text_value?: string;
  text_truncated?: boolean;
}

export interface ForensicsImageResponse {
  mode: "png_chunks" | "ihdr_repair" | "bit_plane" | "lsb_extract" | "palette" | "gif_frames";
  total_size?: number;
  ihdr?: Record<string, unknown> | null;
  chunk_count?: number;
  chunks_capped?: boolean;
  truncated_file?: boolean;
  invalid_crc_count?: number;
  trailing_bytes_after_iend?: number;
  chunks?: ForensicsPngChunk[];
  original_width?: number;
  original_height?: number;
  stored_ihdr_crc_hex?: string;
  computed_original_crc_hex?: string;
  ihdr_crc_valid?: boolean;
  repair_succeeded?: boolean;
  recovery_method?: string;
  recovered_width?: number | null;
  recovered_height?: number | null;
  repaired_ihdr_data_hex?: string | null;
  repaired_ihdr_crc_hex?: string | null;
  crc_iterations_tested?: number;
  budget_exhausted?: boolean;
  image_meta?: {
    format: string;
    width: number;
    height: number;
    color_mode: string;
  };
  channel?: string;
  channels?: string;
  bit_plane?: number;
  bit_order?: string;
  pixel_order?: string;
  ones_ratio?: number;
  digital_lsb_flags_scrubbed?: number;
  preview_width?: number | null;
  preview_height?: number | null;
  preview_data_url?: string | null;
  extracted_bytes_count?: number;
  truncated?: boolean;
  printable_ratio?: number;
  redacted_spans_count?: number;
  utf8_preview?: string;
  hex_preview?: string;
  hex_lines?: HexLine[];
  has_palette?: boolean;
  palette_entries?: number;
  colors?: Array<{ index: number; r: number; g: number; b: number; hex: string }>;
  width?: number;
  height?: number;
  total_frames?: number;
  returned_frames?: number;
  frames?: Array<{
    frame_index: number;
    duration_ms: number;
    disposal: number;
    comment: string;
    preview_width: number;
    preview_height: number;
    preview_data_url: string;
  }>;
  visual_redaction_limitation?: string;
  limitations: string;
  masked_flags: string[];
}

export interface ForensicsAudioResponse {
  mode: "inspect" | "spectrogram" | "lsb_extract";
  wav_meta: {
    file_size?: number;
    trailing_bytes?: number;
    format_name?: string;
    channels: number;
    sample_rate_hz: number;
    bits_per_sample: number;
    total_frames?: number;
    duration_sec: number;
  };
  info_tags?: Record<string, string>;
  chunks?: Array<{
    id: string;
    offset: number;
    offset_hex: string;
    declared_size: number;
    available_size: number;
    truncated: boolean;
  }>;
  inspected_channel?: number;
  channel?: number;
  bit_plane?: number;
  bit_order?: string;
  window_start_sec: number;
  window_duration_sec: number;
  window_truncated: boolean;
  waveform_envelope?: Array<{ t_sec: number; min: number; max: number; rms: number }>;
  freq_min_hz?: number;
  freq_max_hz?: number;
  nperseg?: number;
  colormap?: string;
  preview_width?: number;
  preview_height?: number;
  preview_data_url?: string;
  extracted_bytes_count?: number;
  truncated?: boolean;
  printable_ratio?: number;
  redacted_spans_count?: number;
  utf8_preview?: string;
  hex_preview?: string;
  hex_lines?: HexLine[];
  visual_redaction_limitation?: string;
  limitations: string;
  masked_flags: string[];
}

export interface ForensicsPcapResponse {
  mode: "summary" | "stream";
  container: string;
  packets_scanned?: number;
  captured_bytes_scanned?: number;
  truncated_capture?: boolean;
  budget_exhausted: boolean;
  protocol_counts?: Record<string, number>;
  conversations?: Array<{
    endpoint_a: string;
    endpoint_b: string;
    protocol: string;
    packets: number;
    bytes: number;
  }>;
  streams?: Array<{
    stream_index: number;
    protocol: string;
    client: string;
    server: string;
    packets: number;
    payload_bytes: number;
    truncated: boolean;
    sequence_gap?: boolean;
  }>;
  dns_events?: Array<{
    packet: number;
    src: string;
    dst: string;
    qr: string;
    qtype: string;
    queries: string[];
    answers: string[];
  }>;
  http_events?: Array<{
    packet: number;
    src: string;
    dst: string;
    kind: string;
    method?: string;
    host?: string;
    uri?: string;
    user_agent?: string;
    status_code?: string;
    reason?: string;
  }>;
  tls_events?: Array<{
    packet: number;
    src: string;
    dst: string;
    server_name: string;
  }>;
  stream_index?: number;
  protocol?: string;
  client?: string;
  server?: string;
  packet_count?: number;
  direction?: string;
  reassembled_bytes?: number;
  stream_truncated?: boolean;
  redacted_spans_count?: number;
  sequence_gap_detected?: boolean;
  overlap_conflicts?: number;
  ascii_preview?: string;
  hex_lines?: HexLine[];
  limitations: string;
  masked_flags: string[];
}

export interface Technique {
  id: string;
  name: string;
  category: string;
  description: string;
  indicators: string[];
  references: string[];
  created_by: string | null;
  linked_challenges_count: number;
  created_at: string;
  updated_at: string;
}

export interface SavedCommand {
  id: string;
  tool_id: string;
  name: string;
  description: string;
  params: Record<string, unknown>;
  equivalent_cli: string;
  tags: string[];
  created_by: string | null;
  created_at: string;
}

export interface SafeScript {
  id: string;
  challenge_id: string;
  created_by: string | null;
  name: string;
  description: string;
  language: "python";
  code: string;
  code_sha256: string;
  imports_used: string[];
  is_approved: boolean;
  approved_by: string | null;
  approved_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface ScriptRunResult {
  script_id: string;
  code_sha256: string;
  status: string;
  exit_code: number | null;
  stdout: string;
  stderr: string;
  is_truncated: boolean;
  error_message: string | null;
  equivalent_cli: string;
  input_bytes: number;
}

export interface KBSearchHit {
  entity_type: "challenge" | "writeup" | "finding" | "note" | "technique" | "command";
  entity_id: string;
  challenge_id: string | null;
  title: string;
  snippet: string;
  category: string | null;
  score: number;
}

export interface KBSearchResponse {
  query: string;
  engine: "sqlite_fts5" | "sql_like" | "postgres_fts";
  total: number;
  truncated: boolean;
  items: KBSearchHit[];
}

export interface KBWriteupItem {
  writeup_id: string;
  challenge_id: string;
  challenge_title: string;
  category: string;
  difficulty: string;
  points: number | null;
  version: number;
  title: string;
  excerpt: string;
  lessons_learned: string;
  updated_at: string;
}

export interface KBStatsResponse {
  total_challenges: number;
  solved_challenges: number;
  total_points_solved: number;
  by_category: Record<string, { total: number; solved: number }>;
  by_difficulty: Record<string, { total: number; solved: number }>;
  published_writeups: number;
  techniques_count: number;
  saved_commands_count: number;
  scripts_count: number;
  top_techniques: Array<{ id: string; name: string; category: string; count: number }>;
}

export interface GraphNode {
  id: string;
  kind:
    | "challenge"
    | "file"
    | "analysis"
    | "job"
    | "finding"
    | "flag"
    | "technique"
    | "script"
    | "note"
    | "writeup";
  label: string;
  subtitle: string;
  status: string | null;
  entity_id: string;
}

export interface GraphEdge {
  id: string;
  source: string;
  target: string;
  relation: string;
}

export interface InvestigationGraphResponse {
  challenge_id: string;
  nodes: GraphNode[];
  edges: GraphEdge[];
  truncated: boolean;
  counts: Record<string, number>;
}

export interface InvestigationImportResponse {
  dry_run: boolean;
  nodes_validated: number;
  edges_validated: number;
  notes_imported: number;
  findings_imported: number;
  flags_vaulted: number;
  flags_deduplicated: number;
  techniques_linked: number;
  warnings: string[];
}
