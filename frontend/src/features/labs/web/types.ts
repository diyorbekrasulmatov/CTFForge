/** Only allowlisted labels and structural counts may leave the local parser. */
export type Observation = {
  level: "info" | "review" | "present";
  location: string;
  title: string;
  detail: string;
};

export type Inspection = {
  summary: string;
  observations: Observation[];
  truncated: boolean;
};

export const MAX_INPUT = 1_048_576;
export const MAX_OBSERVATIONS = 100;
