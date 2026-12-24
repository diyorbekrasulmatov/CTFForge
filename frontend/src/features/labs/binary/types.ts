/** Parser outputs contain structural counts, known classifications and fixed labels only. */
export type BinaryMetadata = {
  format: "ELF" | "PE";
  architecture: string;
  bits: 32 | 64;
  endian: "Little" | "Big";
  kind: string;
  sections: number;
  facts: { label: string; value: string }[];
  partial: boolean;
};
