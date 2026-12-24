import {
  MAX_RECIPE_STEPS,
  createDefaultRecipeStep,
  formatExecuteRecipeLabel,
  moveRecipeStep,
  serializeRecipeStepsBundle,
} from "./cryptoLabState";
import type { CryptoRecipeOperation } from "../../types/api";

function assert(condition: boolean, message: string): void {
  if (!condition) {
    throw new Error(`Assertion failed: ${message}`);
  }
}

const sampleCatalog: CryptoRecipeOperation[] = [
  { id: "base64_decode", label: "Base64 Decode", category: "encoding", params: [] },
  {
    id: "caesar_shift",
    label: "Caesar Shift",
    category: "substitution",
    params: [{ name: "shift", label: "Shift", type: "int", default: 3, min: -25, max: 25 }],
  },
  {
    id: "xor_key",
    label: "XOR With Key",
    category: "bitwise",
    params: [
      { name: "key", label: "Key", type: "string", default: "20" },
      { name: "key_format", label: "Key Format", type: "select", default: "hex", options: ["hex", "utf8"] },
    ],
  },
];

assert(MAX_RECIPE_STEPS === 12, "max recipe steps preserved at 12");

const s1 = createDefaultRecipeStep("base64_decode", sampleCatalog);
const s2 = createDefaultRecipeStep("caesar_shift", sampleCatalog);
const s3 = createDefaultRecipeStep("xor_key", sampleCatalog);
assert(Object.keys(s1.params).length === 0, "no default params on base64_decode");
assert(s2.params.shift === 3, "caesar_shift default shift=3");
assert(s3.params.key === "20" && s3.params.key_format === "hex", "xor_key defaults");

const movedUp = moveRecipeStep([s1, s2, s3], 2, -1);
assert(movedUp[1]?.op === "xor_key" && movedUp[2]?.op === "caesar_shift", "step moved up cleanly");
const movedEdge = moveRecipeStep([s1, s2], 0, -1);
assert(movedEdge[0]?.op === "base64_decode", "out-of-bounds move is a no-op");

const bundle = JSON.parse(serializeRecipeStepsBundle("  Demo Chain  ", [s1, s2])) as {
  schema: string;
  recipes: Array<{ name: string; steps: Array<{ op: string }> }>;
};
assert(bundle.schema === "ctfforge.recipes.v1", "portable bundle schema tag");
assert(bundle.recipes[0]?.name === "Demo Chain", "trimmed recipe name");
assert(bundle.recipes[0]?.steps.length === 2, "two steps serialized");
assert(formatExecuteRecipeLabel(0) === "Execute Recipe (0 steps)", "zero steps plural label");
assert(formatExecuteRecipeLabel(1) === "Execute Recipe (1 step)", "single step singular label");
assert(formatExecuteRecipeLabel(2) === "Execute Recipe (2 steps)", "multiple steps plural label");
console.log("recipeImportState unit tests passed");
