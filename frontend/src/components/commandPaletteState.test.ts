import type { KBSearchHit } from "../types/api";
import {
  filterStaticPaletteItems,
  isEditableTarget,
  mapSearchHitsToPaletteItems,
  stepActiveIndex,
} from "./commandPaletteState";

function assert(condition: boolean, message: string): void {
  if (!condition) {
    throw new Error(`Assertion failed: ${message}`);
  }
}

const staticItems = [
  { id: "1", label: "Go to Dashboard", section: "Navigation", onSelect: () => undefined },
  { id: "2", label: "Go to Knowledge Base", section: "Platform", onSelect: () => undefined },
  { id: "3", label: "Go to Crypto Lab", section: "Labs", onSelect: () => undefined },
];

assert(filterStaticPaletteItems(staticItems, "").length === 3, "empty query returns all");
assert(filterStaticPaletteItems(staticItems, "  crypto ").length === 1, "matches label");
assert(filterStaticPaletteItems(staticItems, "platform").length === 1, "matches section");

assert(stepActiveIndex(-1, 1, 3) === 0, "down from -1 picks 0");
assert(stepActiveIndex(-1, -1, 3) === 2, "up from -1 picks last");
assert(stepActiveIndex(2, 1, 3) === 0, "wraps forward");
assert(stepActiveIndex(0, -1, 3) === 2, "wraps backward");
assert(stepActiveIndex(0, 1, 0) === -1, "empty list returns -1");

let openedChallenge = "";
let openedKb = 0;
const hits: KBSearchHit[] = [
  {
    entity_type: "challenge",
    entity_id: "c1",
    challenge_id: "c1",
    title: "RSA Challenge",
    snippet: "Small exponent",
    category: "crypto",
    score: 0.9,
  },
  {
    entity_type: "technique",
    entity_id: "t1",
    challenge_id: null,
    title: "Wiener Attack",
    snippet: "Continued fractions",
    category: "crypto",
    score: 0.8,
  },
];
const mapped = mapSearchHitsToPaletteItems(hits, {
  onOpenChallenge: (cid) => {
    openedChallenge = cid;
  },
  onOpenKnowledgeBase: () => {
    openedKb += 1;
  },
});
assert(mapped.length === 2, "mapped 2 search hits");
mapped[0]!.onSelect();
mapped[1]!.onSelect();
assert(openedChallenge === "c1", "challenge hit opens challenge");
assert(openedKb === 1, "technique hit opens KB");

assert(isEditableTarget("INPUT", false) === true, "input is editable");
assert(isEditableTarget("textarea", false) === true, "textarea is editable");
assert(isEditableTarget("DIV", true) === true, "contentEditable is editable");
assert(isEditableTarget("BUTTON", false) === false, "button is not editable");
