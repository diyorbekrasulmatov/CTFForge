import { AlertTriangle, ArrowUpRight, FilePlus2, FileText, Flag } from "lucide-react";
import { Badge, Button } from "../../components/ui/Primitives";

export interface CryptoResultActionsProps {
  actionPrefix: string;
  canSaveToChallenge: boolean;
  activeActionKey: string | null;
  isTruncated?: boolean;
  truncationDetail?: string;
  useAsInputLabel?: string;
  onUseAsInput?: () => void;
  onSaveFlagCandidate?: () => void;
  saveFindingLabel?: string;
  onSaveFinding?: () => void;
  onSaveNote?: () => void;
}

export function CryptoResultActions({
  actionPrefix,
  canSaveToChallenge,
  activeActionKey,
  isTruncated = false,
  truncationDetail,
  useAsInputLabel = "Use as Input",
  onUseAsInput,
  onSaveFlagCandidate,
  saveFindingLabel = "Save Finding",
  onSaveFinding,
  onSaveNote,
}: CryptoResultActionsProps) {
  const flagKey = `${actionPrefix}:flag`;
  const findingKey = `${actionPrefix}:finding`;
  const noteKey = `${actionPrefix}:note`;

  const savingFlag = activeActionKey === flagKey;
  const savingFinding = activeActionKey === findingKey;
  const savingNote = activeActionKey === noteKey;

  const hasChallengeActions =
    canSaveToChallenge && Boolean(onSaveFlagCandidate || onSaveFinding || onSaveNote);

  if (!onUseAsInput && !hasChallengeActions) {
    return null;
  }

  const truncTitle =
    truncationDetail ??
    "Output is a truncated preview; transferring or saving this view does not capture the complete output.";

  return (
    <div className="flex flex-wrap items-center gap-1.5">
      {isTruncated ? (
        <span
          role="status"
          title={truncTitle}
          className="inline-flex items-center gap-1"
        >
          <Badge tone="warn">
            <AlertTriangle className="mr-1 inline h-3 w-3" />
            Truncated Preview
          </Badge>
        </span>
      ) : null}

      {onUseAsInput ? (
        <Button
          type="button"
          variant="ghost"
          title={isTruncated ? truncTitle : undefined}
          className="px-2 py-1 text-[11px]"
          onClick={onUseAsInput}
        >
          <ArrowUpRight className="h-3 w-3" />
          {useAsInputLabel}
        </Button>
      ) : null}

      {canSaveToChallenge && onSaveFlagCandidate ? (
        <Button
          type="button"
          variant="secondary"
          disabled={savingFlag}
          className="px-2 py-1 text-[11px]"
          onClick={onSaveFlagCandidate}
        >
          <Flag className="h-3 w-3" />
          {savingFlag ? "Vaulting..." : "Save Flag Candidate"}
        </Button>
      ) : null}

      {canSaveToChallenge && onSaveFinding ? (
        <Button
          type="button"
          variant="secondary"
          disabled={savingFinding}
          title={isTruncated ? truncTitle : undefined}
          className="px-2 py-1 text-[11px]"
          onClick={onSaveFinding}
        >
          <FilePlus2 className="h-3 w-3" />
          {savingFinding ? "Saving..." : saveFindingLabel}
        </Button>
      ) : null}

      {canSaveToChallenge && onSaveNote ? (
        <Button
          type="button"
          variant="secondary"
          disabled={savingNote}
          title={isTruncated ? truncTitle : undefined}
          className="px-2 py-1 text-[11px]"
          onClick={onSaveNote}
        >
          <FileText className="h-3 w-3" />
          {savingNote ? "Saving..." : "Save Note"}
        </Button>
      ) : null}
    </div>
  );
}
