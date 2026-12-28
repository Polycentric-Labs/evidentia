import { useId } from "react";

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import type { CollectionManifest } from "@/lib/api";

/**
 * What a collection run read, and whether that was everything.
 *
 * It belongs above the findings: a short list from a run that was cut off looks
 * exactly like a short list from a clean system.
 */
export function CollectionRun({
  manifest,
  limits = [],
  onRaise,
}: {
  manifest: CollectionManifest;
  /** The limits that the form of this collector can set. */
  limits?: readonly string[];
  onRaise?: (limit: string) => void;
}) {
  const id = useId();
  const complete = manifest.is_complete === true;
  const reason = manifest.incomplete_reason || "The server gave no reason.";
  const errors = (manifest.errors ?? []).filter(
    (error) => complete || !reason.includes(error),
  );
  const warnings = manifest.warnings ?? [];
  // A name can also be a limit of the source or of an uploaded report.
  const raisable = (manifest.truncated_by ?? []).filter((limit) =>
    limits.includes(limit),
  );

  return (
    <div className="stack-3 break-words">
      <Alert
        variant={complete ? "success" : "destructive"}
        role={complete ? "status" : "alert"}
        aria-labelledby={`${id}-state`}
      >
        <AlertTitle id={`${id}-state`}>
          {complete ? "Complete run" : "Incomplete run"}
        </AlertTitle>
        <AlertDescription className="stack-2">
          <p>
            {complete
              ? "The collector read everything it set out to read."
              : reason}
          </p>
          {!complete && raisable.length > 0 && (
            <div className="row gap-2 wrap">
              {raisable.map((limit) => (
                <Button
                  key={limit}
                  type="button"
                  size="sm"
                  variant="outline"
                  onClick={() => onRaise?.(limit)}
                >
                  Raise {limit}
                </Button>
              ))}
            </div>
          )}
        </AlertDescription>
      </Alert>

      {errors.length > 0 && (
        <Alert variant="destructive" aria-labelledby={`${id}-errors`}>
          <AlertTitle id={`${id}-errors`}>{count(errors, "error")}</AlertTitle>
          <Messages of={errors} />
        </Alert>
      )}

      {warnings.length > 0 && (
        <Alert role="note" aria-labelledby={`${id}-warnings`}>
          <AlertTitle id={`${id}-warnings`}>
            {count(warnings, "warning")}
          </AlertTitle>
          <Messages of={warnings} />
        </Alert>
      )}

      {manifest.validation?.basis === "fixture" && (
        <p className="text-xs muted">
          This collector has only been checked against recorded answers, never
          against the live service.
        </p>
      )}
      {manifest.validation?.basis === "live" && (
        <p className="text-xs muted">
          This collector was checked against the live service on{" "}
          {manifest.validation.live_run_date} (
          {manifest.validation.live_run_scope}).
        </p>
      )}
    </div>
  );
}

const count = (messages: string[], word: string) =>
  `${messages.length} ${word}${messages.length === 1 ? "" : "s"}`;

function Messages({ of }: { of: string[] }) {
  return (
    <AlertDescription>
      <ul className="reset stack-2">
        {of.map((message, index) => (
          <li key={index}>{message}</li>
        ))}
      </ul>
    </AlertDescription>
  );
}
