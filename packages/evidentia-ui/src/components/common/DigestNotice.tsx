import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { DIGESTS_UNAVAILABLE } from "@/lib/digest";

/** Says why `subject` does not work on a page where the browser offers no digests. */
export function DigestNotice({ subject }: { subject: string }) {
  return (
    <Alert>
      <AlertTitle>{subject} needs https or localhost</AlertTitle>
      <AlertDescription>{DIGESTS_UNAVAILABLE}</AlertDescription>
    </Alert>
  );
}
