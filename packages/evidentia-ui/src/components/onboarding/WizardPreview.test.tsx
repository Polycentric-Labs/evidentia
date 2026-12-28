import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";

import { WizardPreview } from "@/components/onboarding/WizardPreview";
import { useWizardStore } from "@/lib/wizard-store";

const EVIDENTIA_YAML = "organization: Example\nframeworks:\n  - nist-csf-2.0\n";

beforeEach(() => {
  useWizardStore.getState().setPreview({
    evidentia_yaml: EVIDENTIA_YAML,
    my_controls_yaml: "controls: []\n",
    system_context_yaml: "system: {}\n",
    recommended_frameworks: ["nist-csf-2.0"],
  });
});
afterEach(() => {
  cleanup();
  getSelection()?.removeAllRanges();
  useWizardStore.getState().reset();
  vi.unstubAllGlobals();
});

/** Press Copy in a browser whose clipboard is `clipboard`. */
async function copyWith(clipboard: Pick<Clipboard, "writeText"> | undefined) {
  vi.stubGlobal("navigator", { userAgent: navigator.userAgent, clipboard });
  render(
    <QueryClientProvider client={new QueryClient()}>
      <WizardPreview />
    </QueryClientProvider>,
  );
  const button = screen.getByRole("button", { name: "Copy evidentia.yaml" });
  await act(async () => fireEvent.click(button));
  return button;
}

it("copies a file", async () => {
  const writeText = vi.fn(async () => {});
  const button = await copyWith({ writeText });
  expect(writeText).toHaveBeenCalledWith(EVIDENTIA_YAML);
  expect(button).toHaveTextContent("Copied");
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  expect(getSelection()?.toString()).toBe("");
});

// A page that came over plain http from another computer has no clipboard.
it("selects the text and says why where the browser offers no clipboard", async () => {
  const button = await copyWith(undefined);
  const alert = screen.getByRole("alert");
  expect(alert).toHaveTextContent(
    "only on a page that came over https or from localhost",
  );
  expect(alert).toHaveTextContent("The text is selected");
  expect(getSelection()?.toString()).toBe(EVIDENTIA_YAML);
  expect(button).not.toHaveTextContent("Copied");
});

it("selects the text when the browser refuses, and forgets that after a copy", async () => {
  const writeText = vi
    .fn<Clipboard["writeText"]>()
    .mockRejectedValueOnce(new DOMException("no", "NotAllowedError"))
    .mockResolvedValue();
  const button = await copyWith({ writeText });
  const alert = screen.getByRole("alert");
  expect(alert).toHaveTextContent("The text is selected");
  // The address of the page is not the reason here.
  expect(alert).not.toHaveTextContent("https");
  expect(getSelection()?.toString()).toBe(EVIDENTIA_YAML);
  expect(button).not.toHaveTextContent("Copied");

  await act(async () => fireEvent.click(button));
  expect(button).toHaveTextContent("Copied");
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();
});
