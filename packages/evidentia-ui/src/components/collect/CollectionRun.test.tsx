import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";

import { CollectionRun } from "@/components/collect/CollectionRun";
import type { CollectionManifest } from "@/lib/api";

const manifest = (changes: Partial<CollectionManifest> = {}): CollectionManifest => ({
  run_id: "run-1",
  collector_id: "aws",
  collector_version: "test",
  collection_started_at: "2026-12-01T10:00:00Z",
  total_findings: 0,
  is_complete: true,
  incomplete_reason: null,
  truncated: false,
  truncated_by: [],
  warnings: [],
  errors: [],
  ...changes,
});

const CUT = manifest({
  is_complete: false,
  incomplete_reason:
    "aws-security-hub: stopped at max_findings=1000, the source has more",
  truncated: true,
  truncated_by: ["max_findings", "show_network_policies_max_rows"],
});

describe("CollectionRun", () => {
  it("says that a complete run is complete and raises no alarm", () => {
    render(<CollectionRun manifest={manifest()} />);
    expect(screen.getByRole("status")).toHaveTextContent("Complete run");
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    expect(screen.queryByText(/warning/i)).not.toBeInTheDocument();
  });

  it("announces an incomplete run with the reason of the server", () => {
    render(<CollectionRun manifest={CUT} />);
    const alert = screen.getByRole("alert");
    expect(alert).toHaveTextContent("Incomplete run");
    expect(alert).toHaveTextContent(CUT.incomplete_reason!);
    expect(screen.queryByText("Complete run")).not.toBeInTheDocument();
  });

  it("never takes a missing answer for a complete run", () => {
    render(
      <CollectionRun
        manifest={manifest({ is_complete: undefined, incomplete_reason: "" })}
      />,
    );
    expect(screen.getByRole("alert")).toHaveTextContent(
      "Incomplete runThe server gave no reason.",
    );
  });

  it("offers the limits that the form can raise, and only those", async () => {
    const raise = vi.fn();
    render(
      <CollectionRun
        manifest={CUT}
        limits={["max_findings", "max_users"]}
        onRaise={raise}
      />,
    );
    await userEvent.click(
      screen.getByRole("button", { name: "Raise max_findings" }),
    );
    expect(raise).toHaveBeenCalledExactlyOnceWith("max_findings");
    expect(screen.getAllByRole("button")).toHaveLength(1);
  });

  it("shows warnings apart from the reason, without calling the run incomplete", () => {
    render(
      <CollectionRun manifest={manifest({ warnings: ["one", "two"] })} />,
    );
    expect(screen.getByText("Complete run")).toBeInTheDocument();
    const warnings = screen.getByRole("note", { name: "2 warnings" });
    expect(warnings).toHaveTextContent("one");
    expect(warnings).toHaveTextContent("two");
  });

  it("shows an error that a run counts as complete all the same", () => {
    render(
      <CollectionRun
        manifest={manifest({ errors: ["bucket b was skipped"] })}
      />,
    );
    expect(screen.getByRole("alert")).toHaveTextContent("bucket b was skipped");
  });

  it("does not repeat an error that the reason already names", () => {
    render(
      <CollectionRun
        manifest={manifest({
          is_complete: false,
          incomplete_reason: "users: denied; groups: denied",
          errors: ["users: denied", "groups: denied", "roles: denied"],
        })}
      />,
    );
    expect(screen.getAllByText(/users: denied/)).toHaveLength(1);
    expect(screen.getByText("roles: denied")).toBeInTheDocument();
  });

  it.each([
    [
      { basis: "fixture" as const },
      /only been checked against recorded answers/,
    ],
    [
      {
        basis: "live" as const,
        live_run_date: "2026-11-02",
        live_run_scope: "one test organization",
      },
      /checked against the live service on 2026-11-02 \(one test organization\)/,
    ],
  ])("says how the collector has been checked: %o", (validation, text) => {
    render(<CollectionRun manifest={manifest({ validation })} />);
    expect(screen.getByText(text)).toBeInTheDocument();
  });
});
