import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";

/**
 * Merge Tailwind classes correctly — later utilities win over earlier ones
 * for conflicting classes. Used throughout shadcn/ui components.
 */
export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

/**
 * Title of a stored gap report. The reports of two systems in one
 * organization differ in the system name only.
 */
export function reportName(report: {
  organization: string;
  system_name: string | null;
}): string {
  const organization = report.organization || "(unknown org)";
  return report.system_name
    ? `${organization}, ${report.system_name}`
    : organization;
}
