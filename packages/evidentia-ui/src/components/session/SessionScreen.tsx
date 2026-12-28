import type { ReactNode, Ref } from "react";

/** The page around the sign-in form and the refusals: one card on an empty page. */
export function SessionScreen({
  title,
  titleRef,
  children,
}: {
  title: string;
  titleRef?: Ref<HTMLHeadingElement>;
  children: ReactNode;
}) {
  return (
    // Placed from the top: a centered card would move whenever its text changes.
    <main className="min-h-screen bg-background px-4 pb-10 pt-[max(2.5rem,12vh)] text-foreground">
      <div className="mx-auto w-full max-w-[27rem]">
        <div className="mb-5 flex items-center gap-3">
          <img
            src="/logo-transparent-background/evidentia-mark-navy.svg"
            alt=""
            className="h-9 w-auto shrink-0 dark:hidden"
          />
          <img
            src="/logo-transparent-background/evidentia-mark-cream.svg"
            alt=""
            className="hidden h-9 w-auto shrink-0 dark:block"
          />
          <span className="text-lg font-semibold tracking-tight">Evidentia</span>
        </div>
        <div className="space-y-4 rounded-lg border border-border bg-card p-6 text-sm leading-relaxed">
          <h1
            ref={titleRef}
            tabIndex={-1}
            className="text-xl font-semibold leading-snug tracking-tight outline-none"
          >
            {title}
          </h1>
          {children}
        </div>
      </div>
    </main>
  );
}
