# shadcn/ui components

These files are the standard shadcn/ui "new-york" preset components, copy-pasted into the repo per the shadcn convention (rather than installed as a package). The goal is that upgrading shadcn/ui is a deliberate act of re-copying with review, not an implicit npm update.

The set covers what the console uses: `alert.tsx`, `badge.tsx` (with Evidentia severity variants), `button.tsx`, `card.tsx`, `input.tsx`, `label.tsx`, `progress.tsx`, `separator.tsx`, `switch.tsx`, `tabs.tsx` and `textarea.tsx`. Forms use plain React state.

Add a component, and the Radix package it needs, in the pull request that first uses it. Packages installed ahead of use still have to be updated and patched: nine such packages were removed in December 2026, one of them carrying an open advisory through a transitive dependency.

Accessibility: Radix primitives (shadcn's foundation) give us WCAG 2.1 AA compliance out of the box for keyboard nav, ARIA labels, and focus management. Verify with `npm run test` + `axe` when that tool is wired in alpha.2.
