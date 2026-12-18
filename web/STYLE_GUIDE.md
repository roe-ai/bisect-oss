# Bisect Dashboard Style Guide

Lightweight, high-density light UI designed for fast engineering triage. All reusable tokens live in `src/app/globals.css`, and shared interactive & layout primitives live in `src/components/ui.tsx`.

## 1. Design Tokens (`src/app/globals.css`)

| Role | Token | Value | Use |
| :--- | :--- | :--- | :--- |
| Canvas | `--bg-canvas` | `#f7f8fa` | Page background, filter toolbars, table headers, callout wells |
| Surface | `--bg-surface` | `#ffffff` | Cards, table bodies, sticky headers (`bg-[var(--bg-surface)]/95 backdrop-blur-sm`), inputs, active sidebar nav item (`ring-1 ring-[var(--border-hairline)]` + `--accent` icon) |
| Sidebar | `--bg-sidebar` | `#f1f3f6` | Navigation rail (`w-[224px]` desktop) |
| Hover | `--bg-hover` | `#f2f4f7` | Ghost/secondary button hover, menu items |
| Subtle track | `--bg-subtle` | `#eef1f5` | `SegmentedControl` track, neutral tags, inline code |
| Hairline border | `--border-hairline` | `#e4e7ec` | Section dividers, table row separators, card frames |
| Strong border | `--border-strong` | `#d0d5dd` | Resting inputs, selects, secondary buttons |
| Hover border | `--border-hover` | `#98a2b3` | Hovered inputs, selects, secondary buttons |
| Primary ink | `--ink-primary` | `#101828` | Titles, table primary labels, KPI numerals, active controls |
| Secondary ink | `--ink-secondary` | `#475467` | Supporting prose, inactive tabs, secondary button text |
| Muted ink | `--ink-muted` | `#667085` | Subtitles, uppercase table headers, icons, helper text |
| Brand accent | `--accent` | `#fe661a` | Primary buttons, active `Switch`, active `PageTabs` underline, focus rings |
| Accent hover/ink | `--accent-ink` | `#c2410c` | Primary button hover, links, accent pill ink |
| Accent tint | `--accent-soft` | `#fff2eb` | Active tab count pills, highlight callouts, version badge |
| P0 / negative | `--p0` / `--p0-soft` | `#b42318` / `#fef3f2` | Critical severity, security tags, error banners, destructive actions |
| P1 / warning | `--p1` / `--p1-soft` | `#b54708` / `#fffaeb` | High severity, open findings, budget/cap notices |
| P2 / neutral | `--p2` / `--p2-soft` | `#344054` / `#f2f4f7` | Minor severity |
| Positive | `--positive` | `#067647` | 5/5 score pill, addressed findings, cache savings, additions |
| Control shadow | `--shadow-control` | `0 1px 2px rgba(16, 24, 40, 0.04)` | Inputs, selects, buttons |
| Segment shadow | `--shadow-segment` | `0 1px 2px rgba(16, 24, 40, 0.06)` | Active `SegmentedControl` pill |

### Series & chart accents
- **PR reviews:** `#0f766e`
- **KB generation:** `#2b5b84`
- **Evals & judge:** `#5925dc`
- **Severity bars:** P0/Security `#b42318`, P1 `#d97706`, P2 `#64748b`

## 2. Typography

- **UI sans:** `--font-jakarta` (`Plus Jakarta Sans` with OpenType alternates `cv02`, `cv03`, `cv04`, `cv11`).
- **Monospace:** `--font-jetbrains` (`JetBrains Mono`) for repo slugs, file paths, commit SHAs, config labels, and guard globs.
- **Numeric alignment:** Always attach `.tabular` (`font-variant-numeric: tabular-nums`) to counts, costs, percentages, durations, latency, and scores.
- **Scale:**
  - Sticky page title (`<h1>` in `<PageHeader>`): `text-[17px] font-semibold tracking-[-0.02em] text-[var(--ink-primary)]`
  - Page subtitle: `text-[12.5px] text-[var(--ink-muted)]`
  - Primary page tab (`<PageTabs>`): `text-[13px]` (`font-semibold` active, `font-medium` inactive)
  - Card section title (`<h2>` in `<SectionCard>`): `text-[14.5px] font-semibold tracking-[-0.01em]`
  - Table section title (`<h2>` in `<TableSectionHeader>`): `text-[14px] font-semibold tracking-[-0.01em]`
  - KPI headline figure: `tabular text-[24px] font-semibold tracking-[-0.025em]` (uniform across all KPI strips)
  - Table body text: `text-[13px]` (`text-[12.5px]` for mono slugs)
  - Table column headers: `text-[11.5px] font-semibold uppercase tracking-[0.02em] text-[var(--ink-muted)]` (`11px` in compact/nested tables)
  - Controls (`Select`, `SegmentedControl`, secondary buttons): `text-[12px] font-medium`

## 3. Page-Type Taxonomy (5 Archetypes)

Every route inside `AppShell` follows a **strict left-anchored `px-6` vertical spine** from `PageHeader` → `PageTabs` → `TableSectionHeader` → `toolbarCls` → table outer cells or left-aligned `PageContainer`. Never mix centered (`mx-auto`) and left-aligned containers across sidebar-framed pages.

1. **Operational Workspace (Tabbed Triage & Inventory)** — `/pulls`, `/security`, `/ci-tests`, `/rules`, `/evals`, `/changelog`
   - Sticky `<PageHeader>` (matching sidebar label) with integrated underline `<PageTabs>` (URL-synced via `?tab=` or `?view=`).
   - Every view/table starts with `<TableSectionHeader>` (`14px` `<h2>`, tabular count, 1-line description, tab-scoped actions) so users always know what they are viewing below.
   - `toolbarCls` (`h-8` controls) → full-bleed `bg-[var(--bg-surface)]` `<table>` (`pl-6 pr-3` / `px-3` / `pl-3 pr-6`, `tableRowHoverCls`) → `<Pagination>`.
   - Render `<DashboardSkeleton variant="table">` *outside* `<table>` (never inside `<tbody>`); surface fetch failures with `<ErrorBanner>` and empty results with `<EmptyState>`.
2. **Config & Management Hub** — `/settings` (all 8 tabs), `/mcp` (`Setup` / `Tokens` / `Pre-reviews`), `/retrigger`
   - Sticky `<PageHeader>` + underline `<PageTabs>` (or `breadcrumb` back-link on single-task `/retrigger`), with `<StatusPill>` save/action feedback in header `actions`.
   - **Card-based tabs** (`Reviewer`, `Models & API`, `Billing`, `Domain`, `Integrations`, `Notifications`, `/mcp` `Setup`, `/retrigger`): left-aligned `<PageContainer size="md">` (`max-w-4xl`, `px-6 py-6 space-y-6`) stacking flat `<SectionCard>`s (`rounded-lg`, split `px-5 py-4 border-b` header + `p-5` body).
   - **Table-based tabs** (`Repositories`, `Auto-merge log`, `Audit log`, `/mcp` `Tokens`, `/mcp` `Pre-reviews`): full-bleed `<TableSectionHeader>` → (optional `toolbarCls`) → full-bleed `<table>` → `<Pagination>`.
   - Render `<RoePageLoader>` (cards) or `<DashboardSkeleton variant="table">` (tables) *below* sticky header/tabs; surface errors with `<ErrorBanner variant="card" | "banner">` and Retry CTA.
3. **Analytics & Telemetry Dashboard** — `/analytics`, `/analytics/bugs`, `/analytics/users`, `/analytics/usage` (`/` redirects to `/analytics`)
   - Sticky `<FilterBar>` composed on `<PageHeader>` (with optional integrated `<PageTabs>` on `/analytics/usage` — never place non-clickable summary cards inside a clickable tab strip).
   - Full-bleed KPI strip (`kpiStripCellCls` `px-6 py-4`, `24px` numerals) → chart bands (`p-6`) or `<TableSectionHeader>` + `toolbarCls` + full-bleed `<table>` (`pl-6 pr-3` / `px-3` / `pl-3 pr-6`).
4. **Split-Pane Documentation Reader** — `/kb`
   - Full-height 3-pane reader directly inside `AppShell`'s `<main>` (never nest a second `<main>`): `276px` sticky left tree (collapsible toggle `< lg`) + white center prose pane (`max-w-[74ch]` `.kb-prose`, `<SegmentedControl>` Edit/Preview) + `224px` right TOC rail.
   - Empty and error states use sticky `<PageHeader title="Knowledge base" />` + `<PageContainer>` + `<EmptyState>` / `<ErrorBanner variant="card">`.
5. **Standalone Auth & Setup Wizards (Chrome-Bypass)** — `/onboarding`, `/setup`, `/login`
   - Rendered outside `AppShell` sidebar on `--bg-canvas`.
   - Wizards (`/onboarding`, `/setup`): `h-14` white brand topbar + centered `<PageContainer size="lg" align="center">` (`max-w-5xl`) + 3-step stepper + `<SectionCard>`.
   - Auth Gate (`/login`): centered `max-w-[400px]` flat card using `--p0-soft`/`--p1-soft` alert tokens. All 3 use `<RoePageLoader fullScreen />` for `<Suspense>` fallbacks.

## 4. Tab & Navigation Hierarchy

- **Tier 1 — Primary page views (`<PageTabs>`):** Full-width horizontal underline tabs integrated inside `<PageHeader>`, flush-aligned with `px-6` `<h1>`, with Lucide icons, tabular counts, and optional `highlightDot`. Always sync to URL (`?tab=` or `?view=`).
- **Tier 2 — Contextual view/table anchor (`<TableSectionHeader>`):** Placed directly above every tabbed or standalone data table to clearly state the active table title, count, one-line scope description, and tab-scoped actions (e.g. `Open | Closed | All` on `/pulls`, `New repo defaults` on `/settings` Repositories).
- **Tier 3 — Secondary filters & view toggles (`<SegmentedControl>`):** Strictly for mutually exclusive 2–5 option switches *inside* toolbars, section headers, or cards (e.g. `Open / Closed / All`, `Client` / `Transport`, `Edit / Preview`). Never use `<SegmentedControl>` for primary page-level view navigation.

## 5. Shared Primitives (`src/components/ui.tsx`)

Never render raw, unstyled `<select>` elements or bare browser checkboxes for settings toggles. Import from `@/components/ui`:

### Layout primitives
- **`<PageHeader>`** — Sticky white header (`sticky top-0 z-20`, `px-6 py-3`) supporting `title`, `subtitle`, `titleBadge`, `breadcrumb`, `actions`, and optional Tier-2 `tabs`.
- **`<PageTabs>`** — Primary underline tab bar flush-aligned to `px-6`, supporting `icon`, `count`, `highlightDot` (`"accent" | "positive" | "warning" | true`), `badge`, and `rightSlot`.
- **`<TableSectionHeader>`** — Full-bleed table/view heading bar (`px-6 py-3`, `surface="canvas" | "surface"`) with `14px` `<h2>`, tabular `count`, `badge`, `description`, and right `actions`.
- **`<PageContainer>`** — Standard padded container (`px-6 py-6`, `space-y-6`) with `size="md" | "lg" | "wide" | "full"` (`max-w-4xl` / `max-w-5xl` / `max-w-6xl` / `w-full`) and `align="left" | "center"` (`"left"` for all `AppShell` routes; `"center"` only for chrome-bypass wizards).
- **`<SectionCard>`** — Flat hairline-bordered `rounded-lg` white card with split `px-5 py-4 border-b` header (`14.5px` `<h2>`, `icon`, `badge`, `description`, `actions`), `p-5` body (`bodyClassName="p-0"` for flush embedded tables/KPI grids), and optional `--bg-canvas` `footer`.
- **`<ErrorBanner>`** — Inline full-bleed table error strip (`variant="banner"`) or standalone retry card (`variant="card"`) with `role="alert"`, optional `onRetry`, and optional `onDismiss`.
- **`<EmptyState>`** — Centered empty-state panel with optional `icon`, `title`, `description`, and `action` CTA.

### Interactive controls & indicators
- **`<Select>`** — Accessible native `<select>` styled with `appearance-none`, crisp right-aligned `ChevronDown`, `--shadow-control`, hover border shift, and `--accent` focus ring. Sizes: `sm` (`h-7`, inline chart headers), `md` (`h-8`, toolbars and table cells), `lg` (`h-9`, full forms). Pass `muted` when a parent toggle is off.
- **`<SearchInput>`** — `type="search"` input with built-in left `Search` icon (`md` = `h-8`, `sm` = `h-7`). Set width via `wrapperClassName`.
- **`<Switch>`** — Pill toggle (`role="switch"`, `aria-checked`, `h-[19px] w-[34px]`). Always pass a descriptive `ariaLabel`.
- **`<Checkbox>`** — Styled checkbox with indeterminate state (`ariaLabel` required).
- **`<SegmentedControl>`** — Low-contrast `--bg-subtle` track (`h-8`, `p-0.5`) with elevated white active pill and optional tabular `count`. Secondary toolbar/card toggles only (2–5 options).
- **`<StatusPill kind="success" | "error" | "warning" | "info" | "neutral">`** — Rounded-full inline toast inside sticky `<PageHeader>` (`role="status"` / `role="alert"`). Do not nest extra status dots inside it.
- **`<ReadOnlyPill>`** — Standard lock pill for non-admin view-only headers/cards.
- **`<Pagination>`** — Full-bleed table footer with page-size `<Select>`, tabular range summary, and page buttons.

```tsx
import {
  buttonDangerCls,
  buttonDangerSmCls,
  buttonIconCls,
  buttonIconSmCls,
  buttonPrimaryCls,
  buttonPrimaryLgCls,
  buttonPrimarySmCls,
  buttonSecondaryCls,
  buttonSecondaryLgCls,
  buttonSecondarySmCls,
  EmptyState,
  ErrorBanner,
  inputCls,
  inputLgCls,
  kpiStripCellCls,
  PageContainer,
  PageHeader,
  PageTabs,
  Pagination,
  ReadOnlyPill,
  SearchInput,
  SectionCard,
  SegmentedControl,
  Select,
  StatusPill,
  Switch,
  TableSectionHeader,
  tableHeaderRowCls,
  tableHeaderRowCompactCls,
  tableRowHoverCls,
  textareaCls,
  toolbarCls,
} from "@/components/ui";
```

### Buttons, inputs & drawers
- **Heights:** Pair `h-7` compact controls inside table rows and inline sub-headers (`buttonPrimarySmCls`, `buttonSecondarySmCls`, `buttonDangerSmCls`, `buttonIconSmCls`); `h-8` in page headers, toolbars, and drawers (`inputCls`, `buttonPrimaryCls`, `buttonSecondaryCls`, `buttonDangerCls`, `buttonIconCls`); `h-9` in standalone forms (`inputLgCls`, `buttonPrimaryLgCls`, `buttonSecondaryLgCls`). Never pair mismatched heights side by side on the same form row.
- **Focus state:** Every focusable input/select/textarea uses `controlFocusCls` (`focus:border-[var(--accent)] focus:outline-none focus:ring-2 focus:ring-[var(--accent)]/20`).
- **Badges (`src/components/severity-badge.tsx`):** Reuse `<SeverityBadge />`, `<StatusBadge />`, `<ConfidencePill />`, and `<ProviderBadge />` rather than inventing ad-hoc pill colors.
- **Slide-over drawers:** Right-docked surface over a `bg-black/20` dismiss button with hairline-separated sticky header (`px-6 py-4`), scrollable body (`p-6 space-y-6`), and right-aligned action footer (`px-6 py-3.5`). Width tiers:
  - **Form / settings drawers:** `max-w-lg` (e.g. Repo guardrails, Repo defaults, User detail)
  - **Detail / finding inspection drawers:** `max-w-xl` (e.g. Security & CI/Test finding drawer)
  - **Code / diff / chat cockpits:** `max-w-3xl` (e.g. PR review cockpit on `/pulls`)

## 6. Tables, Conventions & Accessibility

- **Outer gutter & cell alignment:** Keep horizontal outer gutter strictly at `px-6` across headers, `PageTabs`, `TableSectionHeader`, `toolbarCls`, KPI strips (`kpiStripCellCls`), and pagination. In full-bleed tables, use `pl-6 pr-3` on the first column (`pl-6 pr-2` for a leading checkbox column), `px-3` on middle columns, and `pl-3 pr-6` on the last column. In embedded tables inside `<SectionCard bodyClassName="p-0">`, use `pl-5 pr-3` / `px-3` / `pl-3 pr-5` to match card header padding.
- **Full-bleed table wrapper:** Wrap in `<div className="overflow-x-auto bg-[var(--bg-surface)]">`, apply `tableHeaderRowCls` (or `tableHeaderRowCompactCls` for nested/sub-tables) to `<thead><tr>`, `divide-y divide-[var(--border-hairline)]` to `<tbody>`, and `tableRowHoverCls` to body rows. Right-align numeric columns (`text-right tabular`) and action columns.
- **Inline status indicators:** Pair a `h-1.5 w-1.5 rounded-full` dot with `text-[11px]` copy (`bg-emerald-500` active/indexed, `bg-amber-500` queued/pending, `bg-[var(--border-hover)]` paused).
- **Native `<select>` preference:** Prefer `<Select>` over custom popover menus inside `overflow-x-auto` tables to avoid clipping and preserve native keyboard/scroll behavior.
- **Accessibility & verification:** Respect `prefers-reduced-motion` (handled globally in `globals.css`), keep explicit `aria-label` values on table-cell selects, icon buttons, and switches, verify zero bare `<select>` or `type="checkbox"` tags outside `ui.tsx` (`grep -rn '<select\|type="checkbox"' web/src/`), and pass `npx tsc --noEmit && npm run build`.
