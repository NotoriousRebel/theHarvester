# HarvestView design system

## Direction

Run Desk pairs a dark mineral history rail with a warm evidence workbench. Use teal for primary actions, amber for warnings, and red for failures. Give evidence the most space.

## Typography

Use local sans-serif and monospace stacks. Set evidence values, IDs, timestamps, and status metadata in monospace. Use 16px body text on small screens and cap long prose at about 72 characters per line.

## Layout

Desktop uses a sticky header, a history rail, and one flexible workbench with a single table surface on result routes. Narrow screens simplify secondary metadata and stack history above results. Keep all actions available and aim for 44px touch targets.

## Color tokens

Use the OKLCH tokens in `app.css`. Design for WCAG AA contrast in both themes, and include a text or icon cue with status colors.

## Interaction

Use native controls, visible keyboard focus, and polite live announcements for dynamic status. Keep motion brief. The reduced-motion stylesheet shortens animations and transitions.

## Tables and evidence

Tabulator handles sorting, filtering, selection, and pagination. Use distinct labels for resolved, no-answer, disputed, uncertain, and not-captured DNS evidence. Wrap or truncate long values while making the full value available.

## CSS architecture

HarvestView uses native controls and its own CSS without a frontend build step. Tabulator's pinned browser build and default table theme load from CDNjs with Subresource Integrity. See the [installation guide](docs/wiki/Installation.md#self-host-tabulator) for local assets.

## Voice

Use precise operator language such as “Start enumeration,” “Request cancellation,” and “Import result file.” Errors explain what failed and what the operator can do next. Use the [domain glossary](GLOSSARY.md) for evidence and status terms.
