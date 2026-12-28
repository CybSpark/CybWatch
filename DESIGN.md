---
name: CybWatch
description: Unified CybSpark workbench; restrained blue certificate monitor.
colors:
  primary: "#315C99"
  secondary: "#536171"
  tertiary: "#805B26"
  neutral: "#E8EDF2"
  surface: "#FFFFFF"
  app: "#F7F9FB"
  sidebar: "#EDF1F5"
  on-surface: "#192532"
  muted: "#556575"
  border: "#DBE2E9"
  subtle: "#F0F4F7"
  error: "#A52720"
  success: "#246D52"
  warning: "#795017"
  dark-primary: "#91C2FF"
  dark-neutral: "#151B22"
  dark-app: "#222A34"
  dark-surface: "#293440"
  dark-sidebar: "#1B242F"
  dark-on-surface: "#E9EFF5"
  dark-muted: "#ADBBC9"
  dark-border: "#415060"
  focus: "#315C99"
typography:
  headline-lg:
    fontFamily: 'Segoe UI, system-ui, sans-serif'
    fontSize: 24px
    fontWeight: 650
    lineHeight: 1.3
  headline-md:
    fontFamily: 'Segoe UI, system-ui, sans-serif'
    fontSize: 18px
    fontWeight: 650
    lineHeight: 1.35
  body-md:
    fontFamily: 'Segoe UI, system-ui, sans-serif'
    fontSize: 14px
    fontWeight: 400
    lineHeight: 1.5
  body-sm:
    fontFamily: 'Segoe UI, system-ui, sans-serif'
    fontSize: 12px
    fontWeight: 400
    lineHeight: 1.5
rounded:
  none: 0px
  sm: 8px
  md: 11px
  lg: 17px
  shell: 24px
spacing:
  xs: 4px
  sm: 8px
  md: 12px
  lg: 16px
  xl: 24px
  xxl: 32px
---
# CybSpark Utility

## Overview
A calm, practical desktop workbench, not a SaaS marketing dashboard. A user opens
the tool to complete one real task. Put that task and its outcome first; let
the actual editor, document, or monitored targets supply the visual character.
Use a matte light or dark workspace and a restrained per-product accent. All graphics
must be original, licensed, or actual synthetic application screenshots.

## Colors
Shared neutral surfaces and text use the token values above; semantic warning/error/success backgrounds adapt in both themes.
The three keyboard-accessible appearance controls are Light, Dark and System. System follows the OS; the explicit mode is stored only under the local browser-origin preference key, never in the target backup, session token, history or API. If storage is unavailable, the controls still work during the current page. One primary accent
per product, only for selection, focus and primary actions:
- CybWatch: restrained blue #315C99 (trust/status tools).
- CybShield: forest green #2D6A4F (document handling).
- CybType: warm brass #805B26 (typing/training).
Do not repurpose status red, amber or green as the product accent elsewhere.
Never rely on color alone for meaning. Test contrast for accessibility.

## Typography
Use native system sans, no decorative type or downloaded fonts. Use tabular
numerals for metrics, dates and durations; use monospace only for actual
technical strings, domains, file hashes or keyboard examples where useful.
Use short descriptive headings, normal sentence case and direct Russian/English
labels; no uppercase ornamental labels or invented slogans.

## Layout
One functional hierarchy with a compact top bar, page title, real controls and
result surface. The add-target panel sits beside the monitored target table on wide desktop; on narrower screens it stacks above the table. The status metrics are compact and history remains below, with the original filter and CSV controls. Keep actions next to the relevant field or result. Use
aligned table rows, inspectable labels, separators and natural grouping rather
than repeated decorative cards. Keep desktop information dense but readable.
At narrow widths, stack only where needed, preserve actions and prevent overflow.
Design for both full-HD and 390px. Do not copy another product's brand.

## Elevation
Flat surfaces and one-pixel borders. Shadows only for real overlapping layers
(dialogs, popovers). No gradients, glass, neon glows, floating decorations or
fake depth. Status indicators use labels and restrained semantic tones.

## Shapes
Use rounded 8–17px controls and panels, 24px workspace shell, square table structures, consistent 34–40px common controls;
touch controls on narrow screens at least 40px where practical. Pills only for
compact real status tags, not every label.

## Motion
No ornamental motion. State changes should be short and functional. Respect
prefers-reduced-motion; a working local utility must feel immediate.

## Components
Primary button: one clear task action, accent background with accessible contrast.
Secondary actions: neutral outline/text; destructive actions explicitly labeled.
Inputs: standard borders, visible focus, associated labels, native key behavior.
Tables: aligned columns, consistent numeric alignment, restrained highlighted
statuses. Empty/error/loading states explain what to do next, not invented data.
Dialogs: clear title, safe focus, cancel and action. Preserve all existing
functional IDs and security safeguards while redesigning.

## Do's and Don'ts
- Do inspect current UI, find the biggest visual hierarchy issue, change only
  the required styling and layout, and test real interactions and mobile width.
- Do verify keyboard focus and actual states; use truthful synthetic screenshots
  and describe preview limitations.
- Don't use decorative gradients, giant hero copy, repeated glowing cards,
  emoji as primary branding, generic sparkles, fake trust badges or fabricated
  metrics. Do not hide existing functionality behind decorative elements.
- Don't introduce external network assets, analytics, font requests, new
  frameworks or unrelated dependency churn into offline tools.
- Don't change protected data handling, file-processing behavior, TSF security
  rules or tests as part of a visual-only change.

Design approach informed by the open DESIGN.md draft and Taste Skill's
public design guidance. This is a new original CybSpark system; not copied
from a commercial reference and not a wholesale installation of external scripts.
