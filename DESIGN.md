---
name: CybWatch
description: Shared visual language for independent local-first professional tools.
colors:
  primary: "#315C99"
  secondary: "#536171"
  tertiary: "#805B26"
  neutral: "#F5F6F7"
  surface: "#FFFFFF"
  on-surface: "#20272F"
  muted: "#5D6773"
  border: "#D5D9DE"
  subtle: "#EDF0F2"
  error: "#B42318"
  success: "#21734E"
  warning: "#805A14"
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
  sm: 3px
  md: 5px
  lg: 6px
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
Use a neutral light workspace and a restrained per-product accent. All graphics
must be original, licensed, or actual synthetic application screenshots.

## Colors
Shared neutral surfaces and text use the token values above. One primary accent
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
result surface. Navigation, if needed, is compact and stable; don't waste a
sidebar on one item. Keep actions next to the relevant field or result. Use
aligned table rows, inspectable labels, separators and natural grouping rather
than repeated decorative cards. Keep desktop information dense but readable.
At narrow widths, stack only where needed, preserve actions and prevent overflow.
Design for both full-HD and 390px. Do not copy another product's brand.

## Elevation
Flat surfaces and one-pixel borders. Shadows only for real overlapping layers
(dialogs, popovers). No gradients, glass, neon glows, floating decorations or
fake depth. Status indicators use labels and restrained semantic tones.

## Shapes
Small 3–6px radii, square table structures, consistent 34–40px common controls;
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
