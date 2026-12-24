---
name: BrutiFi
description: "Radio-survey sheet design system: warm vellum cartography, letterpress petrol slabs, condensed Oswald capitals and Spectral field notes."
colors:
  vellum: "#f5f1e6"
  stock: "#e7e2d3"
  petrol: "#173f35"
  petrol-soft: "#3a5a50"
  orange: "#d66a2c"
  orange-deep: "#a9501d"
  rule: "rgba(23, 63, 53, 0.24)"
  sage: "#bcd6c9"
typography:
  display:
    fontFamily: "Oswald, 'Arial Narrow', system-ui, sans-serif"
    fontWeight: 700
    lineHeight: 1.04
    letterSpacing: "-0.01em"
  headline:
    fontFamily: "Oswald, 'Arial Narrow', system-ui, sans-serif"
    fontSize: "clamp(1.9rem, 4vw, 3rem)"
    fontWeight: 700
    lineHeight: 1.04
    letterSpacing: "-0.02em"
  body:
    fontFamily: "Spectral, Georgia, 'Times New Roman', serif"
    fontSize: "1.0625rem"
    fontWeight: 400
    lineHeight: 1.6
    fontFeature: '"onum" 1, "pnum" 1'
  label:
    fontFamily: "Oswald, 'Arial Narrow', system-ui, sans-serif"
    fontSize: "0.78rem"
    fontWeight: 700
    letterSpacing: "0.12em"
  mono:
    fontFamily: "ui-monospace, 'SF Mono', 'Cascadia Mono', Menlo, Consolas, monospace"
    fontSize: "0.92rem"
    lineHeight: 1.5
rounded:
  none: "0"
spacing:
  legend-width: "392px"
  measure: "68ch"
  section-gap: "76px"
  content-padding: "72px 24px 96px"
  legend-padding: "34px 32px 36px"
components:
  action:
    backgroundColor: "{colors.orange}"
    textColor: "{colors.petrol}"
    rounded: "{rounded.none}"
    padding: "16px 20px"
  action-hover:
    backgroundColor: "{colors.petrol}"
    textColor: "{colors.vellum}"
  slab:
    backgroundColor: "{colors.petrol}"
    textColor: "{colors.vellum}"
    rounded: "{rounded.none}"
    padding: "7px 12px"
  slab-link-hover:
    backgroundColor: "{colors.orange-deep}"
    textColor: "{colors.vellum}"
  copy-button:
    backgroundColor: "{colors.vellum}"
    textColor: "{colors.petrol}"
    rounded: "{rounded.none}"
    padding: "4px 10px"
  copy-button-hover:
    backgroundColor: "{colors.petrol}"
    textColor: "{colors.vellum}"
  text-link:
    textColor: "{colors.petrol}"
  command-block:
    backgroundColor: "{colors.stock}"
    rounded: "{rounded.none}"
  boundary:
    rounded: "{rounded.none}"
    padding: "12px 14px"
  callout:
    backgroundColor: "{colors.stock}"
    rounded: "{rounded.none}"
    padding: "22px 24px"
  survey-row:
    padding: "22px 0"
  footer:
    backgroundColor: "{colors.petrol}"
    textColor: "{colors.vellum}"
    padding: "44px 24px"
---

# Design System: BrutiFi

## Overview

**Creative North Star: "The Radio-Survey Sheet"**

BrutiFi presents itself as one continuous radio-survey sheet rather than a stack of screens: a full-bleed contour field behind a fixed structural legend, built so that authorized wireless testing feels measured and legible. Every element behaves like printed cartography (contour lines, coordinate rules, letterpress legend slabs, labeled layers) instead of interface chrome, and the existing shield-and-lock mark anchors the sheet.

The palette is warm paper and ink. Vellum and survey stock carry the field, deep petrol carries all structure and text, and a single signal orange is reserved for action, boundary and survey marks. Type speaks in two voices: condensed Oswald capitals for structure, Spectral serif for field notes. Depth comes from tonal fields and hairline rules, never from shadows or gradients, and every map or product demonstration is labeled synthetic in visible text.

Confirmed rejections, per the direction contract: neon hacking theatre and generic SaaS cards. The build carries no dark terminal panels, no glow effects and no rounded card grids, and the authorized-use boundary stays prominent in the first viewport.

**Key Characteristics:**
- One continuous sheet: full-bleed contour map behind a fixed 392px legend on desktop; legend and primary action first on mobile.
- Warm paper palette: vellum #F5F1E6, survey stock #E7E2D3, deep petrol #173F35, signal orange #D66A2C.
- Two type voices: Oswald 500/700 condensed capitals for structure; Spectral 400/600 serif with italics for field notes.
- Flat letterpress construction: tonal fields, 1.5-3px structural rules, square corners, zero box-shadows.
- Explicit states: PMKID, handshake and PCAP are labeled in text; every demonstration carries a visible synthetic label.
- Orange is signal only: primary action, authorized-use boundary and callout borders, focus rings, link underlines, station marks and step numerals.

## Colors

A warm paper palette (vellum and stock fields, deep petrol ink, one signal orange) reads as a printed survey sheet rather than a screen interface.

### Primary

- **Deep Petrol** (#173f35): All structural ink: body text, headings, rules, the legend edge, slab and footer fields, the primary action's border and hover fill, and text selection (petrol on vellum). Measures 10.3:1 on vellum and 9.0:1 on stock.
- **Muted Petrol** (#3a5a50): Secondary ink for captions, ledes, step marks, crumbs and grid references. Measures 6.7:1 on vellum and 5.9:1 on stock.

### Secondary

- **Survey Orange** (#d66a2c): The single signal color: primary action field, authorized-use boundary and callout borders, focus rings, link underlines, station dots and ping rings, step numerals. Never decorative.
- **Deep Orange** (#a9501d): Hover and focus-visible fill for slab links. Vellum ink on deep orange measures 4.8:1.

### Neutral

- **Warm Vellum** (#f5f1e6): The page and map field: the sheet itself.
- **Survey Stock** (#e7e2d3): The darker paper stock for the legend, page heads, command blocks and callouts.
- **Petrol Hairline** (rgba(23, 63, 53, 0.24)): 1.5px row, caption and spec rules.
- **Petrol Sage** (#bcd6c9): Footer fine print on petrol, measuring 7.6:1.

### Named Rules

**The One Accent Rule.** Orange appears only as a signal: the primary action, the authorized-use boundary and callout borders, focus rings, link underlines, station marks and step numerals. Every structural surface is petrol on vellum or stock. If orange is decorating, it is wrong.

## Typography

**Display / Body / Label-Mono Fonts:** Oswald (500 and 700, self-hosted WOFF2) with "Arial Narrow" and system-ui fallbacks for display and labels; Spectral (400 and 600 plus italics, self-hosted WOFF2) with Georgia fallbacks for body; a ui-monospace stack for commands only. Oswald's condensed capitals give the sheet its structural, letterpress voice; Spectral's oldstyle-numeral serif reads as field notes taken on the survey.

### Hierarchy

- **Display** (Oswald 700, 1.04 line-height, -0.01em tracking): the 1.9rem wordmark and the h1-h3 base; headings balance their wrapping.
- **Headline** (Oswald 700, -0.02em tracking): section h2 at clamp(1.9rem, 4vw, 3rem); page-head h1 at clamp(2.2rem, 6vw, 3.8rem).
- **Title** (Oswald 700, 1.3-1.35rem): survey-log and methods h3 headings; facts live in the heading itself, with no eyebrow labels above.
- **Body** (Spectral 400, 1.0625rem/1.6, "onum" 1 "pnum" 1): prose at the 68ch measure; thesis and ledes in Spectral italic at 1.2-1.22rem, ledes in muted petrol at 60ch.
- **Label** (Oswald 700, 0.68-0.95rem, 0.04-0.14em tracking, uppercase): slabs, captions, step marks, definition terms, buttons and crumbs; Oswald 500 at 0.72-0.85rem for notes, captions and footer nav.
- **Mono** (ui-monospace stack, 0.92rem/1.5, tab-size 2): command blocks only.

### Named Rules

**The Two-Voice Rule.** Oswald speaks structure (headings, labels, slabs, buttons, captions); Spectral speaks notes (body, thesis, ledes, descriptions). Never set body copy in Oswald or labels in Spectral, and never add a third voice; monospace appears only inside command blocks.

## Layout

One continuous sheet, with observed values only. On desktop (min-width: 981px) the sheet is min-height: 100vh: a full-bleed contour map sits absolute behind a fixed 392px left legend (min-height: 100vh, 3px petrol right edge, padding 34px 32px 36px, 20px gap, primary action pinned to the bottom with margin-top: auto). Desktop legend order follows the DOM (mark, slab, nav, thesis, layer key, boundary, action, action note, secondary link), so the boundary precedes the action. Below 980px the sheet stacks legend-first with explicit orders (mark 0, slab 1, nav 2, thesis 3, action 4, action note 5, boundary 6, layer key 7, secondary link 8; 16px gap), then a simplified mobile map with 24px 20px padding, so the boundary follows the action but precedes the layer key and the map.

Content wraps at 1120px centered with 72px 24px 96px padding; prose measures 68ch and ledes 60ch. Sections separate at 76px, each opening with a 2px petrol head rule, an h2 and an italic lede (28px below). Survey-log rows use a 112px label column and spec rows a 180px column (8px 28px gaps, 22px and 20px row padding, 1.5px hairlines); both collapse to one column below 620px. The methods frame splits into two columns at 760px with a 2px petrol divider. Page heads are stock fields with a 2px petrol bottom border and 56px 24px 30px padding. Short pages such as the 404 use a flex-column body at 100vh/100dvh with a flex: 1 main so the footer rests at the fold.

### Named Rules

**The Legend-First Rule.** On narrow screens the legend and the primary action come before the map; the survey never buries the action or the authorized-use boundary below the fold.

## Elevation & Depth

Flat by doctrine: the build contains zero box-shadow declarations, no gradients and no backdrop filters. Depth comes from tonal layering (vellum field, stock legend and callout fields, petrol slab and footer fields) and from structural rules (1.5px hairlines, 2px petrol and orange borders, the 3px legend edge).

**Shadow Vocabulary:** none. Do not introduce shadows; separate surfaces with tonal fields and rules.

### Named Rules

**The Flat Sheet Rule.** Elevation is printed, not simulated: stack vellum, stock and petrol fields and divide them with 1.5-3px rules, never with shadow.

## Shapes

Square corners on every UI surface (radius 0). The only circles are cartographic: station dots, ping rings and the mobile list markers, plus the brand mark's own rounded-square asset (rx 70 in its 512 viewBox), which is an image, not a UI radius. Borders do the shaping: 1.5px petrol hairlines for rows, captions and command blocks; 2px petrol for the methods frame and dividers; 2px orange for the authorized-use boundary and callouts; 3px petrol for the legend edge. Layer-key swatches are 16x11px rectangles with a 1px petrol border; mobile station markers are 10px circles with a 1px petrol border and orange fill.

### Named Rules

**The Square Sheet Rule.** Interface surfaces are sharp rectangles; circles belong to the map and the mark, never to buttons, cards, inputs or panels.

## Components

The build has no form inputs, so no error or disabled states exist; interactive states are hover and focus-visible only (no :active selector exists anywhere in the build), and every focusable element carries the 3px orange focus-visible outline at 3px offset.

- **Survey map and ping** (signature): a full-bleed inline SVG contour field (vellum ground, petrol contours at 0.22-0.4 opacity, dashed survey threads) holding three labeled synthetic stations. Each station emits one slow ping (3.4s cubic-bezier(0.16, 1, 0.3, 1), staggered 1.1s and 2.2s) that reduces to static rings at 0.4 opacity under prefers-reduced-motion; a caption always reads synthetic. On mobile the map simplifies to a tagged station list over faint contours.
- **Primary action**: the one obvious next step, printed as an orange field. Orange field, petrol ink (3.3:1, passing large-text AA at 1.25rem bold), 2px petrol border, square corners; Oswald 700 at 1.25rem with 0.08em tracking, uppercase, centered, padding 16px 20px. Hover and focus-visible invert to a petrol field with vellum ink; no separate active style is defined. Always paired with a 0.72rem muted-petrol action note.
- **Letterpress slabs**: structural labels stamped in petrol. Inline-block petrol field, vellum ink, Oswald 700 at 0.78rem with 0.12em tracking, uppercase, padding 7px 12px. Static slabs label the sheet; slab links (section nav, pill rows) swap to a deep-orange field with vellum ink on hover and focus-visible.
- **Inline links**: petrol ink with a 2px orange underline at 0.18em offset; hover turns the underline petrol, and no separate active style is defined. Footer links invert to vellum ink and keep the orange underline on the petrol field.
- **Copy button**: vellum field, petrol ink, 1.5px petrol border, Oswald 700 at 0.68rem uppercase, padding 4px 10px. Hover, focus-visible and the scripted done state invert to a petrol field with vellum ink; injected by progressive enhancement only, and the command stays selectable without it.
- **Command blocks**: stock field with a 1.5px petrol border. The caption runs Oswald 700 at 0.74rem uppercase with a 1.5px petrol underline; the pre uses the mono stack at 0.92rem/1.5 with 14px 16px padding, horizontal scroll and tabindex 0 so keyboard users can scroll it.
- **Boundary notice**: the authorized-use boundary, bounded in orange. A 2px orange border with 12px 14px padding, Spectral at 0.95rem/1.45 on the stock legend, led by an Oswald 700 strong. Prominent in the first viewport: it precedes the action on desktop and follows the action but precedes the layer key and map on mobile.
- **Callout panel**: stock field, 2px orange border, 22px 24px padding; h2 in Oswald at 1.5rem. Carries the authorized-use summary and closing calls to action with slab-link pills.
- **Survey log**: the scan, capture, crack sequence as field rows. Counter-numbered rows (01, 02, 03 in orange Oswald at 2.4rem) over 1.5px hairlines; a 112px label column (Oswald 700 at 0.82rem uppercase, muted petrol) beside the h3 and prose; collapses below 620px.
- **Layer key**: definition rows pairing a 16x11px petrol-bordered swatch (petrol, orange or stock fill) with an Oswald 700 uppercase term (min-width 86px) and a Spectral description.
- **Methods frame**: a single 2px petrol border holding two field descriptions with 26px 28px padding; articles split at 760px with a 2px petrol divider. Facts live in the h3 headings; no tag or eyebrow labels.
- **Spec rows**: definition rows (180px Oswald 700 uppercase term plus Spectral description) over 1.5px hairlines; collapse below 620px.
- **Skip link**: petrol field, vellum ink, Oswald 700 with 0.08em tracking and 10px 16px padding; rested at top: -60px, slides to 12px on focus with a 0.18s ease transition (removed under prefers-reduced-motion).
- **Page head**: stock field with a 2px petrol bottom border and 56px 24px 30px padding; crumb trail in Oswald 500 at 0.82rem uppercase muted petrol; h1 at clamp(2.2rem, 6vw, 3.8rem); italic Spectral intro at 60ch.
- **Footer**: petrol field, vellum ink, 44px 24px padding; nav in Oswald 500 at 0.85rem uppercase with 20px gaps; fine print in petrol sage at 0.9rem, 70ch measure.

### Named Rules

**The Synthetic Label Rule.** Every map, station or product demonstration carries a visible synthetic label in text (station slabs, the map caption, the mobile tag); no demonstration is ever presented as real scanning or location data.

## Do's and Don'ts

### Do:

- **Do** set body text in Spectral 400 at 1.0625rem/1.6 with oldstyle and proportional numerals ("onum" 1, "pnum" 1), at the 68ch measure.
- **Do** set headings, labels, slabs and buttons in Oswald 700 uppercase with 0.04-0.14em tracking.
- **Do** reserve orange (#d66a2c) for the primary action, the authorized-use boundary and callout borders, focus rings, link underlines, station marks and step numerals.
- **Do** give every focusable element the 3px orange focus-visible outline at 3px offset.
- **Do** separate surfaces with tonal fields (vellum, stock, petrol) and 1.5-3px rules.
- **Do** label every map or demonstration as synthetic in visible text, and keep the orange-bounded authorized-use notice prominent in the first viewport.
- **Do** keep the legend and primary action ahead of the map on screens below 980px.

### Don't:

- **Don't** add box-shadows, gradients or backdrop filters; depth is tonal fields and rules only.
- **Don't** round UI corners; radius belongs only to station dots, ping rings, list markers and the brand mark asset.
- **Don't** use orange beyond its signal roles, and never for body text or decorative fields.
- **Don't** set body copy in Oswald or labels in Spectral; the two voices never swap.
- **Don't** add kickers, eyebrows or tag labels above headings; facts live in the h2 and h3 headings and their ledes.
- **Don't** present any map, station or capture state as real; every demonstration stays visibly labeled synthetic.
- **Don't** center long passages or push prose past 68ch (ledes 60ch); the single centered element is the primary action label.
