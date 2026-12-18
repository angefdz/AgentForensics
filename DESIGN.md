---
name: AgentForensics
description: A warm editorial forensic workstation with explicit evidence and uncertainty
colors:
  canvas: "#FCF7F9"
  paper: "#FFFCFA"
  surface: "#F3EDEC"
  powder: "#F1D9E4"
  rose: "#D99CB7"
  accent: "#963D63"
  accent-hover: "#693147"
  text: "#38262F"
  line: "#D9CACD"
  muted: "#735E68"
  hover: "#EDE2E4"
  authorized: "#3D6C51"
  uncertainty: "#855B18"
  discrepancy: "#A33448"
  disabled-text: "#88747D"
  disabled-surface: "#F1EAE9"
typography:
  title:
    fontFamily: 'Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif'
    fontSize: "23px"
    fontWeight: 600
    letterSpacing: "-0.035em"
  body:
    fontFamily: 'Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif'
    fontSize: "14px"
    lineHeight: 1.55
  conversation:
    fontFamily: 'Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif'
    fontSize: "12px"
    lineHeight: 1.65
  label:
    fontFamily: 'Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif'
    fontSize: "10px"
    fontWeight: 600
  mono:
    fontFamily: '"IBM Plex Mono", "SFMono-Regular", Consolas, "Liberation Mono", monospace'
    fontSize: "12px"
    lineHeight: 1.65
rounded:
  control: "4px"
  message: "3px"
  detail: "5px"
spacing:
  compact: "8px"
  control-inline: "11px"
  panel: "14px"
  page-inline: "24px"
components:
  button-primary:
    backgroundColor: "{colors.accent}"
    textColor: "{colors.paper}"
    rounded: "{rounded.control}"
    padding: "7px 13px"
  button-primary-hover:
    backgroundColor: "{colors.accent-hover}"
  button-secondary:
    backgroundColor: "{colors.paper}"
    textColor: "{colors.text}"
    rounded: "{rounded.control}"
    padding: "8px 11px"
  evidence-link:
    textColor: "{colors.accent}"
  field:
    backgroundColor: "{colors.paper}"
    textColor: "{colors.text}"
    rounded: "{rounded.control}"
    padding: "8px 11px"
  navigation-active:
    textColor: "{colors.accent}"
  status-uncertain:
    textColor: "{colors.uncertainty}"
  panel:
    backgroundColor: "{colors.paper}"
    rounded: "{rounded.control}"
---
# Design System: AgentForensics

## Overview

**Creative North Star: "The Editorial Laboratory"**

A feminine, sophisticated editorial laboratory: warm paper, powder rose and restrained burgundy bring calm to a compact forensic workstation. Dark plum text, fine rules and quiet surfaces keep evidence readable and decisions easy to compare.

The original owner-provided pixel robot with hearts remains the identity asset in the header and empty conversation state. The visual warmth never changes the meaning of authorization, execution, coverage or uncertainty. English interface copy surrounds evidence retained in its original language.

**Key Characteristics:**
- Warm ivory and paper surfaces with muted rose accents.
- Compact editorial hierarchy and three independently scrolling work areas.
- Original robot with hearts, used sparingly as a brand asset.
- Explicit evidence provenance, timing and uncertainty.

## Colors

The palette uses warm, low-chroma surfaces, muted rose structure and burgundy interaction. The frontmatter records the implemented values; CSS custom properties in `web/src/style.css` are their implementation source.

### Primary

- **Burgundy** (`accent`): primary actions, evidence links, selected navigation, focus and text selection. Its deeper hover shade reinforces actionable controls.

### Secondary

- **Powder Rose** (`powder`): selected case rows and restrained selected surfaces.
- **Dusty Rose** (`rose`): selection borders, scrollbar thumbs and resize handles.

### Neutral

- **Warm Ivory** (`canvas`): application ground.
- **Paper** (`paper`): working panels and editable fields.
- **Warm Mist** (`surface`): panel headers, user messages and original-record containers.
- **Dark Plum** (`text`): primary reading text; **Muted Plum** (`muted`): supporting metadata.
- **Rose Rule** (`line`): fine dividers; **Rose Wash** (`hover`): row and control hover.
- Disabled text and surface remain visibly distinct from active controls.

### Semantic states

Green identifies an actual authorization or verified response; amber identifies uncertainty or partial coverage; red identifies rejection, failure or discrepancy. Each use retains a visible text label. The historical CSS alias `--cyan` now resolves to burgundy; it does not prescribe a cyan visual accent.

**The Evidence Before Color Rule.** A color never asserts a checked state, safety verdict or execution fact without its supporting record and label.

## Typography

System sans provides a quiet editorial voice. CSS lists Inter first, then platform sans fallbacks; no Inter files are downloaded or bundled by this identity change. The mono stack similarly names IBM Plex Mono before installed system fallbacks, without a new font dependency.

Live Monitoring uses a compact title, panel titles (14px, weight 600), uppercase message-role labels (10px, weight 600, 0.045em tracking), and conversation prose at the frontmatter conversation scale. General pages retain larger titles (24–26px) and section headings (17px). Supporting labels range from 9–12px according to density. Body prose is sentence case; monospace is reserved for logs, IDs, paths, hashes and technical quantities. Evidence details use 10px mono with generous line height; source text wraps without conversion to markup. Conversation prose stays within 65ch.

## Layout

The primary surface is a compact three-panel workstation: Conversation, Execution activity, and Findings & evidence. Desktop starts at a 32:38:30 ratio with two 8px drag handles. Handles also accept arrow keys; changes preserve usable minimum proportions. The header is 80px tall; page insets use the frontmatter spacing scale. The live page fills the remaining viewport, with a 620px minimum height (660px at the intermediate breakpoint).

Each panel has a fixed title and its own scrolling body. The composer remains attached to Conversation. Long event details scroll within their container. Following new messages and events must respect whether the analyst is already at the latest record; the activity area exposes Back to latest event when needed.

At 1100px, typography and chrome compact. At 900px and below, the header wraps, panels stack at 520px each, and resize handles disappear; panel bodies still scroll. At 540px, branding and page insets compact further. These final editorial overrides supersede earlier console breakpoints in the stylesheet.

Historical investigation retains a 220px case navigator, flexible work area and 350px evidence inspector; at 1600px these side areas become 230px and 390px. At 1150px, the inspector becomes a drawer and navigation narrows. At 700px, case navigation becomes a horizontal strip. Tables and timeline lanes scroll independently. Source clocks are not visually merged.

## Elevation & Depth

The workspace is flat: tonal paper layers and fine rules establish hierarchy. No gradients or glass surfaces. The sole structural shadow is the historical narrow-screen inspector drawer (`-12px 0 30px #38262f22`). Focus is a burgundy two-pixel outline with an offset; resize handles use an inset outline. Button background and border feedback lasts 120ms only when reduced motion is not requested.

## Shapes

Small, restrained corners distinguish controls and panel frames from square editorial dividers. Standard controls and the main console frame use the control radius; user messages use the message radius. Some historical detail containers and explicit textarea rules retain the detail radius. Tags have compact corners and thin semantic borders. Avoid decorative icon tiles or large floating cards.

## Components

### Buttons and fields

Primary actions use burgundy with paper text; hover deepens burgundy. Secondary controls use paper with a thin rose rule; evidence buttons are unboxed burgundy text. Disabled controls retain a dedicated muted surface and label color. Fields use paper, a fine border, burgundy caret and visible focus. Selectors distinguish Decision model from Execution environment; Gemini / Scripted Model and local simulation / Windows remain independent choices with four combinations, subject to operator-enabled profiles. A configured key is labeled Configured · not checked until an actual request supplies evidence.

### Navigation and status

Main navigation uses Live Monitoring, Session History, Experiments and Settings. Selection is a burgundy underline and stronger text, with no filled tab slab. Historical case rows use powder fill and a dusty-rose border. Compact status tags always include text. Component dots are supplementary: unknown, configured and unchecked states never appear verified.

### Panels, records and disclosures

Paper panels use warm-mist headers and fine separators. Conversation roles, tool requests, authorization, dispatch, completion, native recovery and derived findings remain distinct. Native disclosures reveal tool arguments, results, original event identifiers and hashes. Selecting an activity or finding opens provenance in the right panel. The signature robot is the original local `web/public/brand/robot.png`, with hearts preserved, rendered crisply in the header and empty state.

### Forensic presentation boundaries

Public Demo and Local Lab share presentation components. Public Demo explicitly labels Recorded Session and disables execution. Local Lab distinguishes live application events, recovered native records and derived analysis, leaving unknown component states unverified. Local simulation uses synthetic reads and provides no Windows native capture, regardless of the decision model. Windows completion reports remain unverified until evidence recovery and verification; Frida records and ETL traces arrive after execution and ETW is decoded offline. Coverage, integrity, functional outcome and findings remain separate dimensions.

## Do's and Don'ts

### Do:
- Do preserve proposal, authorization, dispatch, verified execution and analysis as separate stages.
- Do label missing values, partial coverage and unknown component states.
- Do retain original source language, source clocks, historical failures and incomplete attempts.
- Do distinguish native observations, application records and derived interpretation; link findings to evidence and policy versions.
- Do keep the original robot with hearts and use system font fallbacks without new font downloads.
- Do keep model selection independent from execution environment.

### Don't:
- Don't present a configured key or recorded session as a current availability check.
- Don't infer safe execution from no findings or partial coverage.
- Don't manufacture missing observations, processes, graphs or evidence, or count sensor observations as independent physical actions.
- Don't render model or evidence content as executable markup.
- Don't let Public Demo access private originals, the local API, Gemini or Windows.
- Don't replace evidence with decorative dashboards, gradients, glass or oversized metric cards.

The security overview uses four equal-width, softly tinted semantic indicators
with 30px counters. Deep burgundy (#54243D) structures navigation and panel
headers. Technical content stays white; findings use amber without fabricating
severity. Missing historical authorization is unavailable, never a verified zero.
