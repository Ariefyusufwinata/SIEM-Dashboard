# DESIGN.md: WARDEN SIEM Studio (Solid Architectural System)

## Design Read

Reading this as: Modern Security Operations (SIEM) Web Application for SOC analysts, in a grounded Solid Stone Light and Obsidian Zinc Dark visual language with zero highlighter washes or translucent components, dial ENERGY 2 / RHYTHM 3 / MOTION 2.

Dial: ENERGY 2 / RHYTHM 3 / MOTION 2

## Brand Identity & Placeholders

- Product Wordmark: `[WARDEN]` (honest typographic placeholder per R-23, paired with `SIEM // TELEMETRY STUDIO`).
- Telemetry Integrity: All preloaded alerts, log events, and hourly series represent simulated RFC 5737 test-net traffic (`198.51.100.0/24`, `203.0.113.0/24`, `192.0.2.0/24`) on `.internal` lab hosts and are explicitly labeled `[SAMPLE TELEMETRY]`.
- Responder Identifiers: Station role codes (`[SOC-T1]`, `[SOC-T2]`, `[IR-LEAD]`) instead of fabricated human names or avatars.

## Solid Palette & Verified Contrast (WCAG 2.x AA)

Core palette follows R-29: neutral solid surfaces with recessed input/chart wells, quiet structural dividers, and one grounded primary action color per theme (`#164E63` Deep Petrol in Light, `#2563EB` Cobalt Slate in Dark). Zero `transparent` backgrounds and zero `opacity` fades are used.

### Solid Stone Light Theme (Default)

- Canvas Ground: `#EEF1F4` (`15.78:1` with `#101820`)
- Recessed Well (Inputs / Chart Stage): `#F4F6F8`
- Surface Level 1 (Panels): `#FFFFFF`
- Surface Level 2 (Secondary Controls / Headers): `#E6EBF0`
- Surface Selected: `#D8E1EB`
- Surface Disabled: `#E6EAEE` with `#485665` solid text (`6.22:1`)
- Structural Border: `#D2D9E0`
- Interactive Border: `#616E7C` (`5.21:1` on `#FFFFFF`, passes 3:1 non-text)
- Primary Text: `#101820` (`17.89:1` on `#FFFFFF`)
- Secondary Text: `#3E4C59` (`8.81:1` on `#FFFFFF`)
- Solid Primary Accent: `#164E63` fill with `#FFFFFF` text (`9.11:1`)

### Obsidian Zinc Dark Theme (Dark Mode Toggle)

- Canvas Ground: `#090B0E` (`18.04:1` with `#F3F5F8`)
- Recessed Well (Inputs / Chart Stage / Evidence Box): `#0C0E12` (`17.69:1` with `#F3F5F8`)
- Surface Level 1 (Panels): `#111418` (`16.91:1` with `#F3F5F8`)
- Surface Level 2 (Secondary Controls / Headers): `#181C22` (`15.35:1` with `#F3F5F8`)
- Surface Selected: `#1F2630` (`13.95:1` with `#F3F5F8`)
- Surface Disabled: `#15191F` with `#8B97A6` solid text (`5.94:1`)
- Structural Border: `#20262E` (quiet hairline card divider)
- Interactive Border: `#5C6673` (`3.31:1` on `#0C0E12`, `3.17:1` on `#111418`, passes 3:1 non-text)
- Primary Text: `#F3F5F8`
- Secondary Text: `#9BA7B4` (`7.55:1` on `#111418`, `6.85:1` on `#181C22`)
- Solid Primary Accent: `#2563EB` fill with `#FFFFFF` text (`5.17:1`, `3.57:1` separation from `#111418`) and `#7AAAF9` label accent (`7.87:1`)
- Dark Solid Severity Chips:
  - Critical: `#FECDD3` on `#45121B` (`10.98:1`), border `#B83248` (`3.16:1`)
  - High: `#FED7AA` on `#43200D` (`10.69:1`), border `#C25E24` (`4.33:1`)
  - Medium: `#BFDBFE` on `#132A4E` (`10.06:1`), border `#3B76D4` (`4.16:1`)
  - Low: `#D0D7E0` on `#1C222B` (`11.03:1`), border `#5C6673` (`3.17:1`)
  - Contained / OK: `#BBF7D0` on `#103221` (`11.55:1`), border `#2A8555` (`4.03:1`)

## One-Line Decision Reasons (R-31)

- Color: True neutral Obsidian Zinc (`#090B0E` / `#111418` / `#0C0E12`) in Dark Mode and Solid Stone (`#EEF1F4` / `#FFFFFF`) in Light Mode prevent muddy blue casts, wireframe border noise, and highlighter washes.
- Layout: `.console-shell` uses a locked `100dvh` app frame so the topbar, sidebar rail, and footer status bar stay completely stationary while `#main-workspace` scrolls independently across asymmetric posture, chart, and workbench zones.
- Typography: `Plus Jakarta Sans` brings clean humanist legibility to headings and controls, paired with `JetBrains Mono` strictly for IPv4 addresses, SHA-256 hashes, MITRE IDs, and raw log frames.
- Spacing: Generous `20px` to `24px` outer card padding and structural gaps let dense `10px` to `12px` telemetry rows breathe without clutter across desktop, tablet, and mobile viewports.
- Borders & Outlines (Owner Override R-37): All buttons, sidebar items, badges, chips, cards, chart columns, and tiles are borderless (`border: 0`), relying on solid tonal surface steps and subtle `1px` structural hairlines (`#E4E9EF` light / `#1C222C` dark) with no click outlines (`:focus { outline: none }`) and a 1px keyboard-only `:focus-visible` indicator.
- Icons: Custom geometric domain icons (radar reticle, pulse stream, rule matrix, incident shield, and severity shapes) communicate screen and alert roles directly without stock icon clutter.
- Motion: MOTION 2 adds subtle `160ms` panel entrance and bar transitions to confirm route and filter changes, disabled automatically under `prefers-reduced-motion: reduce`.
