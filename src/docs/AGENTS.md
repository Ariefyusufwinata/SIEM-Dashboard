# AGENTS.md

For all UI, copywriting, accessibility, responsive layout, and code hygiene work in this repository:

1. Read `src/docs/DESIGN.md` first for brand identity, palette, typography, and liveliness dials.
2. Apply `.agents/skills/antislop/SKILL.md` together with `antislop-ui`, `antislop-human`, `antislop-layoutmobile`, `antislop-copywriting`, and `antislop-code` as mandatory filters.
3. Keep the root folder clean: place frontend code (`src/index.html`, `src/css/styles.css`, `src/js/data.js`, `src/js/app.js`), server (`src/server.js`), environment helpers (`src/config/env.js`), internal docs (`src/docs/`), and tests (`src/tests/`) inside `src/` with zero frontend framework dependencies.
4. Run the dev server (`bun run start`) and tests (`bun test`) using `bun`.
