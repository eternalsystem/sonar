# Design System Strategy: The Forensic Architect

## 1. Overview & Creative North Star
The Creative North Star for this design system is **"The Forensic Architect."** 

In the world of cybersecurity, noise is the enemy. This system rejects the trendy fluff of modern SaaS—there is no glassmorphism, no soft corners, and no decorative glow. Instead, it adopts the cold, calculated precision of a technical blueprint. It treats the interface not as a "website," but as a living schematic. 

The aesthetic is driven by **Rigid Brutalism** and **Drafting Precision**. We utilize a strict 0px radius policy to convey authority and stability. By blending the mathematical perfection of `JetBrains Mono` with the "human-in-the-loop" feel of hand-drawn technical sketches, we create a high-contrast environment that feels like a mission-critical terminal. This is a system for experts who value density, clarity, and the sober reality of data.

## 2. Colors & Surface Logic
The color palette is anchored in high-contrast technical slate and precision blues. We move away from generic "dark mode" by using shifting ink densities.

### The Technical Palette
*   **Background:** `surface_dim` (#121416) – The primary void.
*   **Surface:** `surface_container_low` (#1a1c1e) – Used for primary workspace tiles.
*   **Accent (Technical Blue):** `primary_container` (#4e9eff) – Reserved for active data streams and primary actions.
*   **Alert (Critical):** `tertiary_container` (#ff6d6d) – Used sparingly for high-priority threats.

### Surface Hierarchy & Nesting
Depth is achieved through **Tonal Layering** rather than shadows. 
*   **The Layering Principle:** To define a workspace, place a `surface_container` (#1e2022) panel directly onto the `background`. If a sub-module is required inside that panel, move to `surface_container_high` (#282a2c). 
*   **The Blueprint Grid:** The background must feature a subtle 24px technical grid using `outline_variant` at 5% opacity. This acts as the "graph paper" for the forensic analysis.

### The "Technical Line" Rule
While typical modern design avoids lines, this system embraces the **1px Drafting Line**. However, do not use lines to separate every element. Use background color shifts for major layout sections, and reserve `outline_variant` (#414752) 1px borders specifically for **Data Modules** and **Technical Framing**. This ensures the UI feels like a constructed blueprint rather than a series of floating boxes.

## 3. Typography: Monospaced Authority
Typography is the primary driver of the "blueprint" feel. We pair the mechanical rigour of monospaced fonts with the clean legibility of a light sans-serif.

*   **Display & Headlines:** Use `JetBrains Mono`. This must be set to `400` weight. Headlines should be treated as "Blueprint Labels"—all caps, slightly tracked out (+5%), and often accompanied by a technical coordinate (e.g., "01 // SYSTEM_HEALTH").
*   **Body Text:** Use `Inter` at `300` weight. The light weight provides an editorial elegance that prevents the interface from feeling too heavy or "clunky."
*   **Technical Metadata:** All labels, timestamps, and hex codes must use `label-sm` in `JetBrains Mono`.

## 4. Elevation & Depth
In a blueprint, there is no "light source," only layers of ink. 

*   **Zero-Gravity Layout:** Forbid the use of drop shadows. If an element needs to "float" (like a context menu), use a solid 1px border of `outline` (#8b919e) and a background of `surface_container_highest` (#333537).
*   **Ghost Borders:** For non-interactive structural elements, use "Ghost Borders"—1px lines using `outline_variant` at 20% opacity. This suggests a container without creating visual clutter.
*   **The Drafting Overlay:** Important modals should not dim the background with a soft black overlay. Instead, use a high-contrast "Blueprint Hatch" pattern or a simple solid-color shift to indicate the change in focus.

## 5. Components

### Buttons (Action Modules)
*   **Primary:** `primary_container` (#4e9eff) background, `on_primary_container` text. Sharp 0px corners. 1px solid `primary` border to add "ink weight."
*   **Secondary:** No background. 1px solid `outline`. Text in `on_surface`.
*   **Hover State:** Buttons should never "glow." Instead, they should invert or shift to a higher-contrast background color (e.g., `primary_fixed`).

### Technical Diagrams
Diagrams must use a **Hand-Drawn Sketch Aesthetic**. While the UI is rigid, the representation of network nodes or attack vectors should look like a forensic architect’s quick annotations on a blueprint. Use 1px "sketchy" lines with slightly overshot corners.

### Input Fields
*   **Style:** Underlined only, or a full 1px `outline_variant` box.
*   **Focus State:** The border shifts to `primary` (Technical Blue). A small technical label (e.g., `[ INPUT_ACTIVE ]`) should appear in the top-right corner of the field in `JetBrains Mono` 8pt.

### Cards & Data Modules
*   **Rule:** Forbid divider lines within cards. Separate content using `body-sm` vertical spacing (12px/16px) or subtle shifts between `surface_container_low` and `surface_container_highest`.
*   **Header:** Every card should have a "Technical Header"—a 1px bottom border and a label in `JetBrains Mono` identifying the data block.

## 6. Do's and Don'ts

### Do
*   **DO** use 0px corners for everything. No exceptions.
*   **DO** use "Blueprint Labels" (e.g., `SEC_TYPE: 04`) for all section headings.
*   **DO** maintain high contrast. The goal is "Sober Authority."
*   **DO** use monospaced fonts for any numerical data or status codes.

### Don't
*   **DON'T** use glassmorphism or background blurs. It compromises the forensic clarity.
*   **DON'T** use "Neon" or glowing effects. The blue is an ink, not a light.
*   **DON'T** use rounded icons. If an icon is needed, it must be geometric, sharp, and preferably look like a technical symbol.
*   **DON'T** use standard "drop shadows." Layering is achieved through color, not light.