# Ink mark

**Chosen mark: Initial** (`initial/`), chosen on 10 November 2026. Use the files in `initial/`: the 128-unit master `ink-initial.svg` (teal, light surfaces), `ink-initial-dark.svg` (mint, dark surfaces), `ink-initial-mono.svg` (`currentColor`), the 24-unit compact drawings for 20–31 px and the 16-unit small drawings for 16–19 px. `nib/` and `drop/` are the rejected candidates, kept with their rationale for the record. The candidate review that led to the choice follows unchanged.

Brand sources and the adoption steps (brand system, website, favicon) live in the Pin repository's brand system; this folder is a copy for reference. Licence: CC BY 4.0 (`../docs/LICENSE-CC-BY-4.0.md`).

---

## Candidate review (9 November 2026)

Three candidate marks for **Ink**, OpenGxP's third product: the evidence product. It covers an open machine-readable format for GxP evidence records, an offline verifier that says whether an evidence bundle is genuine and complete, an inspector viewer, and an electronic signature service designed to the requirements of 21 CFR Part 11 and EU GMP Annex 11, with re-authentication and a stated meaning. All three use the same construction as the Pin Needle and the Jig Cradle: a 128-unit canvas, a 24-unit stroke, top at y 16, x from 24 to 104, rounded outside and square inside, flat single colour, no text. Each one is a letter with one detail and a square.

Each folder holds the following files:

- the 128-unit master: `ink-<name>.svg` (teal, for light surfaces), `-dark.svg` (mint, for Ink) and `-mono.svg` (`currentColor`)
- the 24-unit optical version for 20–31 px: `ink-<name>-compact{,-dark,-mono}.svg`, drawn like `icons/jig-compact.svg`
- the pixel-fitted 16-unit version for 16–19 px: `ink-<name>-small{,-dark,-mono}.svg`
- `rationale.md`

`preview.html` and `preview.png` (1600 × 3342) compare all three with the production marks: Strata, the Pin Needle and the Jig Cradle. The sheet shows them at 16, 24, 56 and 256 px on white and on Ink (each mark at its own optical size), as Pin · Jig · Ink product bars at 20 px, as signatures with Archivo wordmarks, in a letter-confusion test (I, l, 1, i and !, plus the mark set as the I of "Ink"), and in ×8 and ×6 pixel views of the 16- and 24-unit drawings.

## Prototypes tried and rejected

These were not delivered:

- **Imprint**, a stamp-handle I lifting off a square or bar impression. It read as a rubber "approved" stamp, which is badge semantics, and at small sizes as ≡ or ‡ rather than I.
- **Press**, two slabs with a square sealed between them. It read as ≡, ÷ or a menu icon.
- **Signed**, an I whose stem tapers to a nib point touching a baseline foot. It read as I, but it had no square, and the point merged with the line below 24 px.
- **A nib without a slit.** It read as a shield.
- **A lowercase i whose stem ends in a nib.** At 24 units wide it was far too narrow beside the 80-unit P and J. With a flag serif added, it read as a reversed j.
- **A teardrop-shaped i-dot.** It was a better drop, but it broke the orthogonal square rule.

## The three concepts

**Initial** (`initial/`). A slab capital I followed by a square full stop: "I.", the way a reviewer initials a page. The stop is a solid 16-unit square, Jig's workpiece size, set 8 units from the foot (Jig's clearance) on the bottom line. It completes a sequence across the family: Pin's square is an empty counter, Jig's is a part held in the cup, and Ink's is the part set down outside the letter, closing the record. It is also the full stop of "Pin it. Jig it. Ink it." The symmetric slabs rule out l and 1 in the letter test. It is crisp at 16 px (a 3×3 stop at a 1 px gap) and at 24 px (3×3 at 2 px). Its weaknesses: the detail is punctuation rather than a mechanism; "I." can read as an outline number; it cannot stand in for the letter inside a word ("I.nk"); and at 20 px it carries slightly less weight than the P and the J.

**Nib** (`nib/`). A capital I whose stem is a fountain-pen nib: a top slab (the pen's section), a 48-unit body, a 16-unit square breather hole and a slit to a split point at y 116, Pin's needle depth. It has the most direct meaning ("signed in ink") and a strong rhyme with Pin, since both have an empty square and a point at the same depth. On the other hand, it reads as T ("Tnk" in the word test). It is the stock e-signature and pen-tool icon, so it is the least ownable. It adds a second pointed letter to the family. At 16 px it drifts toward a small shield.

**Drop** (`drop/`). A lowercase slab i whose dot is a square drop of ink: a flag serif, a full-width foot and rounded outer corners. It is the most legible candidate at every size, needs no subpixel detail at 16 px, and sets cleanly as "ink". Its weaknesses: it is lowercase beside a capital P and J; a lone i is the universal information icon, which the inspector and verifier interfaces will also use; it repeats the square-dot idea of Jig's Gauge candidate, which was not chosen; and the "drop" is a plain square, so the meaning is carried by the name rather than the drawing.

## Ranking

1. **Initial.** It is the best fit for the family and the product. It follows the same capital-letter-plus-detail logic as the Needle and the Cradle. Its square continues the empty, held, set-down sequence. It matches the tagline's full stop and a real GxP practice (initialling makes an entry attributable). It has no badge, seal or padlock reading, and it holds at 16 and 24 px with its own optical drawings. It is quiet, which suits the evidence product. Its risk is that the detail is typographic rather than mechanical.
2. **Drop.** The safest choice for small sizes and the easiest to read. If legibility at 16–20 px matters more than strict sibling logic, choose this one. It is second rather than first because of the lowercase letter and the information-icon collision, which is real for a product whose interface is an inspector and a verifier.
3. **Nib.** The strongest picture, but the weakest letter. It reads as T, it is the category's default icon, it brings a second point into the family, and it approaches a shield at favicon size.

None of the three reads as a padlock, check mark, certificate seal or badge. The letter test shows none of them reads as l or 1. Nib's T and Drop's information-icon readings are noted above. No trademark search has been done.

## What adoption would take

As with Jig, logos come from the brand system, and the website never redraws them. Adoption therefore starts in the brand repository (`opengxp-pin/assets/brand/`; the Jig Cradle commit `b96d4be` on `brand/jig-cradle` is the template), not in the website:

1. **Brand source.** Add the chosen geometry to `scripts/build_vectors.py` as `INK`, `INK_COMPACT` and `INK_MICRO` next to `JIG`. The paths are the `d` attributes of the master, compact and small SVGs here. Add `"ink": "Ink"` to `WORDS`, extend `build_jig_icons` and `sized_mark` to Ink, and generate the following files:
   - `logos/ink-{mark,wordmark,logo}-{light,dark,mono-black,mono-white}.svg`. The wordmark is outlined from the bundled Archivo 600 at 112 units, baseline 95, with Pin's 54.512-unit visible gap. Archivo's I has its own sidebearing, so compute the logo canvas width as was done for Jig's 319.48.
   - `masters/ink-{mark,wordmark}.svg`
   - `icons/ink-small{,-dark}.svg` and `icons/ink-compact{,-dark}.svg`
   - `icons/ink-mark-{light,dark}-256.png`
   - an `ink-sizes` check sheet next to `jig-sizes`

   Record the files in `manifest.json` (`selected_symbols.ink`) and run `validate.py`. Add an "Ink" section to `docs/brand-system.md` with the construction, the optical sizes (16–19 px small, 20–31 px compact, master from 32 px) and the usage rules, plus the rows in the stable-paths table. The guide still gives "Pin it. Run it. Prove it." as the product message. If "Pin it. Jig it. Ink it." becomes the family line, record that decision there as well.
2. **Website.** Once the brand commit lands, take these steps:
   - `npm run logos`: add `"ink"` to the `for name in ("opengxp", "pin", "jig")` loop in `scripts/build_logos.py`, and add `inkMark`, `inkCompact`, `inkSmall` and `inkWord` to `src/generated/brand.json`.
   - `Mark.astro` and `Logo.astro`: add an `'ink'` variant with the same optical switch as Jig (16-unit below 20 px, 24-unit at 20–31 px, master from 32 px).
   - `ProductNav.astro`: add Ink at 20 px.
   - `src/content/mediakit.ts`: add `ink-logo`, `ink-mark` and `ink-wordmark` (EN and DE), an Ink construction card, and an updated lede and meta description.
3. **Favicon.** The site favicon stays Strata. If Ink ever needs its own tile, follow the Pin tile rules, with the 16-unit drawing re-centred for the 16 px frame.
