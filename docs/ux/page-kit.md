# Page kit (beta.15)

Parts for the page designs approved for beta.15 to beta.17. Everything is in `src/web/ui/zxpages.css` (and `siteeditor.css` for the editor tabs). Class names below are stable: new work may add classes, it must not rename or remove these. The older kit (`zx-page-header`, `zx-card`, `zx-statrow`, `zx-empty`, `zx-callout`, `zx-segmented`, `ZxUI.saveBar`, `ZxUI` toasts and dialogs) stays and is used alongside.

Motion uses the tokens of `ui/zxmotion.css` (`--zx-dur-fast` 120 ms, `--zx-dur-base` 180 ms, `--zx-ease-out`); nothing here animates layout, and `prefers-reduced-motion` turns it off.

## Summary strip

One card, four cells with a hairline between; two columns under 860 px.

```html
<div class="zxp-strip" role="group" aria-label="Summary">
  <button type="button" class="zxp-cell" data-f="all" aria-pressed="false">   <!-- button when the cell filters a list, div when it only shows -->
    <span class="zxp-lab">Sites</span>
    <span class="zxp-num"><span class="zxp-v">7</span> <span class="zxp-sub">7 up</span></span>
    <span class="zxp-hint">All answering</span>
  </button>
  <div class="zxp-cell is-warn">...</div>   <!-- is-warn turns the number amber -->
</div>
```

## Pills and labels

- `zxp-miss`: amber label that names a gap ("No WAF"). `zxp-miss--more` for the "+n" overflow.
- `zxp-mut`: muted text ("No limit").
- State pill: `.zxs-health` with `--ok`, `--warn`, `--danger` (round, tinted, hairline) inside a `table.ptTable`.
- Monogram: `<span class="zxp-mono">AP</span>`, a 34 px rounded square with the first two letters of a name.

## Protection count

`<span class="zxs-prot zxp-prot"><span class="zxp-count">4 of 5</span><svg class="zxp-bar is-ok|is-warn|is-bad">...<rect class="bg"/><rect class="fg"/></svg><span class="zxp-miss">No WAF</span></span>`

## Section list (one section at a time)

```html
<div class="zxp-side">
  <div class="zx-viewbar zx-viewbar--side" role="tablist" aria-orientation="vertical">
    <span class="zxp-side__label">Listeners</span>
    <button type="button" role="tab" class="zxp-side__item" data-zx-view-btn="ports"><span>Ports and HTTPS</span></button>
  </div>
  <div class="zxp-side__body"> <section class="zx-card" data-zx-view="ports">...</section> </div>
</div>
```

`zxpage.js` does the switching (it remembers the choice per page; a remembered view that no longer exists falls back to the first). Under 900 px the list becomes a row.

## Tab strip

The site editor's sections (`.hrp-nav` / `.hrp-nav__item`, `aria-selected`) draw as tabs with a sliding underline; on a phone the tabs share one row. For another tab strip use `role="tablist"` buttons with `aria-selected` and the same look from `siteeditor.css`.

## Try box

Redirection has the pattern: a card with an input, a button and a `role="status"` line that says what happened (`.zxp-try`, in the page's own `<style>`). The server answers; the page does not guess.
