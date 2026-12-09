# Docs site Lighthouse (mobile)

Measured on 2026-12-09 against a local build of `site/dist` served at `http://127.0.0.1:4190/`.

| Category | Score |
|---|---:|
| Performance | 96 |
| Accessibility | 100 |
| Best practices | 100 |
| SEO | 100 |

Tool: `lighthouse@12.6.0`, form-factor `mobile`, `screenEmulation.mobile`, Chrome headless. Host CPU benchmark index during the run: 1441. Total blocking time display: 220 ms. FCP 1.1 s. LCP 1.2 s.

Re-run:

```bash
node site/build.mjs
# serve site/dist on a loopback port, then:
npx lighthouse@12.6.0 http://127.0.0.1:PORT/ --only-categories=performance,accessibility,best-practices,seo --form-factor=mobile --screenEmulation.mobile --chrome-flags="--headless=new" --output=json --output-path=lighthouse-mobile.json
```

Screenshot tests at 360, 768 and 1280: `node --test test/site-viewport.test.mjs` (needs Chrome).
