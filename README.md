# ArixShield Live Customer Dummy Site & Ultra Stress-Test Arena

Zero-dependency, Vercel Free Tier (Hobby) deployable customer dummy storefront + 12-suite live stress-test arena that tests your live ArixShield deployment (`https://arix-shield.vercel.app`) end-to-end with **zero mocks, zero fake passes, and zero simulated results**.

## Architecture (Vercel Hobby Safe)

- **0 npm dependencies** (`dependencies: {}`, `devDependencies: {}`, Node.js 22 native `fetch`, `crypto`, `performance.now()`).
- **Exactly 2 Serverless Functions**:
  - `api/target.js`: Realistic e-commerce/SaaS customer backend wrapped in the real ArixShield fail-open middleware (`POST https://arix-shield.vercel.app/api/shield`).
  - `api/probe.js`: Stateless server-side test executor that runs fast (<3s) chunks of live HTTP attacks, restricted-header probes, and protocol tests against both your deployed `api/target.js` and `https://arix-shield.vercel.app/api/shield`.
- **Browser-Orchestrated Chunked Runner (`public/index.html` + `public/arena.js`)**: Loads the real `https://arix-shield.vercel.app/arix-client.js` script, paces all 12 suites in Vercel-safe waves, and exports real **JSON**, **CSV**, and **HTML/PDF** reports.

## 3-Step Vercel Free Tier Deployment

1. **Push to GitHub (or Upload via Vercel CLI)**:
   - Extract this archive into a new GitHub repository (keep `package.json` at the repo root) and push to `main`.
2. **Import & Deploy on Vercel Hobby**:
   - In Vercel, click **Add New Project**, import your repository, leave Build Command empty (Framework Preset: **Other**), and click **Deploy**. No environment variables are required—your keys are pre-configured in `lib/arix-config.js` and `public/index.html`.
3. **Add Your Deployed URL to ArixShield Allowed Origins**:
   - Copy your deployed Vercel URL (for example, `https://your-arena.vercel.app`) and add it to your project's **Allowed Origins** in the ArixShield Dashboard (`https://arix-shield.vercel.app/dashboard`) so `arix-client.js` origin attestation passes cleanly.

## Verify Locally

```bash
npm run check
```
