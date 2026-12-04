import { DETECTIVE_PNG_BASE64 } from '../assets/detectiveBase64.ts';

/**
 * HTML page served by the forwardAuth endpoint (403) when an IP is not whitelisted.
 * Traefik relays a non-2xx response from the forwardAuth service as-is, hence returning
 * a full page instead of plain text. The mascot is inlined as a base64 data URI to stay
 * self-contained and avoid an asset request that this same middleware would itself block.
 */
export function renderBlockedPage(ip: string): string {
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<meta name="robots" content="noindex, nofollow" />
<title>403 — Access denied</title>
<style>
  :root {
    --background: #ffffff;
    --foreground: #171717;
    --muted-foreground: #6b7280;
    --border: #e5e5e5;
  }
  * { box-sizing: border-box; }
  html, body {
    margin: 0;
    height: 100%;
    background: var(--background);
    color: var(--foreground);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, Roboto, sans-serif;
  }
  body {
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 24px;
  }
  .card {
    text-align: center;
    max-width: 480px;
  }
  .hero {
    display: flex;
    align-items: center;
    justify-content: center;
    gap: 4px;
    margin-bottom: 8px;
  }
  .mascot {
    width: 170px;
    height: auto;
    display: block;
  }
  h1 {
    font-size: 2rem;
    font-weight: 800;
    margin: 8px 0 4px;
    letter-spacing: -0.02em;
  }
  p.subtitle {
    font-size: 1.05rem;
    color: var(--foreground);
    margin: 0 0 20px;
    font-weight: 600;
  }
  p.detail {
    font-size: 0.9rem;
    color: var(--muted-foreground);
    margin: 0;
    line-height: 1.5;
  }
  code {
    background: #f5f5f5;
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 2px 8px;
    font-size: 0.85rem;
  }
  .code-403 {
    font-size: 5rem;
    font-weight: 800;
    color: #e5e5e5;
    line-height: 1;
    letter-spacing: -0.03em;
  }
</style>
</head>
<body>
  <div class="card">
    <div class="hero">
      <div class="code-403">403</div>
      <img class="mascot" src="data:image/png;base64,${DETECTIVE_PNG_BASE64}" alt="Suspicious detective" />
    </div>
    <h1>Hmm...</h1>
    <p class="subtitle">You look suspicious. 🕵️</p>
    <p class="detail">Your address <code>${ip}</code> is not authorized to access this resource.</p>
  </div>
</body>
</html>`;
}
