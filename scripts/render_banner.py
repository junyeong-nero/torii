"""Render Torii's README hero banner (assets/torii-hero.png, 2560x1200) and
GitHub social preview (assets/social-preview.png, 1280x640) via Playwright.

usage: python3 scripts/render_banner.py
"""

from pathlib import Path
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent
HERO_OUT = ROOT / "assets" / "torii-hero.png"
SOCIAL_OUT = ROOT / "assets" / "social-preview.png"


def build_html(width: int, height: int, rounded: bool) -> str:
    radius = "26px" if rounded else "0px"
    # Slight vertical offset centering for 1280x640 vs 1280x600
    pad_y = 66 if height == 600 else 82
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&family=Plus+Jakarta+Sans:wght@700;800&display=swap" rel="stylesheet">
<style>
  * {{
    box-sizing: border-box;
    margin: 0;
    padding: 0;
  }}
  html, body {{
    width: {width}px;
    height: {height}px;
    background: transparent;
    overflow: hidden;
    -webkit-font-smoothing: antialiased;
    -moz-osx-font-smoothing: grayscale;
  }}
  .banner {{
    position: relative;
    width: {width}px;
    height: {height}px;
    border-radius: {radius};
    overflow: hidden;
    background:
      radial-gradient(62% 85% at 72% 48%, rgba(226, 78, 52, 0.14) 0%, rgba(226, 78, 52, 0.03) 42%, transparent 72%),
      radial-gradient(50% 70% at 88% 22%, rgba(56, 152, 146, 0.18) 0%, transparent 65%),
      radial-gradient(45% 65% at 62% 82%, rgba(240, 142, 72, 0.11) 0%, transparent 65%),
      linear-gradient(112deg, #070d14 0%, #0b1621 44%, #112230 78%, #152b38 100%);
    font-family: "Inter", -apple-system, BlinkMacSystemFont, "SF Pro Display", "Segoe UI", sans-serif;
  }}

  /* Subtle film-like radial vignette */
  .banner::after {{
    content: "";
    position: absolute;
    inset: 0;
    background: radial-gradient(100% 100% at 50% 50%, transparent 62%, rgba(3, 6, 10, 0.42) 100%);
    pointer-events: none;
  }}

  /* Left content column */
  .copy {{
    position: relative;
    z-index: 3;
    width: 540px;
    height: 100%;
    padding: {pad_y}px 0 {pad_y - 12}px 72px;
    display: flex;
    flex-direction: column;
    justify-content: space-between;
  }}

  .top-group {{
    display: flex;
    flex-direction: column;
    align-items: flex-start;
  }}

  .eyebrow {{
    display: inline-flex;
    align-items: center;
    gap: 9px;
    padding: 7px 16px;
    border-radius: 999px;
    border: 1px solid rgba(255, 255, 255, 0.16);
    background: rgba(255, 255, 255, 0.035);
    color: #c2d0dc;
    font-size: 11px;
    font-weight: 600;
    letter-spacing: 0.17em;
    text-transform: uppercase;
    margin-bottom: 34px;
  }}
  .eyebrow-dot {{
    width: 7px;
    height: 7px;
    border-radius: 50%;
    background: #e85a3f;
    box-shadow: 0 0 10px rgba(232, 90, 63, 0.85);
  }}

  .title {{
    font-family: "Plus Jakarta Sans", "Inter", -apple-system, sans-serif;
    font-size: 92px;
    font-weight: 800;
    line-height: 0.96;
    letter-spacing: -0.048em;
    color: #f6efe4;
    margin-bottom: 30px;
    display: inline-flex;
    align-items: baseline;
  }}
  .title .dot {{
    display: inline-block;
    width: 17px;
    height: 17px;
    border-radius: 50%;
    background: #e85a3f;
    margin-left: 6px;
    box-shadow: 0 0 14px rgba(232, 90, 63, 0.55);
  }}

  .headline {{
    font-family: "Plus Jakarta Sans", "Inter", -apple-system, sans-serif;
    font-size: 31px;
    font-weight: 700;
    line-height: 1.28;
    letter-spacing: -0.024em;
    color: #f1f5f9;
    margin-bottom: 18px;
  }}

  .sub {{
    font-size: 18px;
    font-weight: 400;
    line-height: 1.52;
    letter-spacing: -0.005em;
    color: #9bb0c1;
    margin-bottom: 30px;
  }}

  .pills {{
    display: flex;
    gap: 10px;
    align-items: center;
  }}
  .pill {{
    padding: 8px 20px;
    border-radius: 999px;
    border: 1px solid rgba(255, 255, 255, 0.15);
    background: rgba(255, 255, 255, 0.028);
    color: #cfdbe5;
    font-size: 13.5px;
    font-weight: 500;
    letter-spacing: -0.005em;
  }}

  .footer-note {{
    font-size: 11px;
    font-weight: 500;
    letter-spacing: 0.21em;
    text-transform: uppercase;
    color: #7c92a4;
  }}

  /* Right illustration container */
  .art {{
    position: absolute;
    top: 0;
    right: 0;
    width: 790px;
    height: {height}px;
    z-index: 2;
    display: flex;
    align-items: center;
    justify-content: center;
  }}
  .art svg {{
    width: 790px;
    height: 600px;
    display: block;
    overflow: visible;
  }}
</style>
</head>
<body>
<div class="banner">
  <div class="copy">
    <div class="top-group">
      <div class="eyebrow"><span class="eyebrow-dot"></span>SECURITY × AGENT</div>
      <div class="title">Torii<span class="dot"></span></div>
      <div class="headline">Your machine. Your agent.<br/>One gate between them.</div>
      <div class="sub">A local security proxy for the coding<br/>agents you already run.</div>
      <div class="pills">
        <div class="pill">Claude Code</div>
        <div class="pill">Codex</div>
        <div class="pill">Pi</div>
      </div>
    </div>
    <div class="footer-note">NO ROOT CA. NO DOCKER. ONE BINARY.</div>
  </div>

  <div class="art">
    <svg viewBox="0 0 790 600" fill="none" xmlns="http://www.w3.org/2000/svg">
      <defs>
        <!-- Subtle dot-matrix grid pattern -->
        <pattern id="dotGrid" width="22" height="22" patternUnits="userSpaceOnUse">
          <circle cx="2" cy="2" r="1.25" fill="#7dd3c8" fill-opacity="0.22"/>
        </pattern>
        <radialGradient id="gridFade" cx="52%" cy="46%" r="46%">
          <stop offset="0%" stop-color="#ffffff" stop-opacity="1"/>
          <stop offset="68%" stop-color="#ffffff" stop-opacity="0.45"/>
          <stop offset="100%" stop-color="#ffffff" stop-opacity="0"/>
        </radialGradient>
        <mask id="gridMask">
          <rect x="60" y="30" width="660" height="540" fill="url(#gridFade)"/>
        </mask>

        <!-- Ambient glows -->
        <radialGradient id="gateHalo" cx="50%" cy="50%" r="50%">
          <stop offset="0%" stop-color="#f26b44" stop-opacity="0.34"/>
          <stop offset="48%" stop-color="#d9462f" stop-opacity="0.11"/>
          <stop offset="100%" stop-color="#d9462f" stop-opacity="0"/>
        </radialGradient>
        <radialGradient id="floorGlow" cx="50%" cy="50%" r="50%">
          <stop offset="0%" stop-color="#5ed39a" stop-opacity="0.28"/>
          <stop offset="45%" stop-color="#e85a3f" stop-opacity="0.16"/>
          <stop offset="100%" stop-color="#0b1621" stop-opacity="0"/>
        </radialGradient>
        <radialGradient id="termGlow" cx="50%" cy="50%" r="50%">
          <stop offset="0%" stop-color="#f59a4e" stop-opacity="0.32"/>
          <stop offset="60%" stop-color="#e85a3f" stop-opacity="0.09"/>
          <stop offset="100%" stop-color="#e85a3f" stop-opacity="0"/>
        </radialGradient>
        <radialGradient id="winGlow" cx="50%" cy="50%" r="50%">
          <stop offset="0%" stop-color="#58c7b8" stop-opacity="0.25"/>
          <stop offset="65%" stop-color="#58c7b8" stop-opacity="0.06"/>
          <stop offset="100%" stop-color="#58c7b8" stop-opacity="0"/>
        </radialGradient>

        <!-- Frosted glass gradients -->
        <linearGradient id="winBg" x1="0" y1="0" x2="1" y2="1">
          <stop offset="0%" stop-color="#193342" stop-opacity="0.72"/>
          <stop offset="100%" stop-color="#0e1e2a" stop-opacity="0.86"/>
        </linearGradient>
        <linearGradient id="winStroke" x1="0" y1="0" x2="1" y2="1">
          <stop offset="0%" stop-color="#8de6d7" stop-opacity="0.62"/>
          <stop offset="50%" stop-color="#5eb4b8" stop-opacity="0.25"/>
          <stop offset="100%" stop-color="#8de6d7" stop-opacity="0.15"/>
        </linearGradient>
        <linearGradient id="termBg" x1="0" y1="0" x2="1" y2="1">
          <stop offset="0%" stop-color="#1a2430" stop-opacity="0.94"/>
          <stop offset="100%" stop-color="#0c121a" stop-opacity="0.97"/>
        </linearGradient>
        <linearGradient id="termStroke" x1="0" y1="0" x2="1" y2="1">
          <stop offset="0%" stop-color="#ffb673" stop-opacity="0.72"/>
          <stop offset="55%" stop-color="#e85a3f" stop-opacity="0.40"/>
          <stop offset="100%" stop-color="#6cd4a5" stop-opacity="0.32"/>
        </linearGradient>
        <linearGradient id="promptGrad" x1="0" y1="0" x2="1" y2="1">
          <stop offset="0%" stop-color="#ffc37a"/>
          <stop offset="100%" stop-color="#e9583c"/>
        </linearGradient>

        <!-- Torii lacquer cylindrical & beam shading -->
        <linearGradient id="pillarL" x1="0" y1="0" x2="1" y2="0">
          <stop offset="0%" stop-color="#8d2419"/>
          <stop offset="22%" stop-color="#d8422d"/>
          <stop offset="44%" stop-color="#fa7452"/>
          <stop offset="68%" stop-color="#d53d28"/>
          <stop offset="100%" stop-color="#761c14"/>
        </linearGradient>
        <linearGradient id="pillarR" x1="0" y1="0" x2="1" y2="0">
          <stop offset="0%" stop-color="#7c1e15"/>
          <stop offset="26%" stop-color="#d53e29"/>
          <stop offset="54%" stop-color="#f8714f"/>
          <stop offset="78%" stop-color="#cc3824"/>
          <stop offset="100%" stop-color="#6e1911"/>
        </linearGradient>
        <linearGradient id="kasagiBody" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stop-color="#ff855f"/>
          <stop offset="32%" stop-color="#e34a33"/>
          <stop offset="78%" stop-color="#b82f1f"/>
          <stop offset="100%" stop-color="#7a1b12"/>
        </linearGradient>
        <linearGradient id="kasagiCap" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stop-color="#37485a"/>
          <stop offset="38%" stop-color="#1d2834"/>
          <stop offset="100%" stop-color="#0f161f"/>
        </linearGradient>
        <linearGradient id="nukiBeam" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stop-color="#f66e4e"/>
          <stop offset="45%" stop-color="#d43d28"/>
          <stop offset="100%" stop-color="#872016"/>
        </linearGradient>
        <linearGradient id="plinthGrad" x1="0" y1="0" x2="1" y2="0">
          <stop offset="0%" stop-color="#131b24"/>
          <stop offset="38%" stop-color="#2b3847"/>
          <stop offset="72%" stop-color="#1a232e"/>
          <stop offset="100%" stop-color="#0d131a"/>
        </linearGradient>
        <linearGradient id="goldTrim" x1="0" y1="0" x2="1" y2="1">
          <stop offset="0%" stop-color="#ffe0a3"/>
          <stop offset="50%" stop-color="#f5a953"/>
          <stop offset="100%" stop-color="#c96f2d"/>
        </linearGradient>

        <!-- Protective energy veil inside the torii arch -->
        <linearGradient id="gateVeil" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stop-color="#ffad6b" stop-opacity="0.22"/>
          <stop offset="45%" stop-color="#68d3a8" stop-opacity="0.14"/>
          <stop offset="100%" stop-color="#68d3a8" stop-opacity="0.02"/>
        </linearGradient>

        <!-- Flow line gradients -->
        <linearGradient id="safeFlow" x1="0" y1="0" x2="1" y2="0">
          <stop offset="0%" stop-color="#ffb86c"/>
          <stop offset="52%" stop-color="#ffe29a"/>
          <stop offset="100%" stop-color="#6ce0ae"/>
        </linearGradient>
        <linearGradient id="blockFlow" x1="1" y1="0" x2="0" y2="0">
          <stop offset="0%" stop-color="#ff5e57" stop-opacity="0.15"/>
          <stop offset="70%" stop-color="#ff5e57" stop-opacity="0.9"/>
          <stop offset="100%" stop-color="#ffb199" stop-opacity="1"/>
        </linearGradient>

        <!-- Glow filters -->
        <filter id="softGlow" x="-40%" y="-40%" width="180%" height="180%">
          <feGaussianBlur stdDeviation="8" result="b"/>
          <feMerge>
            <feMergeNode in="b"/>
            <feMergeNode in="SourceGraphic"/>
          </feMerge>
        </filter>
        <filter id="tinyGlow" x="-50%" y="-50%" width="200%" height="200%">
          <feGaussianBlur stdDeviation="3.5" result="b"/>
          <feMerge>
            <feMergeNode in="b"/>
            <feMergeNode in="SourceGraphic"/>
          </feMerge>
        </filter>
        <filter id="winGlowFilter" x="-25%" y="-25%" width="150%" height="150%">
          <feDropShadow dx="0" dy="0" stdDeviation="14" flood-color="#5cd6be" flood-opacity="0.28"/>
          <feDropShadow dx="0" dy="16" stdDeviation="18" flood-color="#02060b" flood-opacity="0.62"/>
        </filter>
        <filter id="cardShadow" x="-25%" y="-25%" width="150%" height="150%">
          <feDropShadow dx="0" dy="0" stdDeviation="12" flood-color="#f28c4b" flood-opacity="0.22"/>
          <feDropShadow dx="0" dy="16" stdDeviation="18" flood-color="#02060b" flood-opacity="0.62"/>
        </filter>
        <filter id="gateShadow" x="-25%" y="-20%" width="150%" height="150%">
          <feDropShadow dx="0" dy="18" stdDeviation="20" flood-color="#03070d" flood-opacity="0.72"/>
        </filter>
      </defs>

      <!-- 1. Dotted background grid -->
      <rect x="60" y="24" width="660" height="552" fill="url(#dotGrid)" mask="url(#gridMask)"/>

      <!-- 2. Soft ambient lighting pools -->
      <ellipse cx="405" cy="215" rx="260" ry="185" fill="url(#winGlow)"/>
      <ellipse cx="448" cy="330" rx="245" ry="205" fill="url(#gateHalo)"/>
      <ellipse cx="442" cy="512" rx="225" ry="38" fill="url(#floorGlow)"/>

      <!-- 3. Rear translucent network / upstream API window card (paralleling Kitsune's browser card) -->
      <g filter="url(#winGlowFilter)">
        <!-- Subtle top tab ears -->
        <path d="M 326 84 L 414 84 C 422 84 426 88 430 96 L 436 106 L 316 106 L 320 92 C 322 87 323 84 326 84 Z"
              fill="#275060" fill-opacity="0.72" stroke="#9cf0e0" stroke-opacity="0.42" stroke-width="1.1"/>
        <path d="M 438 90 L 514 90 C 521 90 525 94 529 101 L 532 106 L 434 106 Z"
              fill="#1c3a49" fill-opacity="0.56" stroke="#8de6d7" stroke-opacity="0.22" stroke-width="1"/>

        <!-- Main window panel -->
        <rect x="206" y="102" width="388" height="248" rx="18"
              fill="url(#winBg)" stroke="url(#winStroke)" stroke-width="1.8"/>
        <!-- Window top bar -->
        <circle cx="232" cy="126" r="5.3" fill="#f06449"/>
        <circle cx="250" cy="126" r="5.3" fill="#f4b942"/>
        <circle cx="268" cy="126" r="5.3" fill="#68d391"/>
        <line x1="207" y1="148" x2="593" y2="148" stroke="#8de6d7" stroke-opacity="0.16" stroke-width="1"/>

        <!-- Abstract clean UI blocks inside rear window -->
        <rect x="230" y="166" width="166" height="160" rx="11"
              fill="#2c5567" fill-opacity="0.38" stroke="#8de6d7" stroke-opacity="0.14" stroke-width="1"/>
        <rect x="412" y="166" width="158" height="74" rx="11"
              fill="#264a5b" fill-opacity="0.33" stroke="#8de6d7" stroke-opacity="0.13" stroke-width="1"/>
        <rect x="412" y="252" width="158" height="74" rx="11"
              fill="#264a5b" fill-opacity="0.28" stroke="#8de6d7" stroke-opacity="0.11" stroke-width="1"/>
        <!-- Subtle glowing data bars inside window panes -->
        <rect x="248" y="186" width="84" height="7" rx="3.5" fill="#9cf0e0" fill-opacity="0.28"/>
        <rect x="248" y="204" width="122" height="6" rx="3" fill="#8de6d7" fill-opacity="0.15"/>
        <rect x="248" y="218" width="96" height="6" rx="3" fill="#8de6d7" fill-opacity="0.11"/>
        <rect x="430" y="186" width="90" height="7" rx="3.5" fill="#6ce0ae" fill-opacity="0.30"/>
        <rect x="430" y="204" width="118" height="6" rx="3" fill="#8de6d7" fill-opacity="0.14"/>
        <rect x="430" y="272" width="76" height="7" rx="3.5" fill="#ffb86c" fill-opacity="0.28"/>
        <rect x="430" y="290" width="112" height="6" rx="3" fill="#8de6d7" fill-opacity="0.14"/>
      </g>

      <!-- 4. Trusted dotted light arcs curving from terminal through torii gate to rear window -->
      <path d="M 164 358 C 166 254, 200 202, 274 202"
            stroke="url(#safeFlow)" stroke-width="2.4" stroke-linecap="round"
            stroke-dasharray="4 9" opacity="0.78" filter="url(#tinyGlow)"/>
      <path d="M 232 422 C 316 432, 376 376, 448 344 C 502 320, 548 292, 578 248"
            stroke="url(#safeFlow)" stroke-width="2.8" stroke-linecap="round"
            stroke-dasharray="5 9" opacity="0.92" filter="url(#tinyGlow)"/>

      <!-- 5. Subtle protective shimmer veil inside Torii archway -->
      <path d="M 366 264 L 518 264 L 524 494 C 476 504, 408 504, 360 494 Z"
            fill="url(#gateVeil)"/>
      <!-- Delicate vertical energy lines in veil -->
      <line x1="404" y1="270" x2="402" y2="486" stroke="#8de6d7" stroke-opacity="0.14" stroke-width="1" stroke-dasharray="3 8"/>
      <line x1="442" y1="270" x2="442" y2="490" stroke="#ffd494" stroke-opacity="0.22" stroke-width="1.2" stroke-dasharray="4 7"/>
      <line x1="480" y1="270" x2="482" y2="486" stroke="#8de6d7" stroke-opacity="0.14" stroke-width="1" stroke-dasharray="3 8"/>

      <!-- 6. CENTERPIECE: Luminous Vermilion Japanese Torii Gate -->
      <g transform="translate(16, 22)" filter="url(#gateShadow)">
        <!-- Ground contact shadows under plinths -->
        <ellipse cx="337" cy="488" rx="38" ry="9" fill="#04080e" fill-opacity="0.82"/>
        <ellipse cx="515" cy="488" rx="38" ry="9" fill="#04080e" fill-opacity="0.82"/>

        <!-- Left & Right cylindrical tapered pillars (hashira) -->
        <path d="M 332 214 L 360 214 L 352 478 L 322 478 Z" fill="url(#pillarL)"/>
        <path d="M 492 214 L 520 214 L 530 478 L 500 478 Z" fill="url(#pillarR)"/>

        <!-- Subtle warm rim-light highlights along inner pillar edges -->
        <path d="M 357 224 L 349 462" stroke="#ffab84" stroke-opacity="0.54" stroke-width="1.6" stroke-linecap="round"/>
        <path d="M 495 224 L 503 462" stroke="#ffab84" stroke-opacity="0.48" stroke-width="1.6" stroke-linecap="round"/>

        <!-- Decorative upper pillar collars (daiwa) -->
        <rect x="327" y="206" width="38" height="14" rx="4" fill="#18222e" stroke="#f79263" stroke-opacity="0.48" stroke-width="1"/>
        <rect x="487" y="206" width="38" height="14" rx="4" fill="#18222e" stroke="#f79263" stroke-opacity="0.48" stroke-width="1"/>

        <!-- Lower dark stone bases / plinths (nemaki) -->
        <path d="M 317 444 L 357 444 L 362 486 C 362 490 356 493 337 493 C 318 493 312 490 312 486 Z"
              fill="url(#plinthGrad)" stroke="#ff9f70" stroke-opacity="0.24" stroke-width="1"/>
        <path d="M 495 444 L 535 444 L 540 486 C 540 490 534 493 515 493 C 496 493 490 490 490 486 Z"
              fill="url(#plinthGrad)" stroke="#ff9f70" stroke-opacity="0.24" stroke-width="1"/>
        <!-- Subtle plinth bands -->
        <rect x="315" y="440" width="44" height="7" rx="3" fill="#2c3a4a"/>
        <rect x="493" y="440" width="44" height="7" rx="3" fill="#2c3a4a"/>

        <!-- Secondary tie-beam (nuki) piercing through both pillars -->
        <path d="M 274 246 C 274 243 277 241 280 241 L 572 241 C 575 241 578 243 578 246 L 576 266 C 576 269 573 271 570 271 L 282 271 C 279 271 276 269 276 266 Z"
              fill="url(#nukiBeam)"/>
        <!-- Nuki top specular highlight -->
        <line x1="282" y1="243" x2="570" y2="243" stroke="#ffae88" stroke-opacity="0.65" stroke-width="1.5" stroke-linecap="round"/>
        <!-- Authentic solid kusabi wedges & end caps -->
        <rect x="328" y="236" width="35" height="6" rx="2" fill="#18222e"/>
        <rect x="328" y="270" width="35" height="6" rx="2" fill="#18222e"/>
        <rect x="489" y="236" width="35" height="6" rx="2" fill="#18222e"/>
        <rect x="489" y="270" width="35" height="6" rx="2" fill="#18222e"/>
        <rect x="271" y="243" width="8" height="26" rx="2" fill="#1a2430"/>
        <rect x="573" y="243" width="8" height="26" rx="2" fill="#1a2430"/>

        <!-- Central tablet (gakuzuka) with luminous golden gate crest -->
        <rect x="408" y="196" width="36" height="54" rx="4"
              fill="#151f2b" stroke="url(#goldTrim)" stroke-width="2.2"/>
        <rect x="413" y="201" width="26" height="44" rx="2"
              fill="#1d2b3a" stroke="#f5a953" stroke-opacity="0.35" stroke-width="1"/>
        <!-- Minimalist shield seal inside gakuzuka -->
        <path d="M 426 211 L 434 217 L 432 230 C 430 234 426 237 426 237 C 426 237 422 234 420 230 L 418 217 Z"
              fill="url(#goldTrim)" opacity="0.94" filter="url(#tinyGlow)"/>

        <!-- Upper curved lintel (shimaki + kasagi) -->
        <!-- Lower vermilion shimaki bar -->
        <path d="M 244 181 C 325 198, 527 198, 608 181 L 602 206 C 524 218, 328 218, 250 206 Z"
              fill="url(#kasagiBody)"/>
        <!-- Subtle warm bottom-edge glow on shimaki -->
        <path d="M 255 204 C 330 215, 522 215, 597 204"
              stroke="#ffaa7f" stroke-opacity="0.50" stroke-width="1.5" fill="none"/>

        <!-- Curved dark charcoal roof cap (kasagi) with graceful upturned eaves -->
        <path d="M 222 156 C 234 166, 252 172, 276 175 C 352 184, 500 184, 576 175 C 600 172, 618 166, 630 156
                 L 620 183 C 603 190, 586 194, 566 196 C 495 203, 357 203, 286 196 C 266 194, 249 190, 232 183 Z"
              fill="url(#kasagiCap)" stroke="#5c768e" stroke-opacity="0.45" stroke-width="1.2"/>
        <!-- Crisp top rim highlight tracing the graceful curve of the roof -->
        <path d="M 226 158 C 242 168, 258 173, 280 176 C 354 185, 498 185, 572 176 C 594 173, 610 168, 626 158"
              stroke="#ffd0a8" stroke-opacity="0.76" stroke-width="1.8" stroke-linecap="round" fill="none"/>
        <!-- Vermilion accent bevel underneath roof cap -->
        <path d="M 235 182 C 254 190, 272 194, 294 196 C 362 203, 490 203, 558 196 C 580 194, 598 190, 617 182"
              stroke="#ff7c57" stroke-opacity="0.80" stroke-width="2" stroke-linecap="round" fill="none"/>
      </g>

      <!-- 7. Foreground glowing terminal card (exact sibling of Kitsune's terminal card!) -->
      <ellipse cx="168" cy="416" rx="115" ry="78" fill="url(#termGlow)"/>
      <g filter="url(#cardShadow)">
        <rect x="82" y="356" width="166" height="116" rx="16"
              fill="url(#termBg)" stroke="url(#termStroke)" stroke-width="1.9"/>
        <!-- macOS dots -->
        <circle cx="102" cy="374" r="4.4" fill="#f06449"/>
        <circle cx="117" cy="374" r="4.4" fill="#f4b942"/>
        <circle cx="132" cy="374" r="4.4" fill="#68d391"/>

        <!-- Bold glowing ">_" prompt icon -->
        <path d="M 112 404 L 138 423 L 112 442"
              stroke="url(#promptGrad)" stroke-width="10.5" stroke-linecap="round" stroke-linejoin="round"
              filter="url(#tinyGlow)"/>
        <rect x="155" y="433" width="14" height="19" rx="2.5" fill="#9de8ba" filter="url(#tinyGlow)"/>
      </g>

      <!-- 8. Glowing orbital firefly sparks & deflected threat spark -->
      <!-- Delicate orbiting golden arc around right eave (echoing Kitsune's tail sparks) -->
      <path d="M 578 214 C 660 236, 676 340, 628 420 C 602 466, 556 488, 508 490"
            stroke="#ffd494" stroke-opacity="0.40" stroke-width="1.4" fill="none"/>
      <circle cx="644" cy="284" r="4.2" fill="#ffe2a3" filter="url(#tinyGlow)"/>
      <circle cx="636" cy="398" r="3.4" fill="#6ce0ae" filter="url(#tinyGlow)"/>
      <circle cx="552" cy="482" r="3.2" fill="#ffb86c" filter="url(#tinyGlow)"/>
      <circle cx="204" cy="222" r="3.5" fill="#ffd494" filter="url(#tinyGlow)"/>

      <!-- One subtle blocked/deflected red-amber spark stopped cleanly at the gate edge -->
      <path d="M 612 364 C 574 370, 542 372, 514 362"
            stroke="url(#blockFlow)" stroke-width="2.2" stroke-linecap="round" stroke-dasharray="3 7"/>
      <circle cx="512" cy="361" r="10" stroke="#ff6b57" stroke-opacity="0.45" stroke-width="1.5"/>
      <circle cx="512" cy="361" r="4.2" fill="#ff745c" filter="url(#softGlow)"/>

      <!-- Bright trusted packet passing cleanly through center of gate -->
      <circle cx="442" cy="346" r="11" fill="#6ce0ae" fill-opacity="0.22"/>
      <circle cx="442" cy="346" r="4.6" fill="#d8fff0" filter="url(#softGlow)"/>
    </svg>
  </div>
</div>
</body>
</html>
"""


def render(out_path: Path, width: int, height: int, scale: int, rounded: bool) -> None:
    html = build_html(width, height, rounded)
    with sync_playwright() as p:
        browser = p.chromium.launch()
        page = browser.new_page(
            viewport={"width": width, "height": height},
            device_scale_factor=scale,
        )
        page.set_content(html, wait_until="networkidle")
        page.evaluate("() => document.fonts.ready")
        page.screenshot(
            path=str(out_path),
            omit_background=rounded,
            type="png",
        )
        browser.close()
    print(f"Rendered {out_path} ({width * scale}x{height * scale}, rounded={rounded})")


def main() -> None:
    HERO_OUT.parent.mkdir(parents=True, exist_ok=True)
    # 2560x1200 RGBA with rounded corners (matches kitsune-hero.png)
    render(HERO_OUT, width=1280, height=600, scale=2, rounded=True)
    # 1280x640 RGB with square corners (matches GitHub social preview)
    render(SOCIAL_OUT, width=1280, height=640, scale=1, rounded=False)


if __name__ == "__main__":
    main()
