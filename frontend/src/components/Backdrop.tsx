// The page's background, on every screen: a nautical chart, drawn in outlines and soft fills. Grid, depth lines and soundings; the sea at the bottom,
// with the submarine of the badge at periscope depth; around the edges, what Periskope watches (branches, containers, images, secrets).
// One drawing for both modes: its colours are the --color-scene-* tokens of the theme, a day chart in light, a night one in dark.
// It covers the window once and stays put; its middle, where the pages' titles sit, holds only the faint lines of the chart.
import { memo } from "react";

const SOUNDINGS: [number, number, number][] = [
  [1530, 440, 33], [1690, 650, 28], [1600, 780, 41], [1840, 330, 14], [205, 540, 5], [40, 150, 3], [190, 790, 9],
];

/** Children in outline: one pen for every object. */
const At = ({ x, y, r = 0, s = 1, children }: { x: number; y: number; r?: number; s?: number; children: React.ReactNode }) => (
  <g transform={`translate(${x} ${y}) rotate(${r}) scale(${s})`}>{children}</g>
);

function Backdrop() {
  return (
    <svg className="backdrop" viewBox="0 0 1920 1080" preserveAspectRatio="xMidYMid slice" aria-hidden="true" focusable="false">
      <defs>
        <pattern id="bd-grid" width="48" height="48" patternUnits="userSpaceOnUse"><path d="M48 .5H0M.5 0v48" className="bd-grid" /></pattern>
        <radialGradient id="bd-halo"><stop offset="0" stopOpacity=".9" /><stop offset=".55" stopOpacity=".55" /><stop offset="1" stopOpacity="0" /></radialGradient>
        <radialGradient id="bd-beam" gradientUnits="userSpaceOnUse" cx="0" cy="-260" r="205"><stop offset="0" /><stop offset="1" stopOpacity="0" /></radialGradient>
      </defs>
      <rect width="1920" height="1080" className="f-paper" />
      <rect width="1920" height="1080" fill="url(#bd-grid)" />

      {/* Depth lines, closing on a shoal at the upper right and one at the lower left. */}
      <g className="bd-depth">
        <path d="M1130 0c-20 120 60 190 20 300s90 210 240 220 210 110 340 90 160-60 190-70" />
        <path d="M1215 0c-10 100 60 170 40 270s90 170 210 175 180 85 290 70 130-50 165-60" />
        <path d="M1300 0c0 80 50 130 45 220s90 135 180 135 160 65 250 50 105-45 145-55" />
        <path d="M0 330c90 10 150 60 170 150s110 120 210 130 150 80 150 180-70 110-60 160" />
        <path d="M0 420c60 10 90 50 110 130s110 140 200 150 110 60 110 130" />
      </g>
      <g className="bd-sound">{SOUNDINGS.map(([x, y, d]) => <text key={`${x}-${y}`} x={x} y={y}>{d}</text>)}</g>
      <ellipse cx="900" cy="430" rx="620" ry="330" fill="url(#bd-halo)" className="bd-halo" />

      <g className="bd-ink">
        {/* A branch plotted as a route: its commits are the waypoints. */}
        <path d="M250 82C420 40 560 88 700 62S980 28 1120 50s160 26 214 56" className="dash" />
        <path d="M700 62c70 34 150 32 210 4" className="dash" />
        <circle cx="250" cy="82" r="8" className="f-green" /><circle cx="700" cy="62" r="8" className="f-blue" />
        <circle cx="910" cy="67" r="8" className="f-coral" /><circle cx="1120" cy="50" r="8" className="f-amber" />

        {/* Sonar: the sweep and what it finds. */}
        <At x={1652} y={204} s={.88}>
          <circle r="104" className="f-pale" />
          <path d="M0 0 60.5-84.5A104 104 0 0 1 103.5-9Z" className="f-green" stroke="none" />
          <circle r="70" className="thin" /><circle r="36" className="thin" /><path d="M-104 0h208M0-104v208" className="thin" />
          <path d="M0 0 60.5-84.5" /><circle r="104" /><circle r="4" className="f-line" />
          <circle cx="58" cy="-30" r="8" className="f-coral" /><circle cx="-34" cy="-52" r="6" className="f-amber" /><circle cx="-56" cy="30" r="6" className="f-green" /><circle cx="24" cy="58" r="5" className="f-amber" />
          {[...Array(12)].map((_, i) => <path key={i} d="M0-104v-9" transform={`rotate(${i * 30})`} />)}
        </At>
        {/* Shield */}
        <At x={1466} y={196} r={-8} s={.92}>
          <path d="M0-44c14 10 28 14 40 14 2 40-10 66-40 82-30-16-42-42-40-82 12 0 26-4 40-14Z" className="f-green" /><path d="m-16 4 12 12 22-26" className="bold" />
        </At>
        {/* Padlock */}
        <At x={1518} y={294} r={9} s={.9}>
          <path d="M-17-4v-15a17 17 0 0 1 34 0v15" /><rect x="-27" y="-4" width="54" height="42" rx="7" className="f-amber" /><circle cy="13" r="5" className="f-line" /><path d="M0 16v9" className="bold" />
        </At>
        {/* Paper boat, on the route */}
        <At x={1390} y={104} r={8} s={.85}>
          <path d="M-46 4 46 4 28 32H-28Z" className="f-white" /><path d="M0-40 26 4H-26Z" className="f-coral" /><path d="M-46 4-26 4 0 32-28 32Z" className="f-pale" /><path d="M-46 4H46L28 32H-28Z" />
        </At>
        {/* Compass rose */}
        <At x={108} y={250}>
          <circle r="62" className="f-pale" /><circle r="49" className="thin" />
          {[45, 135, 225, 315].map((a) => <path key={a} d="M0-40 7-7 0 0-7-7Z" transform={`rotate(${a})`} className="f-white thin" />)}
          {[0, 90, 180, 270].map((a) => <path key={a} d="M0-74 11-11 0 0-11-11Z" transform={`rotate(${a})`} className={a ? "f-blue" : "f-coral"} />)}
        </At>
        {/* Lifebuoy */}
        <At x={84} y={470} r={14}>
          <circle r="44" className="f-white" /><path d="M-15-41A44 44 0 0 1 15-41L7-20A21 21 0 0 0-7-20ZM41-15A44 44 0 0 1 41 15L20 7A21 21 0 0 0 20-7ZM15 41A44 44 0 0 1-15 41L-7 20A21 21 0 0 0 7 20ZM-41 15A44 44 0 0 1-41-15L-20-7A21 21 0 0 0-20 7Z" className="f-coral" /><circle r="21" className="f-paper" />
        </At>
        {/* Magnifier on a bug */}
        <At x={104} y={672} r={-14}>
          <path d="m32 32 38 38" className="handle" /><circle r="44" className="f-white" />
          <path d="M-14-8-27-15M-16 4h-15M-13 14l-12 9M14-8l13-7M16 4h15M13 14l12 9M-6-20l-7-9M6-20l7-9" /><ellipse cy="4" rx="15" ry="19" className="f-coral" /><path d="M-13-6h26M0-6v29" /><path d="M-9-10a9 9 0 0 1 18 0" className="f-blue" />
        </At>
        {/* Lighthouse on its rock */}
        <At x={1822} y={866}>
          <path d="M-14-262-200-316v96ZM14-262 110-296v68Z" fill="url(#bd-beam)" stroke="none" />
          <path d="M-26-226-38 0h76L26-226Z" className="f-white" /><path d="M-29-176-32-118h64l-3-58ZM-35-60-38 0h76l-3-60Z" className="f-coral" />
          <rect x="-34" y="-238" width="68" height="12" rx="4" className="f-blue" /><rect x="-19" y="-280" width="38" height="42" rx="4" className="f-amber" /><path d="M-26-280c4-26 48-26 52 0Z" className="f-coral" /><path d="M0-299v-13M-6-280v42M6-280v42" />
          <path d="M-8 0v-26a8 8 0 0 1 16 0V0" className="f-line" />
          <path d="M-92 30c6-22 26-34 50-30 16-10 66-10 82 0 28-4 50 10 58 30Z" className="f-pale" />
        </At>
        {/* Buoy */}
        <At x={440} y={870} r={-7}>
          <path d="M-28 6-13-52h26L28 6Z" className="f-amber" /><path d="M-21-20h42M-9-52v-14H9v14" /><circle cy="-73" r="7" className="f-coral" /><path d="M-38 6h76l-9 24h-58Z" className="f-coral" />
        </At>
        {/* Container ship: what the pipelines deliver */}
        <At x={842} y={872} s={1.05}>
          <rect x="-86" y="-40" width="42" height="24" className="f-green" /><rect x="-44" y="-40" width="42" height="24" className="f-amber" /><rect x="-2" y="-40" width="42" height="24" className="f-blue" /><rect x="40" y="-40" width="42" height="24" className="f-coral" />
          <rect x="-65" y="-64" width="42" height="24" className="f-coral" /><rect x="-23" y="-64" width="42" height="24" className="f-pale" /><rect x="19" y="-64" width="42" height="24" className="f-green" /><rect x="-2" y="-88" width="42" height="24" className="f-amber" />
          <path d="M-72-34v12M-58-34v12M-30-34v12M-16-34v12M12-34v12M26-34v12M54-34v12M68-34v12M-51-58v12M-37-58v12M-9-58v12M5-58v12M33-58v12M47-58v12M12-82v12M26-82v12" className="thin" />
          <path d="M-150-16v-62h44v62Z" className="f-white" /><path d="M-144-66h32M-144-54h32" className="thin" /><path d="M-134-78v-16h14v16" className="f-coral" />
          <path d="M-164-16h278l22-14-22 58h-262Z" className="f-line-soft" />
        </At>
      </g>

      {/* The sea: three swells, and the submarine seen through them, its periscope out. */}
      <path d="M0 880c80-22 160-22 240 0s160 22 240 0 160-22 240 0 160 22 240 0 160-22 240 0 160 22 240 0 160-22 240 0 160 22 240 0v200H0Z" className="f-sea1" />
      <path d="M0 934c96 26 192 26 288 0s192-26 288 0 192 26 288 0 192-26 288 0 192 26 288 0 192-26 288 0 192 0 192 0v146H0Z" className="f-sea2" />
      <g className="bd-ink">
        <At x={1330} y={984}>
          <path d="M-4-66v-104h30v16H12v88Z" className="f-green" /><circle cx="28" cy="-162" r="9" className="f-pale" />
          <path d="M-46-32c2-28 14-38 30-38h42c18 0 28 12 32 38Z" className="f-green" /><path d="M-26-70v-22" />
          <path d="M-196-2c26-24 80-32 150-32h96c70 0 118 18 126 40-10 24-60 38-126 38H-70c-60 0-104-16-126-46Z" className="f-green" />
          <path d="M-196-2-226-32v66Z" className="f-coral" /><path d="M-170 18c70 14 250 16 330 0" className="thin" />
          <circle cx="-56" r="11" className="f-amber" /><circle cx="-14" r="11" className="f-amber" /><circle cx="28" r="11" className="f-amber" /><path d="M96-18v36M112-14v28" />
        </At>
      </g>
      <g className="bd-ink">
        {/* Anchor, fish, bubbles */}
        <At x={120} y={966} r={12} s={.9}><circle cy="-44" r="9" /><path d="M0-35v76M-20-22h40M-42 8c2 24 20 34 42 34s40-10 42-34l-10 9M-42 8l10 9" className="bold" /></At>
        <At x={640} y={972}><path d="M-32 0c16-20 42-20 60 0-18 20-44 20-60 0ZM-32 0l-19-13v26Z" className="f-amber" /><circle cx="13" cy="-3" r="2.5" className="f-line" /></At>
        <At x={738} y={994} s={.7}><path d="M-32 0c16-20 42-20 60 0-18 20-44 20-60 0ZM-32 0l-19-13v26Z" className="f-coral" /><circle cx="13" cy="-3" r="2.5" className="f-line" /></At>
        <circle cx="1560" cy="960" r="6" /><circle cx="1580" cy="936" r="4" /><circle cx="1088" cy="976" r="5" /><circle cx="1074" cy="956" r="3" />
      </g>
      <path d="M0 1022c70-18 140-18 210 0s140 18 210 0 140-18 210 0 140 18 210 0 140-18 210 0 140 18 210 0 140-18 210 0 140 18 210 0 140-18 210 0 30 0 30 0v58H0Z" className="f-sea3" />

      {/* Gulls by day, stars by night. */}
      <g className="bd-ink bd-day"><path d="M36 372q13-13 24 0 11-13 24 0M98 398q10-10 18 0 8-10 18 0M1786 96q12-12 22 0 10-12 22 0M1826 128q9-9 16 0 8-9 16 0" /></g>
      <g className="bd-night">{[[60, 372], [1580, 66], [150, 404], [1868, 190], [1790, 96], [150, 580], [1560, 540], [1330, 730], [48, 796], [1700, 470]].map(([x, y], i) => (
        <path key={i} d="M0-11C1-3 3-1 11 0 3 1 1 3 0 11-1 3-3 1-11 0-3-1-1-3 0-11Z" transform={`translate(${x} ${y}) scale(${1 - (i % 3) * 0.25})`} />))}</g>
    </svg>
  );
}

export default memo(Backdrop);
