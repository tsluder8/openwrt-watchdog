import { encode } from "uqr";

/** Light margin that scanners need around the code, in modules. */
const QUIET_ZONE = 4;

/** Dark modules as an SVG path, and the width of the image in modules. */
export function qrPath(text: string): { path: string; size: number } {
  const { data, size } = encode(text, { ecc: "M", border: QUIET_ZONE });
  let path = "";
  data.forEach((row, y) => {
    for (let x = 0; x < size; x += 1) {
      if (!row[x]) continue;
      const start = x;
      while (x < size && row[x]) x += 1;
      path += `M${start} ${y}h${x - start}v1H${start}z`;
    }
  });
  return { path, size };
}
